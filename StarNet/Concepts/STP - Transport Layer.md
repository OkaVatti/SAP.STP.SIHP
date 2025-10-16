# STP - Transport Layer

> Scope: **only** the Transport Layer of the stack: STP (reliable), SUTP (unreliable), SMTPT (multi-stream/multipath). Assumes SAP produced `SessionKeys` and SIHP supplies `session_id` for routing.

---

## Table of contents

1. Executive summary
2. Architecture & invariants
3. Common primitives (AEAD, nonces, packet_seq) — code
4. STP — functionality, wire format, handshake, state machine, send/recv, retransmit, code
5. SUTP — functionality, wire format, code
6. SMTPT — functionality, control stream & data planes, code
7. Congestion control — LEDBAT (complete code)
8. Timers, PMTU, NAT behavior, rekeying, observability (design + small code hooks)
9. File layout & tests checklist

---

## 1. Executive summary

STP is StarNet’s TCP-equivalent: reliable, ordered, AEAD-protected streams over SIHP. SUTP is the UDP-equivalent: per-datagram AEAD and minimal semantics. SMTPT is an optional optimizer that coordinates a reliable control stream over STP and multiple high-throughput SUTP channels for multipath/multi-stream transfers.

Key constraints:

- **All transport packets are authenticated & encrypted** using SAP-provided keys.
    
- **packet_seq (64-bit)** is exposed in a small clear prefix to derive nonces for AEAD.
    
- **LEDBAT** is the default congestion algorithm for STP.
    
- **SAP** is mandatory for keys; transport doesn't perform identity verification.
    

---

## 2. Architecture & invariants

- All transport packets live inside SIHP tunnels. SIHP provides a `session_id: u64` and routing, and is expected to carry a small prefix used by the transport (packet_seq for AEAD nonce derivation).
    
- Transport API is async and non-blocking.
    
- Per-packet AEAD protects header fields that influence semantics (seq/ack/timestamp/flags) and encrypts payload.
    
- Anti-replay: sliding window on `packet_seq` (64-bit).
    
- Rekey: negotiated by SAP; STP supports an in-band REKEY control packet to swap keys atomically.
    

---

## 3. Common primitives (AEAD, nonce derivation, time)

**File:** `transport/src/common.rs`

```rust
// transport/src/common.rs
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::XChaCha20Poly1305;
use hkdf::Hkdf;
use sha2::Sha256;
use std::time::{SystemTime, UNIX_EPOCH};

pub type PacketSeq = u64;
pub type SessionId = u64;

#[derive(Clone)]
pub struct SessionKeys {
    pub aead_key: [u8; 32],   // from SAP
    pub nonce_base: [u8; 32], // optional salt
}

impl SessionKeys {
    pub fn aead(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(&self.aead_key.into())
    }

    /// Derive a 24-byte XChaCha nonce from nonce_base + packet_seq.
    pub fn derive_nonce(&self, seq: PacketSeq) -> [u8; 24] {
        let hk = Hkdf::<Sha256>::new(Some(&self.nonce_base), &seq.to_be_bytes());
        let mut okm = [0u8; 24];
        hk.expand(b"stp-xnonce", &mut okm).expect("hkdf expand");
        okm
    }
}

pub fn now_micros() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_micros() as u64
}
```

Notes:

- `packet_seq` **must** be monotonic per direction and is included (clear) at the front of the wire packet so the receiver can derive nonce before AEAD-decrypting remaining bytes.
    

---

## 4. STP — reliable transport

### 4.1. Functionality (text)

- Reliable, ordered byte-stream.
    
- Flow control via receiver window.
    
- LEDBAT congestion control (delay-based).
    
- 3-way handshake for connection establishment (post-SAP).
    
- 4-way graceful termination + TIME_WAIT.
    
- Per-packet AEAD with `packet_seq` prefix (anti-replay).
    
- Retransmission with RFC6298-style RTO & exponential backoff.
    
- Fragmentation managed at STP layer (MSS configurable, default 1280B).
    

### 4.2. Wire format (practical layout)

We use this layout for a wire packet inside SIHP payload:

```
[ 8B packet_seq (clear) ] [ AEAD-encrypted blob: header || payload || optional TLVs ] [ AEAD tag implicit in cipher output ]
```

Inside AEAD plaintext (after decryption):

```
local_port: u16
remote_port: u16
flags: u8
version: u8
seq_num: u32
ack_num: u32
window_size: u32
timestamp_us: u64
timestamp_echo_us: u64
payload: variable
```

AEAD protects that internal header and payload. We keep the clear `packet_seq` prefix minimal to derive nonce.

### 4.3. STP packet code (serialize / deserialize)

**File:** `transport/src/stp_packet.rs`

```rust
// transport/src/stp_packet.rs
use crate::common::{SessionKeys, PacketSeq};
use bytes::{BufMut, BytesMut};
use chacha20poly1305::aead::Aead;
use thiserror::Error;

#[derive(Debug, Clone, Copy)]
pub struct StpFlags(pub u8);
impl StpFlags {
    pub const ACK: u8 = 0x01;
    pub const FIN: u8 = 0x02;
    pub const SYN: u8 = 0x04;
    pub const RST: u8 = 0x08;
    pub const PSH: u8 = 0x10;
    pub const CWR: u8 = 0x20;
    pub const ECE: u8 = 0x40;
    pub const URG: u8 = 0x80;
}

#[derive(Debug)]
pub struct STPPacket {
    pub local_port: u16,
    pub remote_port: u16,
    pub flags: u8,
    pub version: u8,
    pub seq_num: u32,
    pub ack_num: u32,
    pub window_size: u32,
    pub timestamp_us: u64,
    pub timestamp_echo_us: u64,
    pub payload: Vec<u8>,
}

#[derive(Error, Debug)]
pub enum PacketError { #[error("crypto")] Crypto, #[error("malformed")] Malformed }

/// Serialize -> wire: packet_seq (8B) || AEAD( header || payload )
pub fn serialize(packet_seq: PacketSeq, pkt: &STPPacket, keys: &SessionKeys) -> Result<Vec<u8>, PacketError> {
    // 1) Build plaintext header+payload
    let mut pt = BytesMut::with_capacity(64 + pkt.payload.len());
    pt.put_u16(pkt.local_port);
    pt.put_u16(pkt.remote_port);
    pt.put_u8(pkt.flags);
    pt.put_u8(pkt.version);
    pt.put_u32(pkt.seq_num);
    pt.put_u32(pkt.ack_num);
    pt.put_u32(pkt.window_size);
    pt.put_u64(pkt.timestamp_us);
    pt.put_u64(pkt.timestamp_echo_us);
    pt.extend_from_slice(&pkt.payload);
    // 2) AEAD encrypt plaintext -> ciphertext
    let aead = keys.aead();
    let nonce = keys.derive_nonce(packet_seq);
    let ct = aead.encrypt(&nonce.into(), pt.as_ref()).map_err(|_| PacketError::Crypto)?;
    // 3) Wire format: packet_seq || ciphertext
    let mut out = Vec::with_capacity(8 + ct.len());
    out.extend_from_slice(&packet_seq.to_be_bytes());
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Parse from wire: extract packet_seq (8B), derive nonce, decrypt remainder, parse header.
pub fn deserialize(wire: &[u8], keys: &SessionKeys) -> Result<(PacketSeq, STPPacket), PacketError> {
    if wire.len() < 8 { return Err(PacketError::Malformed); }
    let seq = u64::from_be_bytes(wire[0..8].try_into().unwrap());
    let ct = &wire[8..];
    let aead = keys.aead();
    let nonce = keys.derive_nonce(seq);
    let pt = aead.decrypt(&nonce.into(), ct).map_err(|_| PacketError::Crypto)?;
    if pt.len() < 2+2+1+1+4+4+4+8+8 { return Err(PacketError::Malformed); }
    let mut i = 0;
    let local_port = u16::from_be_bytes(pt[i..i+2].try_into().unwrap()); i+=2;
    let remote_port = u16::from_be_bytes(pt[i..i+2].try_into().unwrap()); i+=2;
    let flags = pt[i]; i+=1;
    let version = pt[i]; i+=1;
    let seq_num = u32::from_be_bytes(pt[i..i+4].try_into().unwrap()); i+=4;
    let ack_num = u32::from_be_bytes(pt[i..i+4].try_into().unwrap()); i+=4;
    let window_size = u32::from_be_bytes(pt[i..i+4].try_into().unwrap()); i+=4;
    let timestamp_us = u64::from_be_bytes(pt[i..i+8].try_into().unwrap()); i+=8;
    let timestamp_echo_us = u64::from_be_bytes(pt[i..i+8].try_into().unwrap()); i+=8;
    let payload = pt[i..].to_vec();
    Ok((seq, STPPacket {
        local_port, remote_port, flags, version,
        seq_num, ack_num, window_size, timestamp_us, timestamp_echo_us, payload
    }))
}
```

> Rationale: placing `packet_seq` clear lets receiver derive nonce and perform AEAD decrypt. AEAD protects logical header and payload so an attacker cannot tamper with sequence/ack/timestamps without invalidating the tag.

### 4.4. STP Connection skeleton (handshake + state machine)

**File:** `transport/src/stp.rs` (abridged skeleton — focus on clarity)

```rust
// transport/src/stp.rs
use tokio::sync::{mpsc, Mutex};
use std::sync::Arc;
use crate::common::{SessionKeys, PacketSeq, now_micros};
use crate::stp_packet::*;
use crate::send_buffer::SendBuffer;
use crate::recv_buffer::ReceiveBuffer;
use crate::rtt::RTTEstimator;
use crate::ledbat::LEDBATController;
use tokio::time::{sleep, Duration};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum ConnectionState { Closed, Listen, SynSent, SynReceived, Established, FinWait1, FinWait2, Closing, TimeWait, CloseWait, LastAck }

pub struct STPConnection {
    state: Arc<Mutex<ConnectionState>>,
    keys: SessionKeys,
    packet_seq_out: PacketSeq,
    tx: mpsc::Sender<Vec<u8>>, // SIHP writer
    rx: mpsc::Receiver<Vec<u8>>, // SIHP reader
    pub send_buffer: SendBuffer,
    pub recv_buffer: ReceiveBuffer,
    rtt: RTTEstimator,
    cc: LEDBATController,
}

impl STPConnection {
    pub fn new(keys: SessionKeys, tx: mpsc::Sender<Vec<u8>>, rx: mpsc::Receiver<Vec<u8>>) -> Self {
        Self {
            state: Arc::new(Mutex::new(ConnectionState::Closed)),
            keys,
            packet_seq_out: 0,
            tx, rx,
            send_buffer: SendBuffer::new(),
            recv_buffer: ReceiveBuffer::new(64*1024),
            rtt: RTTEstimator::new(),
            cc: LEDBATController::new(),
        }
    }

    fn next_packet_seq(&mut self) -> PacketSeq {
        let s = self.packet_seq_out;
        self.packet_seq_out = self.packet_seq_out.wrapping_add(1);
        s
    }

    /// Active connect (client-side) simplified
    pub async fn connect(&mut self, local_port: u16, remote_port: u16, isn: u32) -> anyhow::Result<()> {
        // build SYN packet
        let pkt = STPPacket {
            local_port, remote_port,
            flags: StpFlags::SYN,
            version: 1,
            seq_num: isn, ack_num: 0,
            window_size: self.recv_buffer.window_size(),
            timestamp_us: now_micros(),
            timestamp_echo_us: 0,
            payload: vec![],
        };
        let ps = self.next_packet_seq();
        let wire = serialize(ps, &pkt, &self.keys)?;
        *self.state.lock().await = ConnectionState::SynSent;
        self.tx.send(wire).await?;
        // Wait for SYN-ACK (simplified)
        let mut timer = sleep(Duration::from_secs(15));
        tokio::select! {
            _ = &mut timer => anyhow::bail!("handshake timeout"),
            maybe = self.rx.recv() => {
                if let Some(wire) = maybe {
                    let (seq, p) = deserialize(&wire, &self.keys)?;
                    if p.flags & StpFlags::SYN != 0 && p.flags & StpFlags::ACK != 0 {
                        // send ACK
                        let ack = STPPacket { local_port, remote_port, flags: StpFlags::ACK, version:1,
                            seq_num: isn+1, ack_num: p.seq_num+1, window_size:self.recv_buffer.window_size(),
                            timestamp_us: now_micros(), timestamp_echo_us: p.timestamp_us, payload: vec![]};
                        let ps2 = self.next_packet_seq();
                        let wire2 = serialize(ps2, &ack, &self.keys)?;
                        self.tx.send(wire2).await?;
                        *self.state.lock().await = ConnectionState::Established;
                        return Ok(());
                    }
                }
                anyhow::bail!("unexpected handshake response");
            }
        }
    }
}
```

This skeleton demonstrates handshake flow, state changes, use of `packet_seq` nonces, and AEAD encrypt/decrypt.

### 4.5. Send / receive buffers & retransmission

We included earlier `send_buffer.rs` and `recv_buffer.rs` snippets (see prior message). They are the core: `send_buffer` tracks `next_seq`, `una` and `unacked` packets; `recv_buffer` handles out-of-order & ready data.

**Retransmit loop**: spawn a `tokio::task` that regularly iterates `send_buffer.unacked` and retransmits when `sent_time + timeout < now`. On each retransmit do:

- double `timeout` (exponential backoff)
    
- increment `retransmit_count`
    
- if retries exceeded => abort connection
    
- call `cc.on_loss()` to reduce cwnd (LEDBAT uses on_loss to be conservative)
    

---

## 5. SUTP — unreliable datagrams

### 5.1. Functionality (text)

- Stateless, connectionless datagrams carried inside SIHP with per-datagram AEAD.
    
- Each datagram includes `packet_seq` prefix for nonce derivation and anti-replay.
    
- No retransmit in transport; applications can implement reliability on top.
    
- Used for latency-sensitive workloads: real-time media, holepunch keepalives.
    

### 5.2. Wire format

```
[8B packet_seq] [AEAD( local_port:u16 || remote_port:u16 || flags:u8 || version:u8 || payload )]
```

### 5.3. SUTP code snippet

**File:** `transport/src/sutp.rs`

```rust
// transport/src/sutp.rs
use crate::common::{SessionKeys, PacketSeq, now_micros};
use crate::stp_packet;
use chacha20poly1305::aead::Aead;

pub struct SUTPPacket {
    pub local_port: u16,
    pub remote_port: u16,
    pub flags: u8,
    pub version: u8,
    pub payload: Vec<u8>,
}

pub fn sutp_serialize(packet_seq: PacketSeq, pkt: &SUTPPacket, keys: &SessionKeys) -> Vec<u8> {
    let mut pt = vec![];
    pt.extend_from_slice(&pkt.local_port.to_be_bytes());
    pt.extend_from_slice(&pkt.remote_port.to_be_bytes());
    pt.push(pkt.flags);
    pt.push(pkt.version);
    pt.extend_from_slice(&pkt.payload);

    let aead = keys.aead();
    let nonce = keys.derive_nonce(packet_seq);
    let ct = aead.encrypt(&nonce.into(), &pt).expect("encrypt");
    let mut out = Vec::with_capacity(8 + ct.len());
    out.extend_from_slice(&packet_seq.to_be_bytes());
    out.extend_from_slice(&ct);
    out
}
```

Notes:

- For SUTP you may keep `packet_seq` small + rotate it at restart.
    

---

## 6. SMTPT — multi-stream / multipath transport

### 6.1. Functionality (text)

- **Control plane**: Reliable STP control stream per SMTPT session. It coordinates chunk scheduling, acknowledgements for chunks, retransmit requests (NACKs), channel mapping, and chunk metadata.
    
- **Data plane**: Multiple concurrent SUTP channels (each may map to different SIHP tunnels/relays) carrying chunk payloads with `chunk_id`, `stream_id`, `offset`.
    
- **Selective reliability**: Data chunks have `ChunkID` + `Offset` so receiver can request retransmit of missed chunk(s) via control stream rather than retransmitting entire file segment.
    
- **FEC optional**: SMTPT can optionally enable Forward Error Correction per channel to mask loss.
    

### 6.2. Control stream and data channel code (sketch)

**File:** `transport/src/smtpt.rs` (sketch)

```rust
// transport/src/smtpt.rs
use crate::stp::STPConnection;
use crate::sutp::SUTPPacket;
use tokio::sync::mpsc;
use std::collections::HashMap;

pub struct ControlStream { stp: STPConnection }

impl ControlStream {
    pub async fn send_ctl(&mut self, data: &[u8]) -> anyhow::Result<()> {
        self.stp.send(data).await?;
        Ok(())
    }
    pub async fn recv_ctl(&mut self, buf: &mut [u8]) -> anyhow::Result<usize> {
        let n = self.stp.recv(buf).await?;
        Ok(n)
    }
}

pub struct DataChannel { pub id: u8, pub tx: mpsc::Sender<Vec<u8>> }

pub struct SMTPT {
    ctl: ControlStream,
    channels: HashMap<u8, DataChannel>,
}

impl SMTPT {
    pub fn new(ctl: ControlStream) -> Self { Self { ctl, channels: HashMap::new() } }
    pub fn add_channel(&mut self, id: u8, tx: mpsc::Sender<Vec<u8>>) { self.channels.insert(id, DataChannel{id, tx}); }

    pub async fn send_chunk(&mut self, stream_id: u32, chunk_id: u64, offset: u64, data: Vec<u8>) -> anyhow::Result<()> {
        // choose best channel (simple round-robin for sketch)
        if let Some(ch) = self.channels.values().next() {
            // build SUTP payload with chunk meta (omitted TLV packing here)
            let pkt = SUTPPacket { local_port:0, remote_port:0, flags:0, version:1, payload: data };
            // user must derive packet_seq per channel; omitted for brevity
            let wire = crate::sutp::sutp_serialize(0, &pkt, &/* keys */ unimplemented!());
            ch.tx.send(wire).await?;
            Ok(())
        } else { anyhow::bail!("no channels") }
    }
}
```

This sketch shows the separation: control operations use the reliable STP stream; bulky chunk transfer uses SUTP channels for speed and path diversity.

---

## 7. Congestion Control — LEDBAT (complete code)

**File:** `transport/src/ledbat.rs` (completed earlier; included here trimmed)

```rust
// transport/src/ledbat.rs
use std::collections::VecDeque;
use std::time::Duration;

pub struct LEDBATController {
    base_delay: Duration,
    current_delay: Duration,
    delay_history: VecDeque<Duration>,
    pub cwnd: f64,
    pub target_delay: Duration,
    pub gain: f64,
    pub max_cwnd: u32,
    pub min_cwnd: u32,
}

impl LEDBATController {
    pub fn new() -> Self { /* initialize as shown previously */ todo!() }

    pub fn on_ack(&mut self, sender_ts_us: u64, echo_ts_us: u64, bytes_acked: u32) { /* ... */ }

    fn update_cwnd(&mut self, bytes_acked: u32) { /* ... */ }

    pub fn on_loss(&mut self) { self.cwnd = (self.cwnd * 0.7).max(self.min_cwnd as f64); }

    pub fn cwnd_bytes(&self) -> u32 { self.cwnd.round() as u32 }
}
```

(Full version included earlier — used by STP to control send pacing in `send_buffer.flush()`.)

---

## 8. Timers, PMTU, NAT, Rekeying, Observability

### 8.1. Timers

- RTO: computed by `RTTEstimator` (RFC6298 variant) — min 1s.
    
- Retransmit scan: 100ms tick.
    
- Keepalive: default 30s (NAT).
    
- TIME_WAIT: default 60s (2 × MSL).
    
- Fragment reassembly: default 2s.
    

### 8.2. PMTU

- Default MSS = `min(1280, PathMTU - stp_header - aead_tag)`.
    
- Implement PMTU probing over SIHP; if probes blocked, fallback to conservative MSS (1200).
    

### 8.3. NAT / holepunch

- Use SAP assistance to discover external mapped addresses.
    
- STP supports `HOLEPUNCH` control frame on STP control stream to coordinate simultaneous outbound packets.
    
- SUTP keepalives every 15–30s on NATed paths to maintain binding.
    

### 8.4. Rekey

- Keys provided by SAP; STP implements in-band `REKEY_REQUEST` and `REKEY_ACK` control messages:
    
    - New keys are accepted starting at agreed `packet_seq` boundary.
        
    - During transition both keys accepted for short window to drain in-flight packets.
        

### 8.5. Observability

Per-connection metrics to expose (Prometheus style):

- `stp_bytes_sent` / `stp_bytes_recv`
    
- `stp_packets_sent` / `stp_packets_recv`
    
- `stp_retransmits`
    
- `stp_auth_failures`
    
- `stp_cwnd_bytes`, `stp_srtt_ms`, `stp_current_delay_ms`, `stp_base_delay_ms`
    

Emit structured logs at INFO/WARN/ERROR; `DEBUG` prints headers (no payload); `TRACE` optional for binary dumps (sensitive — opt-in).

---

## 9. File layout & tests checklist

Suggested crate layout (transport-only):

```
transport/
├─ Cargo.toml
└─ src/
   ├─ lib.rs
   ├─ common.rs
   ├─ stp_packet.rs
   ├─ stp.rs
   ├─ sutp.rs
   ├─ smtpt.rs
   ├─ send_buffer.rs
   ├─ recv_buffer.rs
   ├─ rtt.rs
   ├─ ledbat.rs
   ├─ timers.rs
   ├─ keys.rs        # key-rotation helpers
   └─ tests/
      ├─ stp_handshake.rs
      ├─ stp_retransmit.rs
      ├─ sutp_flow.rs
      └─ ledbat.rs
```

Tests:

- Unit tests for `stp_packet::serialize`/`deserialize` roundtrip.
    
- Handshake integration test (in-memory `mpsc` pair).
    
- LEDBAT stability test under synthetic delay series.
    
- Fuzz packet parsing (cargo-fuzz).
    

---

## 10. Short examples (how the API looks to applications)

```rust
// create TransportSession via SAP (not shown)
let keys: SessionKeys = /* from SAP handshake */;
let (tx, rx) = sihp_tunnel_channels(); // placeholder: SIHP send/recv channels

let mut stp_conn = STPConnection::new(keys.clone(), tx.clone(), rx);
stp_conn.connect(40000, 50000, generate_isn(...)).await?;
stp_conn.send(b"hello").await?;
let mut buf = vec![0u8; 4096];
let n = stp_conn.recv(&mut buf).await?;
println!("recv {} bytes", n);
stp_conn.close().await?;
```

For datagrams:

```rust
let pkt = SUTPPacket { local_port: 40000, remote_port: 50000, flags: 0, version:1, payload: vec![1,2,3] };
let wire = sutp_serialize(next_packet_seq(), &pkt, &keys);
sihp_tx.send(wire).await?;
```

For SMTPT:

- open STP control stream to peer
    
- negotiate channels and add SUTP channels (potentially via different SIHP relays)
    
- call `smtpt.send_chunk(...)` to stream chunks across channels
    

---