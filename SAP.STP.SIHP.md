**Secure Authenticated Protocol + Secure Transfer Protocol**

Main backend protocols that power [[StarNet]]. Used for authenticating, securing, and transferring data between computers, internally and externally.

---

## SIHP (Secure Identifiable Hash Protocol)

### 1. Overview

**SIHP** is the foundational Network Layer protocol for the StarNet stack. Its primary responsibilities are **addressing** and **routing**. It is designed to be a direct, security-first replacement for the Internet Protocol (IP). Unlike IP, SIHP addresses are not tied to a geographical or topological location but to a cryptographic identity. All routing is performed through encrypted, multi-hop tunnels, providing inherent privacy and resistance to censorship and surveillance.

### 2. Core Concepts & Philosophy

- **Identity-as-Address:** An endpoint's address is a cryptographic hash of its long-term public key. This makes addresses self-authenticating and location-agnostic.
    
- **Privacy by Default:** All traffic is routed through multi-hop encrypted tunnels, similar to TOR and I2P. No direct peer-to-peer connections are made without this obfuscation layer.
    
- **Decentralized Network Discovery:** A distributed hash table (DHT) is used for node discovery and to publish tunnel entry points (known as "inbound gateways").
    

### 3. Detailed Specification

#### 3.1. SIHP Addressing

An SIHP Address is a 256-bit value derived as follows:

SIHP_Address = BLAKE3-256(Ed25519_PublicKey)

This provides a permanent, verifiable, and unique identifier for any node on the StarNet.

#### 3.2. Routing: Garlic-Onion Tunnels

SIHP uses a hybrid of I2P's "Garlic Routing" and TOR's "Onion Routing".

1. **Tunnel Creation:** A node (the "origin") wishing to communicate builds a tunnel by selecting a sequence of other StarNet nodes from a local, DHT-populated list. Let's say it selects three nodes: A, B, and C (the "outbound gateway").
    
2. **Key Exchange:** The origin performs an authenticated Diffie-Hellman key exchange with each node in the path (A, B, and C) to establish shared symmetric keys for each hop.
    
3. **Packet Encapsulation:** When the origin wants to send a packet to a destination, it prepares a "Garlic Clove" (the actual STP packet). It then wraps this in layers of encryption:
    
    - The packet is encrypted with the key shared with C. The instruction "deliver to destination" is included.
        
    - The result is encrypted with the key shared with B. The instruction "forward to C" is included.
        
    - The result is encrypted with the key shared with A. The instruction "forward to B" is included.
        
    - This final, multi-layered packet is the "Garlic Message".
        
4. **Packet Forwarding:** The origin sends the Garlic Message to A.
    
    - Node A decrypts its layer, sees the instruction "forward to B," and sends the inner packet to B.
        
    - Node B decrypts its layer, sees "forward to C," and forwards it.
        
    - Node C decrypts the final layer and delivers the "Garlic Clove" (the STP packet) to its destination over the public internet.
        

This ensures that no intermediary node knows both the origin and the final destination.

#### 3.3. Packet Structure

An SIHP packet transmitted over the underlying network (e.g., UDP/IP) has a simple structure.

```
| Next Hop SIHP Address (32 bytes) | Opaque Encrypted Payload (~1400 bytes) |
```

- **Next Hop SIHP Address:** The address of the next node in the tunnel. This is the only unencrypted part of the header.
    
- **Opaque Encrypted Payload:** The Garlic Message. Its internal structure is only known to the origin and the respective relay nodes.
    

#### 3.4. Network Discovery: Kademlia DHT

A Kademlia-based DHT is used to map SIHP Addresses to their current routable network location (e.g., an IP address and UDP port). Nodes also publish their willingness to act as relays in the DHT.

### 4. Implementation in Go / Rust

A functional implementation would consist of several key components:

**Rust (using `tokio` for async and `rust-crypto` crates):**

- `struct SIHPAddress(pub [u8; 32]);`
    
- `struct NodeIdentity { long_term_private_key: Ed25519PrivateKey, ... }`
    
- `struct RoutingManager { dht_client: KademliaClient, tunnel_pool: HashMap<SIHPAddress, Tunnel> }`
    
    - Manages building, maintaining, and tearing down tunnels.
        
- `struct Tunnel { hops: Vec<NodeInfo>, shared_keys: Vec<Aes256GcmKey> }`
    
    - Represents an active outbound or inbound tunnel.
        
- `async fn packet_handler(socket: UdpSocket, routing_manager: Arc<Mutex<RoutingManager>>)`
    
    - The main event loop that listens for incoming UDP packets. It peels off one layer of encryption and forwards the packet based on the decrypted instructions.
        

**Go (using goroutines and channels):**

- `type SIHPAddress [32]byte`
    
- `type NodeIdentity struct { privateKey ed25519.PrivateKey, ... }`
    
- `type RoutingManager struct { dhtClient *Kademlia, tunnelPool map[SIHPAddress]*Tunnel }`
    
    - Uses channels to receive requests for new tunnels from the STP layer.
        
- `type Tunnel struct { hops []*NodeInfo, sharedKeys [][]byte }`
    
- `func packetHandler(conn *net.UDPConn, router *RoutingManager)`
    
    - A long-running goroutine that reads from the UDP socket. For each packet, it spins up a new goroutine to handle the decryption and forwarding logic to avoid blocking.
        

### 5. SIHP Sub-Protocols

These are protocols that operate at the SIHP layer for network maintenance and control, analogous to ICMP for IP.

- **SIHPCMP (SIHP Control Message Protocol):** Used for network-level diagnostics.
    
    - `ECHO_REQUEST / ECHO_REPLY`: A "ping" that travels through a tunnel to test latency and reachability.
        
    - `TUNNEL_BUILD_FAILED`: A message sent back to the origin if a hop in a requested tunnel is unresponsive.
        
    - `NODE_UNREACHABLE`: A message propagated through the DHT indicating a peer is offline.
        
- **DNRP (Distributed Node Reputation Protocol):** A protocol allowing nodes to build trust metrics for each other. Nodes can share signed attestations about the uptime, bandwidth, and honesty of other nodes they have used as relays, helping peers select more reliable tunnel paths.
    

---

## STP (Secure Transfer Protocol)

### 1. Overview

**STP** is the primary Transport Layer protocol for the StarNet stack. It provides a **reliable, ordered, and congestion-controlled** data stream over SIHP. It is analogous to TCP, but with mandatory end-to-end encryption and a modern congestion control algorithm designed for peer-to-peer networks.

### 2. Core Concepts & Philosophy

- **Mandatory Security:** STP connections are always encrypted. The cryptographic keys are provided by the SAP layer during the handshake. There is no "cleartext" mode.
    
- **Efficiency and Fairness:** STP uses the LEDBAT (Low Extra Delay Background Transport) congestion control algorithm. This allows STP to consume all available unused bandwidth without impacting the latency of other applications on the same network link (like web browsing or gaming).
    
- **Stream-Oriented:** Like TCP, STP provides the abstraction of a reliable, continuous stream of bytes to the application layer.
    

### 3. Detailed Specification

#### 3.1. Connection State Machine

STP maintains a state machine nearly identical to TCP: `CLOSED`, `SYN_SENT`, `ESTABLISHED`, `FIN_WAIT_1`, `FIN_WAIT_2`, `TIME_WAIT`, `CLOSE_WAIT`, `LAST_ACK`. The connection is managed using a three-way handshake (`SYN`, `SYN-ACK`, `ACK`), but these handshake packets are sent _after_ the SAP handshake has completed.

#### 3.2. Packet Structure

An STP packet is the "Garlic Clove" that gets wrapped by SIHP.

```
.-----------------------------------------------------------------------------.
|                      STP Header (24 bytes)                                  |
|-------------------------------------.---------------------------------------|
|         Source Port (16 bits)       |      Destination Port (16 bits)       |
|-------------------------------------'---------------------------------------|
|                      Sequence Number (32 bits)                              |
|-----------------------------------------------------------------------------|
|                  Acknowledgement Number (32 bits)                           |
|-------------------------------------.---------------------------------------|
| Flags (16 bits: SYN,ACK,FIN,RST...) |           Window Size (16 bits)       |
|-------------------------------------'---------------------------------------|
|                 Timestamp (32 bits, in microseconds)                        |
|-----------------------------------------------------------------------------|
|                 Timestamp Difference (32 bits, in microseconds)             |
|-----------------------------------------------------------------------------|
|                        Payload (Variable Length)                            |
|-----------------------------------------------------------------------------|
|                      Message Authentication Code (16 bytes)                 |
'-----------------------------------------------------------------------------'
```

- **Sequence/Acknowledgement Numbers:** Used for reliable, ordered delivery.
    
- **Window Size:** Used for flow control.
    
- **Timestamp / Timestamp Difference:** These are crucial for the LEDBAT algorithm. The sender puts its current microsecond timestamp in the `Timestamp` field. The receiver echoes this back in the `Timestamp` field of its ACK and calculates the one-way delay, putting it in the `Timestamp Difference` field.
    
- **Message Authentication Code (MAC):** An HMAC or similar construct (e.g., Poly1305) calculated over the header and payload using a session-specific key derived by SAP. This ensures integrity and authenticity.
    

#### 3.3. Congestion Control: LEDBAT

1. The sender sends a packet and records its send time.
    
2. The receiver gets the packet and immediately sends an ACK containing the sender's original timestamp.
    
3. The sender receives the ACK and calculates the round-trip time (RTT). By using the timestamps, it can measure the one-way delay.
    
4. The sender maintains a history of the lowest measured one-way delays (the "base delay").
    
5. The "queuing delay" is calculated as `current_delay - base_delay`.
    
6. The congestion window (`cwnd`) is adjusted based on the queuing delay.
    
    - If `queuing_delay` is low (below a target, e.g., 100ms), `cwnd` is increased.
        
    - If `queuing_delay` is high, `cwnd` is decreased proportionally.
        
    - This gracefully yields bandwidth to other network traffic that causes queuing delay.
        

### 4. Implementation in Go / Rust

**Rust (using `tokio`):**

- `struct STPConnection { state: ConnectionState, send_buffer: VecDeque<u8>, recv_buffer: VecDeque<u8>, seq_num: u32, ack_num: u32, congestion_controller: LedbatController, ... }`
    
- The `STPConnection` would implement the `AsyncRead` and `AsyncWrite` traits, allowing it to be used with other `tokio` utilities just like a `TcpStream`.
    
- A central `StpListener` struct would bind to a port, listen for incoming `SYN` packets from the SIHP layer, and spawn new `STPConnection` tasks to handle each connection.
    

**Go:**

- `type STPConnection struct { state State, sendBuffer chan []byte, recvBuffer chan []byte, conn net.Conn // The underlying SIHP "connection" ... }`
    
- `STPConnection` would implement the standard `io.Reader` and `io.Writer` interfaces.
    
- The implementation would heavily use `select` statements on channels for handling data from the application, incoming packets from the network, and retransmission timers.
    

### 5. STP Sub-Protocols

These are the application-level protocols that utilize STP streams to power StarNet.

- **SHTP (Secure Hypertext Transfer Protocol):** An alternative to HTTP/3. It would use a persistent, multiplexed STP connection to transfer StarText (a markdown-like, script-free document format) and other resources.
    
- **SFS (Secure File System Protocol):** A protocol for mounting remote, end-to-end encrypted file systems over StarNet. It would function like `sshfs` or a decentralized Dropbox.
    
- **SMSG (Secure Messaging Protocol):** A protocol for real-time, asynchronous, and group messaging, forming the basis for chat, email, and notification systems.
    
- **SNS (StarNet Name System):** A decentralized, blockchain-based alternative to DNS. `*.star` domains would be non-fungible tokens whose records resolve to an SIHP Address. Queries would be made over STP.
    

---

## SAP (Secure Authentication Protocol)

### 1. Overview

**SAP** is the Session Layer protocol for the StarNet stack. It operates on top of an established (but not yet secured) STP connection. Its sole purpose is to perform a **mutual, cryptographically secure handshake** between two parties. Upon successful completion, it provides the STP layer with the shared session keys required for encryption and authentication of all subsequent data.

### 2. Core Concepts & Philosophy

- **Perfect Forward Secrecy (PFS):** The compromise of a node's long-term identity keys must not compromise past session keys. This is achieved using ephemeral Diffie-Hellman keys for each session.
    
- **Strong Authentication:** Both parties are authenticated using their long-term identity keys (the ones their SIHP addresses are based on).
    
- **Modern Cryptography:** SAP uses state-of-the-art, misuse-resistant cryptographic primitives (e.g., X25519, Ed25519, BLAKE3).
    

### 3. Detailed Specification

#### 3.1. The SAP Handshake (1-RTT)

The handshake is designed to complete in a single round trip (1-RTT). Assume Client C is connecting to Server S.

1. **Client -> Server: `ClientHello`**
    
    - Client generates an ephemeral X25519 key pair (`c_eph_pub`, `c_eph_priv`).
        
    - The message contains:
        
        - `protocol_version: u16`
            
        - `client_long_term_pubkey: Ed25519PublicKey`
            
        - `client_ephemeral_pubkey: X25519PublicKey`
            
        - `signature: Ed25519Signature(sign(client_long_term_privkey, server_sihp_address))` (This proves the client intended to call this specific server, preventing identity misbinding).
            
2. **Server -> Client: `ServerHello`**
    
    - Server receives `ClientHello`. It verifies the client's signature.
        
    - Server generates its own ephemeral X25519 key pair (`s_eph_pub`, `s_eph_priv`).
        
    - Server performs two Diffie-Hellman calculations:
        
        - `shared_secret_1 = DH(s_eph_priv, c_eph_pub)`
            
        - `shared_secret_2 = DH(s_long_term_privkey, c_long_term_pubkey)` (This provides an extra layer of authenticated key agreement).
            
    - Server uses a Key Derivation Function (HKDF-BLAKE3) on the concatenation of these secrets to derive the session keys: `hkdf_input = shared_secret_1 || shared_secret_2`
        
        - `client_write_key`, `client_mac_key`
            
        - `server_write_key`, `server_mac_key`
            
    - The message contains:
        
        - `server_long_term_pubkey: Ed25519PublicKey`
            
        - `server_ephemeral_pubkey: X25519PublicKey`
            
        - `signature: Ed25519Signature(sign(server_long_term_privkey, entire_clienthello_message))`
            
3. **Client-side Completion**
    
    - Client receives `ServerHello`. It verifies the server's signature.
        
    - Client performs its side of the Diffie-Hellman calculations:
        
        - `shared_secret_1 = DH(c_eph_priv, s_eph_pub)`
            
        - `shared_secret_2 = DH(c_long_term_privkey, s_long_term_pubkey)`
            
    - Client uses the same KDF to derive the exact same set of session keys.
        

At this point, the SAP handshake is complete. Both sides have authenticated each other and derived identical session keys. These keys are handed down to the STP layer, which transitions its state to `ESTABLISHED` and begins sending encrypted data.

### 4. Implementation in Go / Rust

**Rust:**

- `struct SAPHandshaker { state: HandshakeState, identity: NodeIdentity, ephemeral_key: X25519PrivateKey, ... }`
    
- The implementation would be a state machine function: `fn advance_handshake(state: &mut SAPHandshaker, input: &[u8]) -> Result<Option<SessionKeys>, HandshakeError>`.
    
- This would rely heavily on a high-level crypto library like `rust-crypto` or `ring` to handle the X25519, Ed25519, and HKDF operations securely.
    

**Go:**

- `type SAPHandshaker struct { state HandshakeState, identity *NodeIdentity, ephemeralPrivate []byte, ... }`
    
- `func (h *SAPHandshaker) Perform(conn net.Conn) (*SessionKeys, error)`
    
    - This method would encapsulate the entire handshake logic, reading and writing the hello messages to the underlying (pre-secure) connection and returning the derived keys or an error.
        
    - Would use the standard library's `crypto/ed25519` and `golang.org/x/crypto/hkdf` and `golang.org/x/crypto/curve25519`.
        

### 5. SAP Sub-Protocols

These are protocols that leverage the SAP framework for more advanced identity and session management.

- **IVP (Identity Verification Protocol):** An extension to SAP where, after the initial handshake, one party can request additional signed credentials from the other. This could be used for things like proving age or membership in a group without revealing one's primary StarNet identity (Zero-Knowledge Proof integration).
    
- **GSP (Group Session Protocol):** A multi-party version of SAP for establishing secure multicast communication. One node acts as a coordinator, performing a SAP handshake with each member and then distributing a shared group key encrypted with each member's individual session key.
    
- **CARP (Credential & Authorization Roaming Protocol):** A protocol for a user to securely transfer their StarNet identity (private key) and associated permissions between their own devices, signed by a master "device recovery key."