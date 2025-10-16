# SIHP (Secure Identifiable Hash Protocol) - Extreme Detail Specification

## 1. Executive Summary

SIHP is the foundational Network Layer protocol for StarNet, serving as a complete replacement for IP. It provides cryptographic addressing, anonymous multi-hop routing, and network-level privacy guarantees. Every packet traverses encrypted tunnels, ensuring no intermediate node can determine both source and destination.

---

## 2. Addressing Architecture

### 2.1. SIHP Address Format

**Structure:**
```
SIHP_Address = BLAKE3-256(Ed25519_PublicKey)
Total Size: 256 bits (32 bytes)
Encoding: Raw binary or Base58 for human readability
```

**Canonical Representation:**
- **Binary Wire Format**: Raw 32-byte array `[u8; 32]`
- **Human-Readable Format**: Base58-encoded string (44 characters)
  - Example: `5KQwr3RB2jBpG1ZxfJVNmK8QzJh7Ld9R3Xg2PqT6Rn1M`
- **DNS-Safe Format**: Base32-encoded for SNS records (52 characters)
  - Example: `mjqxgylumvzxk3dffy2wszljnzsxg5dfojqw44zamrtgky3cny`

### 2.2. Address Derivation Process

**Step-by-Step Generation:**

```rust
// Rust implementation example
use ed25519_dalek::{Keypair, PublicKey};
use blake3::Hasher;

fn generate_sihp_address(keypair: &Keypair) -> [u8; 32] {
    let public_key_bytes = keypair.public.as_bytes();
    
    let mut hasher = Hasher::new();
    hasher.update(public_key_bytes);
    
    let hash = hasher.finalize();
    *hash.as_bytes()
}
```

**Key Properties:**
- **Self-Authenticating**: Address mathematically bound to public key
- **Collision-Resistant**: 2^256 address space (astronomically unlikely collisions)
- **Location-Agnostic**: No geographic or topological information encoded
- **Forward-Compatible**: Hash function can be versioned for future upgrades

### 2.3. Address Types & Special Ranges

SIHP reserves certain address ranges for special purposes:

| Address Range | Purpose | Description |
|--------------|---------|-------------|
| `0x00000000...` (first 64k) | Reserved | Protocol control messages |
| `0xFF000000...` (last 16M) | Multicast | Group addressing for GSP |
| `0xFE000000...` | Anycast | Service discovery (e.g., "nearest SNS resolver") |
| All others | Unicast | Standard peer-to-peer addressing |

### 2.4. Address Validation

Before accepting an SIHP address, nodes MUST verify:

1. **Length Validation**: Exactly 32 bytes
2. **Range Check**: Not in reserved ranges (unless explicitly handling control traffic)
3. **Checksum Verification**: When transmitted with Base58, validate embedded checksum
4. **Public Key Availability**: For trusted peers, verify the address matches known public key

---

## 3. Routing Architecture

### 3.1. Tunnel-Based Routing Model

Unlike IP's hop-by-hop routing, SIHP uses **circuit-switched, source-routed tunnels**:

```
[Origin Node] 
    ↓ (builds tunnel)
    → [Entry Guard A]
        → [Relay B]
            → [Relay C]
                → [Exit Gateway D]
                    → [Destination Node]
```

**Key Characteristics:**
- **Unidirectional**: Each tunnel carries traffic in one direction only
- **Ephemeral**: Tunnels expire after 10 minutes or 50MB transferred (whichever first)
- **Redundant**: Nodes maintain 3-6 active tunnels per destination
- **Load-Balanced**: Traffic distributed across available tunnels

### 3.2. Tunnel Construction Protocol

#### Phase 1: Node Selection

**Criteria for Relay Selection:**
1. **Reputation Score** (from DNRP): > 0.7 (scale 0-1)
2. **Uptime**: > 95% over last 7 days
3. **Bandwidth**: > 10 Mbps available
4. **Geographic Diversity**: Relays from different /16 IP blocks
5. **Timing Diversity**: Spread selections over 30-second window

**Selection Algorithm:**
```python
def select_tunnel_path(dht_client, num_hops=3):
    candidates = dht_client.get_relay_nodes()
    
    # Filter by minimum requirements
    qualified = [n for n in candidates if 
                 n.reputation > 0.7 and 
                 n.uptime > 0.95 and
                 n.bandwidth > 10_000_000]
    
    # Weighted random selection with diversity scoring
    path = []
    used_networks = set()
    
    for hop in range(num_hops):
        # Score each candidate based on diversity
        scores = []
        for node in qualified:
            if node in path:
                continue
                
            diversity_bonus = 0
            node_network = ip_to_network(node.ip_address, prefix=16)
            
            if node_network not in used_networks:
                diversity_bonus = 0.3
            
            # Weighted score: reputation + bandwidth + diversity
            score = (node.reputation * 0.5 + 
                    (node.bandwidth / 100_000_000) * 0.2 + 
                    diversity_bonus)
            scores.append((node, score))
        
        # Select with probability proportional to score
        selected = weighted_random_choice(scores)
        path.append(selected)
        used_networks.add(ip_to_network(selected.ip_address, prefix=16))
        qualified.remove(selected)
    
    return path
```

#### Phase 2: Key Exchange

Each hop requires an authenticated Diffie-Hellman exchange:

**Message Flow:**
```
Origin → Hop_A: BUILD_TUNNEL_REQUEST_A {
    protocol_version: 1,
    hop_position: 0,
    ephemeral_pubkey: X25519_Pub_Origin,
    signature: Ed25519_Sign(priv_origin, "TUNNEL_BUILD" || Hop_A_Address)
}

Hop_A → Origin: BUILD_TUNNEL_RESPONSE_A {
    ephemeral_pubkey: X25519_Pub_A,
    signature: Ed25519_Sign(priv_a, request_data)
}

# Origin now has shared_secret_A = DH(priv_origin, pub_a)
# Repeat for Hop B and Hop C, each time extending through previous hops
```

**Extended Tunnel Building:**
For hop N (where N > 0), the request is wrapped:
```
Origin encrypts request_N with keys [shared_secret_(N-1), ..., shared_secret_0]
→ Each previous hop decrypts one layer and forwards
→ Hop_N receives plaintext, responds
→ Response encrypted back through tunnel
```

#### Phase 3: Tunnel Establishment

Once all key exchanges complete:

```rust
struct Tunnel {
    tunnel_id: [u8; 16],          // Random unique identifier
    path: Vec<NodeInfo>,           // Ordered list of hops
    shared_keys: Vec<[u8; 32]>,   // AES-256-GCM keys per hop
    nonce_counter: AtomicU64,      // Per-tunnel nonce (prevents replay)
    created_at: SystemTime,
    bytes_transferred: AtomicU64,
    expiry_time: SystemTime,       // created_at + 10 minutes
}
```

### 3.3. Garlic-Onion Packet Encapsulation

**Encryption Layers (Bottom-Up):**

1. **Innermost: STP Packet** ("Garlic Clove")
```
[STP Header | Payload | MAC]
```

2. **Exit Layer Encryption:**
```
Encrypted_Exit = AES256_GCM_Encrypt(
    key: shared_key_C,
    plaintext: STP_Packet,
    associated_data: "DELIVER" || Dest_SIHP_Address
)
```

3. **Middle Layer Encryption:**
```
Encrypted_Middle = AES256_GCM_Encrypt(
    key: shared_key_B,
    plaintext: Encrypted_Exit,
    associated_data: "FORWARD" || SIHP_Address_C
)
```

4. **Entry Layer Encryption:**
```
Encrypted_Entry = AES256_GCM_Encrypt(
    key: shared_key_A,
    plaintext: Encrypted_Middle,
    associated_data: "FORWARD" || SIHP_Address_B
)
```

5. **Final Garlic Message:**
```
[Next_Hop=SIHP_A | Tunnel_ID | Nonce | Encrypted_Entry | Auth_Tag]
```

**Garlic Bundling Optimization:**
To reduce overhead, multiple STP packets destined for the same tunnel can be bundled:

```
Garlic_Bundle = [
    num_cloves: u16,
    clove_1: STP_Packet,
    clove_2: STP_Packet,
    ...
]
# Then encrypt the entire bundle as one "Garlic Message"
```

### 3.4. Packet Forwarding Logic

**At Each Relay Node:**

```rust
async fn handle_incoming_packet(packet: &[u8], node_identity: &NodeIdentity) {
    // Parse packet header
    let next_hop = &packet[0..32];  // SIHP address
    let tunnel_id = &packet[32..48];
    let nonce = &packet[48..56];
    let ciphertext = &packet[56..packet.len()-16];
    let auth_tag = &packet[packet.len()-16..];
    
    // Lookup tunnel state
    let tunnel = match lookup_tunnel(tunnel_id) {
        Some(t) => t,
        None => {
            send_error(SIHPCMP::TUNNEL_NOT_FOUND);
            return;
        }
    };
    
    // Decrypt layer
    let plaintext = match aes256gcm_decrypt(
        &tunnel.shared_key,
        nonce,
        ciphertext,
        auth_tag
    ) {
        Ok(p) => p,
        Err(_) => {
            send_error(SIHPCMP::DECRYPTION_FAILED);
            return;
        }
    };
    
    // Check if this is the final hop
    if next_hop == node_identity.sihp_address {
        // Deliver to local STP layer
        stp_layer.receive_packet(plaintext).await;
    } else {
        // Forward to next hop
        let next_tunnel_segment = construct_forward_packet(
            next_hop,
            tunnel_id,
            plaintext
        );
        
        network_send(next_hop, next_tunnel_segment).await;
    }
}
```

---

## 4. Network Discovery: Kademlia DHT

### 4.1. DHT Architecture

**Key Concept**: The DHT stores mappings of:
- `SIHP_Address → (IP:Port, PublicKey, Relay_Willingness)`

**Kademlia Parameters:**
```
k = 20              # Nodes per bucket
α (alpha) = 3       # Parallel lookups
b (bucket_size) = 256 # Bits in node ID
```

**Distance Metric:**
```
distance(a, b) = a XOR b
```

### 4.2. Node Announcement

When a node joins StarNet:

```protobuf
message NodeAnnouncement {
    bytes sihp_address = 1;        // 32 bytes
    string ip_address = 2;          // IPv4 or IPv6
    uint32 port = 3;
    bytes ed25519_pubkey = 4;       // 32 bytes
    bool relay_available = 5;
    uint64 bandwidth_mbps = 6;
    uint64 uptime_seconds = 7;
    bytes signature = 8;            // Sign(privkey, fields 1-7)
    uint64 timestamp = 9;
}
```

Nodes republish announcements every 30 minutes.

### 4.3. DHT Lookup Process

**Finding a Peer:**
```python
async def find_node(target_sihp_address):
    # Start with closest known nodes
    closest = local_routing_table.get_closest(target_sihp_address, k=20)
    queried = set()
    
    while True:
        # Query α nodes in parallel
        to_query = [n for n in closest if n not in queried][:α]
        
        if not to_query:
            break
        
        results = await asyncio.gather(*[
            query_node(node, target_sihp_address) 
            for node in to_query
        ])
        
        queried.update(to_query)
        
        # Merge results and update closest list
        for result in results:
            if result.exact_match:
                return result.node_info
            closest = merge_closest(closest, result.closer_nodes, k=20)
        
        # Check if we're converged
        if all(n in queried for n in closest):
            break
    
    # Return best match (or None if not found)
    return closest[0] if closest else None
```

### 4.4. Relay Advertisement

Nodes willing to act as relays set a special DHT flag:

```python
async def advertise_relay_service(dht_client, node_info):
    announcement = NodeAnnouncement(
        sihp_address=node_info.address,
        relay_available=True,
        bandwidth_mbps=measure_bandwidth(),
        uptime_seconds=get_uptime()
    )
    
    # Store in DHT under special "relay pool" key
    relay_key = blake3("RELAY_POOL" + node_info.address)
    await dht_client.put(relay_key, announcement)
```

---

## 5. SIHP Packet Structure (Wire Format)

### 5.1. Packet Header

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|Version|  Type |   Reserved    |          Payload Length       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                    Next Hop SIHP Address                      +
|                         (32 bytes)                            |
+                                                               +
|                                                               |
+                                                               +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                       Tunnel ID (16 bytes)                    +
|                                                               |
+                                                               +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         Nonce (8 bytes)                       |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                   Encrypted Payload (variable)                +
|                          ... ...                              |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                  Authentication Tag (16 bytes)                +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

**Field Descriptions:**

- **Version** (4 bits): Protocol version (currently `0x1`)
- **Type** (4 bits): Packet type
  - `0x0`: Data
  - `0x1`: Control (SIHPCMP)
  - `0x2`: Tunnel Build
  - `0x3`: Tunnel Destroy
- **Reserved** (8 bits): Must be zero
- **Payload Length** (16 bits): Length of encrypted payload in bytes
- **Next Hop SIHP Address** (256 bits): Destination for this hop
- **Tunnel ID** (128 bits): Unique tunnel identifier
- **Nonce** (64 bits): Incrementing counter for replay protection
- **Encrypted Payload**: AES-256-GCM encrypted data
- **Authentication Tag** (128 bits): GCM authentication tag

### 5.2. MTU Considerations

**Maximum Transmission Unit:**
- **SIHP MTU**: 1420 bytes (to fit within typical UDP MTU with overhead)
- **Effective Payload**: ~1280 bytes after headers and encryption overhead

**Fragmentation Strategy:**
- SIHP does NOT fragment packets
- Upper layers (STP) must handle fragmentation
- Path MTU discovery via SIHPCMP `PACKET_TOO_BIG` messages

---

## 6. SIHP Sub-Protocols

### 6.1. SIHPCMP (Control Message Protocol)

**Message Types:**

| Type | Name | Purpose |
|------|------|---------|
| 0 | ECHO_REQUEST | Tunnel health check |
| 1 | ECHO_REPLY | Response to ECHO_REQUEST |
| 2 | TUNNEL_BUILD_FAILED | Hop could not establish tunnel |
| 3 | NODE_UNREACHABLE | Destination not reachable |
| 4 | PACKET_TOO_BIG | MTU exceeded |
| 5 | TIME_EXCEEDED | Tunnel expired |

**ECHO_REQUEST/REPLY Format:**
```
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Type=0/1 |      Sequence     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      Timestamp (microseconds) |
|           (8 bytes)           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|    Arbitrary Data (optional)  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

**Usage Example:**
```rust
// Measure tunnel latency
async fn ping_tunnel(tunnel: &Tunnel) -> Duration {
    let echo_request = SIHPCMPMessage {
        msg_type: ECHO_REQUEST,
        sequence: rand::random(),
        timestamp: current_time_micros(),
        data: vec![],
    };
    
    let start = Instant::now();
    send_through_tunnel(tunnel, echo_request).await;
    
    let reply = wait_for_echo_reply(tunnel, timeout_ms=5000).await?;
    
    start.elapsed()
}
```

### 6.2. DNRP (Distributed Node Reputation Protocol)

**Attestation Format:**
```protobuf
message NodeAttestation {
    bytes attester_sihp = 1;        // Who is making the claim
    bytes subject_sihp = 2;         // Who is being attested
    
    // Performance metrics
    float uptime_ratio = 3;         // 0.0 to 1.0
    uint64 avg_bandwidth_bps = 4;
    uint32 avg_latency_ms = 5;
    float packet_loss_ratio = 6;
    
    // Behavioral metrics
    bool forwarded_correctly = 7;
    bool responded_to_build = 8;
    
    // Metadata
    uint64 observation_start = 9;   // Unix timestamp
    uint64 observation_end = 10;
    uint32 num_interactions = 11;
    
    bytes signature = 12;           // Ed25519 signature over fields 1-11
}
```

**Reputation Aggregation:**
```python
def calculate_reputation(sihp_address, attestations):
    if len(attestations) < 3:
        return 0.5  # Default neutral score
    
    # Weight recent attestations more heavily
    now = time.time()
    weighted_scores = []
    
    for att in attestations:
        age_days = (now - att.observation_end) / 86400
        time_weight = math.exp(-age_days / 30)  # Decay over 30 days
        
        # Combine metrics into single score
        performance = (
            att.uptime_ratio * 0.3 +
            min(att.avg_bandwidth_bps / 100_000_000, 1.0) * 0.2 +
            max(1.0 - att.avg_latency_ms / 1000, 0) * 0.2 +
            (1.0 - att.packet_loss_ratio) * 0.3
        )
        
        behavioral = (
            float(att.forwarded_correctly) * 0.5 +
            float(att.responded_to_build) * 0.5
        )
        
        score = performance * 0.7 + behavioral * 0.3
        weighted_scores.append(score * time_weight)
    
    return sum(weighted_scores) / sum(time_weight for _ in attestations)
```

---

## 7. Security Considerations

### 7.1. Threat Model

**Attacker Capabilities Assumed:**
- **Passive Adversary**: Can observe all network traffic
- **Active Adversary**: Can inject, modify, drop packets
- **Malicious Relays**: Up to 30% of relay nodes are adversarial
- **Global Adversary**: Can correlate timing across the network

**Security Goals:**
- **Anonymity**: Origin/destination unlinkable to observers
- **Integrity**: Packets cannot be modified undetected
- **Authenticity**: Source verification for all packets
- **Availability**: Resistant to DoS attacks

### 7.2. Attack Mitigation

**Timing Attacks:**
- **Random Delays**: Each relay adds 10-100ms random delay
- **Traffic Padding**: Send dummy packets to mask real traffic patterns
- **Batching**: Bundle packets to obscure individual message timing

**Sybil Attacks:**
- **Entry Guards**: Use consistent set of 3-5 entry nodes for 30 days
- **Proof-of-Work**: Require computational puzzle for DHT registration
- **DNRP Trust**: Only select relays with positive attestations from trusted peers

**Traffic Analysis:**
- **Constant-Rate Sending**: Pad traffic to maintain consistent rate
- **Decoy Traffic**: Send cover traffic during idle periods
- **Tunnel Rotation**: Frequently rebuild tunnels to break long-term analysis

**Denial of Service:**
- **Rate Limiting**: Max 1000 packets/second per source
- **Proof-of-Work**: Require small PoW for tunnel build requests
- **Resource Quotas**: Limit concurrent tunnels per node to 1000

### 7.3. Cryptographic Primitives

**Required Algorithms:**
- **Hashing**: BLAKE3 (256-bit output)
- **Symmetric Encryption**: AES-256-GCM
- **Asymmetric Encryption**: X25519 (key exchange)
- **Signatures**: Ed25519
- **Key Derivation**: HKDF-BLAKE3

**Key Rotation:**
- **Tunnel Keys**: Never rotated (tunnels are short-lived)
- **Long-term Identity Keys**: Rotated every 2 years (via SIKMP)
- **DHT Announcement Keys**: Rotated every 6 months

---

## 8. Performance Optimization

### 8.1. Tunnel Pool Management

Maintain pre-built tunnels to reduce connection latency:

```rust
struct TunnelPool {
    tunnels: HashMap<SIHPAddress, Vec<Tunnel>>,
    target_count: usize,  // e.g., 3 tunnels per destination
}

impl TunnelPool {
    async fn ensure_tunnels(&mut self, dest: SIHPAddress) {
        let current = self.tunnels.get(&dest).map_or(0, |v| v.len());
        
        if current < self.target_count {
            // Build new tunnels in background
            for _ in current..self.target_count {
                let tunnel = build_tunnel(dest).await;
                self.tunnels.entry(dest).or_default().push(tunnel);
            }
        }
        
        // Remove expired tunnels
        self.tunnels.get_mut(&dest).map(|tunnels| {
            tunnels.retain(|t| !t.is_expired());
        });
    }
}
```

### 8.2. Packet Pipelining

Send multiple packets before waiting for acknowledgment:

```rust
async fn send_pipelined(tunnel: &Tunnel, packets: Vec<STPPacket>) {
    let mut futures = Vec::new();
    
    for packet in packets {
        let encrypted = encrypt_packet(tunnel, packet);
        futures.push(network_send(tunnel.next_hop(), encrypted));
    }
    
    // Send all packets concurrently
    join_all(futures).await;
}
```

### 8.3. Bandwidth Estimation

Dynamically estimate available bandwidth:

```python
class BandwidthEstimator:
    def __init__(self):
        self.samples = []
        self.window_size = 100
    
    def record_transfer(self, bytes_sent, duration_seconds):
        bps = bytes_sent * 8 / duration_seconds
        self.samples.append(bps)
        
        if len(self.samples) > self.window_size:
            self.samples.pop(0)
    
    def estimate_bandwidth(self):
        if not self.samples:
            return 10_000_000  # Default 10 Mbps
        
        # Use 90th percentile to account for variability
        return percentile(self.samples, 0.9)
```

---

## 9. Implementation Checklist

**Core Functionality:**
- [ ] SIHP address generation and validation
- [ ] Ed25519 key pair management
- [ ] BLAKE3 hashing implementation
- [ ] Kademlia DHT client
- [ ] Tunnel path selection algorithm
- [ ] Multi-hop key exchange (X25519)
- [ ] Packet encryption/decryption (AES-256-GCM)
- [ ] Packet forwarding logic
- [ ] Tunnel expiry and cleanup
- [ ] SIHPCMP message handling

**Optimization:**
- [ ] Tunnel pool management
- [ ] Packet pipelining
- [ ] Bandwidth estimation
- [ ] Congestion detection

**Security:**
- [ ] Random delay injection
- [ ] Traffic padding
- [ ] Entry guard selection
- [ ] Rate limiting
- [ ] Replay protection

**Testing:**
- [ ] Unit tests for cryptographic functions
- [ ] Integration tests for tunnel building
- [ ] Load testing with 1000+ concurrent tunnels
- [ ] Security audits for timing leaks

---

## 10. Example Implementation Skeleton

```rust
// Main SIHP stack structure
pub struct SIHPStack {
    identity: NodeIdentity,
    dht_client: KademliaClient,
    tunnel_pool: Arc<Mutex<TunnelPool>>,
    routing_table: Arc<RwLock<RoutingTable>>,
    packet_handler: PacketHandler,
}

impl SIHPStack {
    pub async fn new(private_key: Ed25519PrivateKey) -> Self {
        let identity = NodeIdentity::from_private_key(private_key);
        let sihp_address = identity.sihp_address();
        
        let dht_client = KademliaClient::new(sihp_address).await;
        let tunnel_pool = Arc::new(Mutex::new(TunnelPool::new()));
        
        // Announce self to DHT
        dht_client.announce(identity.public_key()).await;
        
        Self {
            identity,
            dht_client,
            tunnel_pool,
            routing_table: Arc::new(RwLock::new(RoutingTable::new())),
            packet_handler: PacketHandler::new(),
        }
    }
    
    pub async fn send_packet(&self, dest: SIHPAddress, payload: Vec<u8>) {
        // Get or build tunnel
        let tunnel = self.tunnel_pool.lock().await
            .get_or_build_tunnel(dest).await;
        
        // Encrypt and send
        let encrypted = encrypt_onion_packet(&tunnel, payload);
        self.packet_handler.send(tunnel.next_hop(), encrypted).await;
    }
    
    pub async fn receive_loop(&self) {
        loop {
            let packet = self.packet_handler.receive().await;
            
            // Decrypt one layer
            if let Some(decrypted) = self.decrypt_layer(packet) {
                // Forward or deliver locally
                self.handle_decrypted(decrypted).await;
            }
        }
    }
}
```

---
