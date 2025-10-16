> Scope: **only** the Session Layer. All session protocols assume a functioning Transport Layer (STP/SUTP) and the presence of SIKMP identities / keys for long-term authentication. Time units are microseconds (us) unless specified.

---

# 1. Executive summary

The Session Layer is responsible for mutual authentication, key exchange, group key management, advanced credential verification, and automated feature negotiation. It sits directly above Transport and under Application, and its correctness and security properties (Perfect Forward Secrecy, authenticated keying, replay resistance, rekeying policies) are critical for everything above it.

Primary protocols:

- **SAP (Secure Authentication Protocol)** — TLS-equivalent: mutual handshake, authenticated key exchange, session key derivation, resumption.
    
- **GSP (Group Session Protocol)** — coordinated group key distribution & membership management.
    
- **IVP (Identity Verification Protocol)** — post-handshake advanced credential exchange (ZKPs, capability tokens).
    
- **SAFN (Secure Automated Feature Negotiation)** — post-handshake feature/version/capability negotiation.
    

---

# 2. Architecture & invariants

- **SAP-first**: No application-level session or data transfer may begin until SAP (or GSP where relevant) completes and yields `SessionKeys`.
    
- **Forward secrecy (PFS)**: All ephemeral key material is ephemeral (ECDHE / X25519) and combined with long-term signatures only for authentication; session keys are derived by an HKDF from ephemeral secrets and discarded on rekey.
    
- **Key separation**: SAP derives separate AEAD keys for transport-level AEAD vs. application sub-protocols (e.g., media SRTP keys).
    
- **Anti-replay & nonces**: All per-session nonces use explicit packet_seq and per-packet nonces derived from `SessionKeys`.
    
- **Session resumption & ticketing**: SAP supports secure resumption via encrypted session tickets bound to SIKMP identities.
    
- **Rekey**: Time-based and data-volume-based rekeying with negotiated grace period for in-flight packets.
    
- **Auditability**: Optional signed session transcripts for high-assurance use-cases (signed with SIKMP keys).
    

---

# 3. Common session primitives (code & types)

**File:** `session/src/common.rs`

```rust
// session/src/common.rs
use chacha20poly1305::XChaCha20Poly1305;
use hkdf::Hkdf;
use sha2::Sha256;
use rand_core::OsRng;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519Pub};

pub type SessionId = u64;
pub type Nonce24 = [u8;24];

#[derive(Clone)]
pub struct SessionKeys {
    pub aead_key: [u8;32],
    pub aead_nonce_base: [u8;32],
    pub info: Vec<u8>, // optional context info (e.g., peer SIHP)
}

impl SessionKeys {
    pub fn aead(&self) -> XChaCha20Poly1305 { XChaCha20Poly1305::new(&self.aead_key.into()) }
    pub fn derive_nonce(&self, packet_seq: u64) -> Nonce24 {
        // HKDF-derive 24 bytes from base + packet_seq
        let hk = Hkdf::<Sha256>::new(Some(&self.aead_nonce_base), &packet_seq.to_be_bytes());
        let mut out = [0u8; 24];
        hk.expand(b"sap-nonce", &mut out).expect("hkdf");
        out
    }
}
```

Notes:

- Use X25519 ephemeral ECDH for ECDHE.
    
- Use HKDF-SHA256 for PRF.
    
- Use XChaCha20-Poly1305 for AEAD unless AES-GCM is required for hardware acceleration.
    

---

# 4. SAP — Secure Authentication Protocol (TLS-equivalent)

## 4.1. Goals & threat model (precise)

- **Mutual authentication** of cryptographic identities (SIKMP-managed keys).
    
- **Authenticated key exchange** with PFS (ECDHE/X25519).
    
- **Key derivation** for transport and application subkeys via HKDF.
    
- **Mitigate man-in-the-middle, replay, and downgrade attacks.**
    
- **Support resumption** (session tickets) with careful anti-replay semantics.
    

Threats: active MITM, replay, identity spoofing, downgrade to weak ciphers, stolen transport keys. SAP prevents these through signed ephemeral authentication and version/cipher negotiation with strict policies.

## 4.2. High-level handshake (sequence)

1. **ClientHello** (STP/SUTP) — `client_eph_pub`, supported cipher suites, `session_ticket` (optional) for resumption, `nonce`.
    
2. **ServerHello** — `server_eph_pub`, selected cipher suite, `cert` (SIKMP identity / attestation), `nonce`, optional `session_ticket`.
    
3. **Auth** — each side sends `Auth` message: signature over handshake transcript and ephemeral pubkeys (`Sign(sk_longterm, transcript || eph_pub)`).
    
4. **Finished** — both sides compute session keys and exchange a MAC / HMAC over the transcript to confirm key derivation (similar to TLS Finished).
    
5. **(Optional) Resumption** — server issues `SessionTicket` encrypted with server-only key; client stores for future resumption attempts.
    

All messages are protected by transport AEAD if SAP is nested over an existing STP? No — SAP is the layer that establishes STP sessions: in our stack, SAP runs over STP/SUTP, so SAP messages are application payloads inside STP but must assume transport AEAD not yet established for session keys. Practically, SAP messages themselves are sent unencrypted at transport level but include signatures and ephemeral public keys; after SAP completes, STP uses derived keys for AEAD. However, in our architecture earlier STP required SAP to complete first — to avoid a bootstrap cycle, we assume SAP runs in the session layer _over_ STP but STP packets carry only routing info and are encrypted/authenticated by SIHP — so SAP can use STP reliable channel to exchange handshake messages in plaintext of STP payload, then STP switches to AEAD using derived keys. (Implementation note: STP must allow a mode whereby the SAP handshake messages are carried as authenticated payloads under SAP's signed ephemeral keys — previously we said STP requires SAP keys first; practically implement a small unauthenticated STP bootstrap or carry SAP in an outer SIHP channel. For the spec we define SAP runs over STP but STP payload during SAP handshake is treated as "SAP-protected" and not application data.)

> Implementation choice: run SAP messages as plaintext STP payloads but _always_ include signatures and anti-replay nonces; once keys derived, STP switches to AEAD using SAP keys.

## 4.3. Message formats (precise)

All handshake messages are CBOR encoded with explicit fields. Transcript ordering is canonical (lexicographic parsing of fields). Example Rust structs:

**File:** `session/src/sap/messages.rs`

```rust
// session/src/sap/messages.rs
use serde::{Serialize,Deserialize};

#[derive(Serialize,Deserialize)]
pub struct ClientHello {
    pub version: u8,
    pub supported_kex: Vec<String>, // e.g., ["X25519"]
    pub supported_aead: Vec<String>,// ["XChaCha20-Poly1305","AES-GCM"]
    pub client_eph_pub: Vec<u8>,    // X25519 public (32B)
    pub client_nonce: u64,          // random microsecond timestamp or random
    pub session_ticket: Option<Vec<u8>>, // for resumption
}

#[derive(Serialize,Deserialize)]
pub struct ServerHello {
    pub version: u8,
    pub selected_kex: String,
    pub selected_aead: String,
    pub server_eph_pub: Vec<u8>,
    pub server_nonce: u64,
    pub cert: Vec<u8>, // SIKMP identity cert / attestation
    pub session_ticket: Option<Vec<u8>>,
}

#[derive(Serialize,Deserialize)]
pub struct Auth {
    pub signer_pub: Vec<u8>, // long-term public key (SIKMP)
    pub signature: Vec<u8>,  // signature over canonical transcript
}

#[derive(Serialize,Deserialize)]
pub struct Finished {
    pub verification_tag: Vec<u8>, // HMAC over transcript using derived key
}
```

## 4.4. Key derivation (precise algorithm)

1. Ephemeral ECDH: `shared_secret = X25519(client_eph_priv, server_eph_pub)`.
    
2. Transcript: `transcript = H(ClientHello || ServerHello || Auth_client || Auth_server)` using SHA-256.
    
3. Derive master secret: `master = HKDF-Extract(salt=transcript, IKM=shared_secret)`.
    
4. Expand keys:
    
    - `client_write_key = HKDF-Expand(master, "sap client write", 32)`
        
    - `server_write_key = HKDF-Expand(master, "sap server write", 32)`
        
    - `nonce_base = HKDF-Expand(master, "nonce base", 32)`
        
    - `session_id = first_8_bytes(HKDF-Expand(master, "session id", 8))`
        
5. Both sides compute Finished tag = HMAC(master_finished_key, transcript).
    

This provides PFS (shared_secret ephemeral) and binds transcript (prevent MITM).

## 4.5. Authentication (precise)

- Each party signs the handshake transcript + their ephemeral public key using their **SIKMP** long-term private key: `sig = Sign(sk_longterm, transcript || eph_pub || role_string)`.
    
- Verify signature against SIKMP identity certificate chain.
    

## 4.6. Resumption & session tickets

- Server can issue `SessionTicket` encrypted under a server-only rotating key `ticket_key` (rotate daily).
    
- `SessionTicket = AEAD_Encrypt(ticket_key, session_state_serialized, ticket_nonce)` containing:
    
    - session_id, client_eph_pub (optional), selected ciphers, master_secret_wrapped.
        
- On resumption, client sends `ClientHello` with `session_ticket` and `client_eph_pub` optionally omitted; server unwraps ticket and may accept resumption (or fallback to full handshake). Resumption must produce new ephemeral keys (for PFS) if server policy requires.
    

Ticket encryption: AEAD with server key stored securely (rotate & rotate test windows).

## 4.7. Rekey & lifetime

- Session keys lifetime: default 1 hour or 1 GiB whichever first.
    
- Rekey triggered by:
    
    - Time-based (every 1 hour),
        
    - Data volume (1 GiB),
        
    - Explicit `KEY_UPDATE` message (STP control stream with SAP-level signature).
        
- Rekeying uses fresh ephemeral ECDHE and proceeds similarly to handshake but using current session keys to authenticate the request. The exchange must avoid rollback attacks and ensure no reuse of older keys.
    

## 4.8. Error codes & failure modes

|Code|Name|Meaning|
|--:|---|---|
|0x01|BAD_SIGNATURE|signature verification failed|
|0x02|UNSUPPORTED_KEX|requested kex not supported|
|0x03|VERSION_MISMATCH|incompatible versions|
|0x04|TICKET_INVALID|session ticket invalid or expired|
|0x05|AUTH_FAILURE|generic auth failure|

On fatal errors, abort SAP handshake and optionally issue `Alert` message.

## 4.9. Anti-replay & DoS mitigations

- Nonces in ClientHello/ServerHello must be high-entropy; servers rate-limit new handshake initiations.
    
- Handshake transcript must include nonces and timestamps and be used in HMAC to prevent replay.
    
- Optional proof-of-work or capability tokens required for anonymous or unauthenticated heavy clients to reduce DoS.
    

## 4.10. Example code: compact SAP handshake (Rust sketch)

**File:** `session/src/sap/handshake.rs`

```rust
// session/src/sap/handshake.rs (abridged)
use x25519_dalek::{EphemeralSecret, PublicKey as X25519Pub};
use rand_core::OsRng;
use hkdf::Hkdf;
use sha2::Sha256;
use chacha20poly1305::XChaCha20Poly1305;
use crate::common::{SessionKeys};
use crate::sap::messages::{ClientHello, ServerHello, Auth, Finished};
// pseudo transport send/recv functions: send_stp(payload) / recv_stp() -> payload

pub fn client_initiate(supported_kex: &[&str]) -> (ClientHello, EphemeralSecret) {
    let eph = EphemeralSecret::new(OsRng);
    let eph_pub = X25519Pub::from(&eph);
    let ch = ClientHello {
        version: 1,
        supported_kex: supported_kex.iter().map(|s| s.to_string()).collect(),
        supported_aead: vec!["XChaCha20-Poly1305".into()],
        client_eph_pub: eph_pub.as_bytes().to_vec(),
        client_nonce: rand::random(),
        session_ticket: None,
    };
    (ch, eph)
}

pub fn derive_session_keys(shared_secret: &[u8], transcript: &[u8]) -> SessionKeys {
    let hk = Hkdf::<Sha256>::new(Some(transcript), shared_secret);
    let mut aead_key = [0u8;32];
    hk.expand(b"sap aead key", &mut aead_key).unwrap();
    let mut nonce_base = [0u8;32];
    hk.expand(b"sap nonce base", &mut nonce_base).unwrap();
    SessionKeys { aead_key, aead_nonce_base: nonce_base, info: transcript.to_vec() }
}
```

This sketch shows core operations; a full implementation must perform CBOR serialization, signature operations (SIKMP keys), and handshake state machine with retransmits.

## 4.11. Observability

- `sap_handshakes_total`, `sap_handshake_failures_total`, `sap_rekeys_total`, `sap_resumptions_total`.
    

## 4.12. Suggested files

- `session/src/sap/mod.rs`, `session/src/sap/messages.rs`, `session/src/sap/handshake.rs`, `session/src/sap/tickets.rs`
    

---

# 5. GSP — Group Session Protocol

## 5.1. Purpose (precise)

Efficient multi-party group key management enabling secure group messaging / conferencing with forward/backward secrecy on membership changes. Designed to support group sizes from small chats to large conference calls. GSP expects pairwise SAP sessions to exist between coordinator and each member.

Two main models supported:

- **Coordinator-based (simple)**: Coordinator negotiates pairwise SAP with each member, then encrypts a symmetric group key to each member using their pairwise session keys.
    
- **Tree/ratchet-based (advanced)**: Use tree-based group key structures (e.g., similar to MLS principles) for scalable membership changes with fewer encryptions.
    

This spec spells out the coordinator-based flow (simpler to implement) and a recommended tree-based extension for scale.

## 5.2. Security goals

- Confidentiality of group messages (group key).
    
- **Forward secrecy**: Past members cannot decrypt messages after removal — requires key rotation on membership change.
    
- **Backward secrecy**: New members cannot decrypt past messages — coordinator must rotate key on join.
    
- **Membership authenticity**: membership lists signed by coordinator and optionally endorsed by members.
    

## 5.3. Basic coordinator-based flow (precise)

Assumptions: coordinator `C` has pairwise SAP session established with each member `Mi`. For each group `G`:

1. **CreateGroup**: `C` generates `group_id` (128-bit random), `group_key` (256-bit symmetric), `policy` (e.g., encryption algorithms, retention).
    
2. `C` sends `GroupCreate` to each member `Mi`:
    
    - `GroupCreate { group_id, group_key_enc }` where `group_key_enc = AEAD_Encrypt(k_pairwise_MI, group_key || metadata)`; include signature from `C` over `group_id || metadata`.
        
3. Each `Mi` acknowledges receipt with `GroupCreateAck`.
    
4. Group messages are then encrypted with `group_key` and multicast (via STP if small group, or via SMTPT multipath for large groups).
    
5. **Membership changes**:
    
    - **Add**: Coordinator adds `M_new` by encrypting current `group_key` to `M_new` and optionally rotates `group_key` if backward secrecy required.
        
    - **Remove**: Coordinator rotates `group_key` (generate new key), delivers `new_group_key_enc` to remaining members, and publishes a signed `MemberRemoved` event. Old key must be deleted; ensure immediate key usage on rotation boundary.
        

**Rotation semantics**:

- Use `epoch` numbers encoded in messages: `epoch++` on every key rotation.
    
- Group messages include `epoch` so recipients can select correct key for decryption.
    

## 5.4. Message types (precise)

**File:** `session/src/gsp/messages.rs`

```rust
#[derive(Serialize,Deserialize)]
pub struct GroupCreate {
    pub group_id: [u8;16],
    pub epoch: u64, // start at 0
    pub algorithm: String, // "XChaCha20-Poly1305"
    pub group_key_enc: Vec<u8>, // AEAD ciphertext per recipient (sent individually)
    pub metadata: Vec<u8>, // group name, policy
    pub signature: Vec<u8>, // coordinator SIKMP signature over group_id||epoch||metadata
}

#[derive(Serialize,Deserialize)]
pub struct GroupMsg {
    pub group_id: [u8;16],
    pub epoch: u64,
    pub sender: Vec<u8>, // sender SIHP
    pub plaintext_nonce: u64, // optional sequence for freshness
    pub ciphertext: Vec<u8>, // AEAD under group_key
    pub mac: Vec<u8>,
}
```

Note: `group_key_enc` will be different for each recipient (encrypted with their pairwise session key).

## 5.5. Group key distribution — code sketch

**File:** `session/src/gsp/distribution.rs`

```rust
// coordinator encrypting group key for member using pairwise session keys:
pub fn encrypt_group_key_for_member(group_key: &[u8;32], pairwise_keys: &SessionKeys, group_id: [u8;16], epoch:u64) -> Vec<u8> {
    let mut plaintext = vec![];
    plaintext.extend_from_slice(group_key);
    plaintext.extend_from_slice(&group_id);
    plaintext.extend_from_slice(&epoch.to_be_bytes());
    // AEAD encrypt with pairwise key
    let aead = pairwise_keys.aead();
    let nonce = pairwise_keys.derive_nonce(rand::random()); // per-message nonce derivation
    aead.encrypt(&nonce.into(), &plaintext).expect("encrypt")
}
```

## 5.6. Advanced: tree-based / MLS-like option (summary)

- Use tree key structures to reduce encryptions on membership changes. Each member holds path secrets; rotation affects only O(log N) encrypted nodes.
    
- Implement later as GSPv2 if large groups are required.
    

## 5.7. Membership proofs & audit

- Coordinator publishes signed membership snapshots to `group_id` via SCASS (optional) for auditability.
    

## 5.8. Observability

- `gsp_groups_created`, `gsp_members_added`, `gsp_members_removed`, `gsp_epoch_rotations`.
    

## 5.9. Suggested files

- `session/src/gsp/mod.rs`, `session/src/gsp/messages.rs`, `session/src/gsp/distribution.rs`
    

---

# 6. IVP — Identity Verification Protocol (post-SAP advanced verification)

## 6.1. Purpose (precise)

IVP runs after SAP to request and verify advanced credentials or proofs from peers without revealing unnecessary identity information. Typical uses:

- Zero-Knowledge Proofs (ZKPs) of membership (e.g., "I'm a member of group X" without revealing member id).
    
- Capability/exemption tokens for access control (e.g., proof of past payment).
    
- Attribute verification with minimal disclosure.
    

IVP is intentionally modular: it defines a small interactive protocol and hooks to plug in different ZKP primitives (Sigma protocols, Schnorr NIZKs, zk-SNARKs, etc).

## 6.2. Modes

- **Interactive proof**: verifier sends `Challenge`, prover responds with `Response` (Sigma protocol).
    
- **Non-interactive proof**: prover sends `NIZK` (Fiat–Shamir) with signature and optional public inputs.
    
- **Token exchange**: verifier issues short-lived capability tokens signed by a trusted authority; prover presents token.
    

## 6.3. Message patterns (precise)

- `VerifyRequest { id: u128, proof_type: String, public_params }`
    
- `Challenge { id, challenge_bytes }`
    
- `ProofResponse { id, response_bytes }`
    
- `VerifyResult { id, ok:bool, metadata }`
    

IVP must always be bound within the SAP session context — include `session_id` and `transcript` binding to prevent replay across sessions.

## 6.4. ZKP example: Schnorr non-interactive proof (Fiat–Shamir) sketch

**Use case**: Prove knowledge of discrete log x for public key `P = g^x` without revealing x.

Implementation notes: For groups like ed25519, use libsodium/ed25519/schnorr variants if available. For sketch:

- Prover:
    
    1. Choose random `r`, compute `R = g^r`.
        
    2. Compute challenge `c = H(transcript || R || public_input)`.
        
    3. `s = r + c * x`.
        
    4. Send `(R, s)`.
        
- Verifier:
    
    1. Compute `c = H(transcript || R || public_input)`.
        
    2. Verify `g^s == R * P^c`.
        

This is a NIZK via Fiat–Shamir.

**File:** `session/src/ivp/schnorr.rs` (sketch)

```rust
// pseudocode sketch; use curve25519-dalek or ed25519-dalek in real impl
pub fn schnorr_prove(x: Scalar, transcript: &[u8], pubkey: Point) -> (Point, Scalar) {
    let r = Scalar::random(&mut OsRng);
    let R = &r * &GENERATOR;
    let c = hash_to_scalar(transcript, &R, &pubkey);
    let s = r + c * x;
    (R, s)
}
```

## 6.5. Privacy & selective disclosure

- IVP supports **selective disclosure** by returning only boolean or limited attributes.
    
- Verifier may run a challenge that only reveals an attribute predicate (e.g., "member_of(group_X) == true") rather than the underlying identity.
    

## 6.6. Token / capability exchange

- Capability tokens are JWT-like but signed by SIKMP-authority and include `scope`, `expiry_us`, `nonce`.
    
- Token validation includes signature verification and revocation checks (via SIKMP revocation lists or SCASS).
    

## 6.7. Auditing & logging

- Do not log full proofs; log that a proof of type X was verified for session_id Y and result (OK/FAIL).
    
- For high assurance, optionally store proof validation attestations in SCASS.
    

## 6.8. Observability

- `ivp_proofs_verified_total`, `ivp_proofs_failed_total`, `ivp_token_issuances_total`.
    

## 6.9. Suggested files

- `session/src/ivp/mod.rs`, `session/src/ivp/schnorr.rs`, `session/src/ivp/token.rs`
    

---

# 7. SAFN — Secure Automated Feature Negotiation

## 7.1. Purpose (precise)

Run immediately after SAP completes to negotiate supported features, versions, and optional extensions between two peers (e.g., compression algorithms, StarText module versions, experimental capabilities). SAFN ensures compatibility without human intervention and enables graceful version fallback.

## 7.2. Design goals

- Deterministic negotiation: both sides compute same result.
    
- Idempotent: re-running SAFN yields same outcome unless version lists change.
    
- Extensible: supports TLV options for future features.
    
- Secure: negotiation messages are bound to the SAP session (include `session_id`) and signed using session keys (HMAC) to prevent MITM altering negotiation.
    

## 7.3. Message formats (precise)

**File:** `session/src/safn.rs`

```rust
#[derive(Serialize,Deserialize)]
pub struct FeatureAdvert {
    pub features: Vec<String>, // e.g., ["compression=zstd/1.5","startext=2.1"]
    pub priorities: Option<Vec<u8>>, // optional priority list parallel to features
    pub version: u8,
    pub nonce_us: u64,
    pub supported_transports: Vec<String>,
}

#[derive(Serialize,Deserialize)]
pub struct FeatureSelect {
    pub selected: Vec<String>, // agreed feature strings
    pub fallback_order: Vec<String>, // if negotiation includes multiple options
    pub signature: Vec<u8>, // HMAC over transcript using session keys
}
```

## 7.4. Deterministic negotiation algorithm (precise)

1. Each peer sends `FeatureAdvert`.
    
2. Both peers compute intersection `I = Local.features ∩ Remote.features`.
    
3. If `I` is empty and fallback rules exist, compute `I_fallback` by parsing feature levels; else negotiation fails.
    
4. For features with multiple versions (e.g., `compression=zstd/1.5` vs `zstd/1.4`), pick highest mutual version unless configured otherwise.
    
5. If multiple equivalent candidates exist, use priority vectors if provided. If tie, apply deterministic tie-breaker: lexicographic of peer SIHP pubkey or session_id.
    
6. Produce `FeatureSelect` with selected features, HMAC-signed using SAP-derived `negotiation_key = HKDF(master, "safn-key")`.
    

This ensures both sides arrive at identical `selected` lists.

## 7.5. TLV extensions & experimental flags

- Features encoded as stable strings with optional params: `feature_name,param1=val,param2=val`.
    
- TLV allows new fields without breaking older implementations: unknown TLVs are safely ignored.
    

## 7.6. Security

- `FeatureSelect` must be HMAC-signed (or AEAD) to prevent MITM modification after SAP handshake.
    
- If negotiation fails, peers may fall back to conservative defaults (e.g., no compression).
    

## 7.7. Observability & metrics

- `safn_negotiations_total`, `safn_failures_total`, `safn_selected_feature_counts`.
    

## 7.8. Suggested files

- `session/src/safn/mod.rs`, `session/src/safn/negotiator.rs`
    

---

# 8. Session Layer: Timers, Resilience & Best Practices

## 8.1. Timers

- Handshake timeout: 30s default, exponential backoff for retries.
    
- Ticket lifetime: server-side encrypted ticket rotation 24h; ticket expiry 7 days optional subject to policy.
    
- Rekey interval: default 1h or 1 GiB transferred.
    
- IVP challenge window: 60s default for interactive proofs.
    

## 8.2. Replay & anti-replay

- Bind all IVP proofs and SAFN messages to `session_id` and handshake transcript hash.
    
- Maintain anti-replay windows for critical messages (e.g., `Auth`, `Finished`, `KEY_UPDATE`) — reject duplicates.
    

## 8.3. Logging & sensitive data

- Never log raw secrets or private keys.
    
- Log handshake events, failures, and rekey events with direction, session_id, and peer SIHP.
    

## 8.4. Backwards compatibility & versioning

- Include `version` field in SAP/GSP/IVP/SAFN messages.
    
- When encountering unknown versions, send `VERSION_NEGOTIATE` error with supported versions.
    

## 8.5. Metrics (summary)

- `session_sap_handshakes`, `session_sap_resumptions`, `session_sap_rekeys`
    
- `session_gsp_groups`, `session_gsp_rotations`
    
- `session_ivp_verified`, `session_ivp_failed`
    
- `session_safn_negotiations`
    

---

# 9. File layout (session crate) & tests checklist

```
session/
├─ Cargo.toml
└─ src/
   ├─ lib.rs
   ├─ common.rs
   ├─ sap/
   │  ├─ mod.rs
   │  ├─ messages.rs
   │  ├─ handshake.rs
   │  └─ tickets.rs
   ├─ gsp/
   │  ├─ mod.rs
   │  ├─ messages.rs
   │  └─ distribution.rs
   ├─ ivp/
   │  ├─ mod.rs
   │  ├─ schnorr.rs
   │  └─ token.rs
   ├─ safn/
   │  ├─ mod.rs
   │  └─ negotiator.rs
   └─ tests/
      ├─ sap_handshake.rs
      ├─ gsp_rotation.rs
      ├─ ivp_schnorr.rs
      └─ safn_negotiation.rs
```

**Tests:**

- SAP handshake full roundtrip: client/server create shared keys and verify finished tags.
    
- SAP resumption: client obtains ticket and later resumes.
    
- GSP: coordinator creates group, distributes keys, rotates on removal; verify forward/backward secrecy in test harness.
    
- IVP: Schnorr proof creation & verification unit tests.
    
- SAFN: two peers with overlapping & non-overlapping features compute deterministic selected set.
    

---

# 10. Implementation notes & recommendations

- **Prefer standard, well-reviewed crypto libraries** (x25519-dalek, ed25519-dalek, chacha20poly1305, hkdf, sha2).
    
- **Canonical transcript**: use canonical CBOR (deterministic) for transcript hashing to avoid cross-library inconsistencies.
    
- **Signature algorithms**: SIKMP long-term keys should be Ed25519 or ECDSA with clear policy; signatures must be verifiable by remote.
    
- **Avoid custom crypto**: reuse standardized protocols and patterns (Ephemeral ECDHE + Signature + HKDF).
    
- **Session ticket key management**: rotate ticket encryption keys daily and maintain a small overlap window for decryption during rotation.
    
- **Testing**: instrument test vectors for handshake transcripts and derived keys to guard against implementation errors.
    

---

# 11. Next steps — what I can produce now

I can generate any of the following as a full, compile-ready Rust file (with `Cargo.toml` if you want the crate skeleton). Pick one (or several) and I will produce it next:

- `session/src/sap/messages.rs` + `session/src/sap/handshake.rs` (complete SAP client & server handshake implementation skeleton, including derive_session_keys)
    
- `session/src/sap/tickets.rs` (session ticket encrypt/decrypt, key rotation)
    
- `session/src/gsp/distribution.rs` (coordinator-based group key distribution + sample tests for join/remove)
    
- `session/src/ivp/schnorr.rs` (complete Schnorr proof + verify using `curve25519-dalek` or `ed25519-dalek`)
    
- `session/src/safn/negotiator.rs` (deterministic negotiation algorithm + unit tests)
    

Tell me which file you want first and I will generate the full source in the next reply.