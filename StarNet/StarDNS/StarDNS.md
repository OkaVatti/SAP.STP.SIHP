# Executive summary

**StarDNS** is the name/registration system and resolver ecosystem for StarNet. It replaces DNS with a censorship-resistant, identity-bound, blockchain-anchored naming system that resolves `.star` names (and other TLD-like namespaces) to StarNet resources: SIHP addresses, SCASS content, service records (SRV), SIKMP identities, and rich metadata. Names are **NFTs anchored on a lightweight registry chain**, with ephemeral or permanent record state stored off-chain in SCASS but cryptographically signed and verifiable. StarDNS integrates tightly with **SAP** (authentication), **STP/SUTP** (transport), **SIHP** (routing/addresses), **SIKMP** (identity), **DNRP** (reputation), **SVTP** (payments), and **SCASS** (content storage).

Key distinguishing attributes:

- **Ownership = NFT**: Ownership and transfer are on-chain (non-censorable), while records are signed by the owner.
    
- **Privacy-first resolution**: resolver queries can be routed anonymously via SIHP tunnels and authenticated via SAP.
    
- **Delegation & Service Binding**: first-class SRV/SMPT/SMSG bindings to SIHP addresses and service manifests.
    
- **Registrar & Marketplace**: registration, auctions, transfers, escrow, and secondary markets using SVTP and on-chain records.
    
- **Advanced features**: blind auctions, ZKP-based private registration, multi-signature ownership, pre-signed revocations, time-based leasing, and dynamic service discovery.
    

---

# Where StarDNS fits in the stack

```
Applications (SHTP, SMSG, SMTP)        ← use names like alice.star, mail:alice@domain.star
     ↑
StarDNS Resolver (local or remote) — returns SIHP addresses, SRV, SCASS manifests
     ↑
SNS / Registrar (anchoring & NFT registry on-chain) — records signed & stored in SCASS
     ↑
SIHP (routing) / SAP (auth) / STP (control transport) / SUTP (fast datagrams)
```

- The **registry** (on-chain) stores immutable ownership / transfer proofs (NFT token IDs and pointers to authoritative metadata).
    
- **Resolvers** fetch records signed by the current owner from SCASS (or from authoritative resolvers over STP) and validate signatures against on-chain ownership.
    
- **Registrar** implements marketplace rules and manages minting/auctions and optional KYC policy hooks.
    

---

# Core concepts & terminology (precise)

- **Name**: `label.star` or `sub.label.star`. Names are human-readable strings normalized using Unicode Nameprep or a StarText-safe canonicalization.
    
- **Owner**: the current owner (SIHP public key) of the name NFT.
    
- **Record Set (RRS)**: collection of records for a name (A, SRV, TXT, CERT, MAIL, etc.). RRS is signed by the owner.
    
- **Authoritative resolver**: node(s) designated by owner whose signed RRS are canonical (often the owner’s STP server or distributed mirrors).
    
- **Registrar**: service that mints NFTs (registers names) and handles lifecycle operations (renew, transfer).
    
- **Registrar policy**: per-root configuration (fees, auctions, reserved names).
    
- **Ticket / Pre-signed Update**: a signed, time-limited token allowing delegated updates or emergency revocation.
    
- **Delegation**: owner can delegate subdomains by signing a delegation record pointing to another SIHP holder.
    

---

# Data model (exact / canonical types)

All records are represented as CBOR/Protobuf objects. Example canonical JSON-like schema for a record set:

```json
{
  "name": "alice.star",
  "owner_sihp": "0xABCD... (public key bytes)",
  "nonce": 42,                      // monotonic for updates
  "ttl": 3600,                      // suggested cache TTL
  "records": [
    { "type": "A", "value": "SIHP:0x1234...", "priority": 0 },
    { "type": "SRV", "value": { "service":"_shtp", "priority":10, "weight":5, "port":800, "target":"host1.star" } },
    { "type": "TXT", "value": "v=starmeta;desc=Alice's .star" },
    { "type": "CERT", "value": { "sikmp_pub": "0x....", "usage":"pin" } },
    { "type": "MAIL", "value": { "inbox":"mail.alice.star", "relay":"mx1.star" } }
  ],
  "signature": "0xSIGNATURE"   // SIKMP signature with owner key over the canonical serialization
}
```

- `nonce` increments with every RRS update — used to detect replay and ensure monotonic updates.
    
- `signature` is an Ed25519 (or other SIKMP-approved) signature of the canonical serialization (deterministic CBOR) of the RRS object.
    

On-chain NFT record (simplified):

```solidity
struct NameNFT {
    bytes32 name_hash;   // hash of normalized label
    address owner;       // reference to SIHP owner registry (on-chain identity mapping)
    uint256 minted_at;
    bytes32 metadata_ptr; // pointer (SCASS hash) to authoritative RRS or registrar info
}
```

The on-chain NFT contains only ownership and pointer metadata; the actual RRS payload is stored off-chain (SCASS) but signed by owner.

---

# Registration / Registrar flows (step-by-step)

I’ll present several flows: **normal registration**, **auction/vanity blind registration**, **transfer**, **update**, **revocation & emergency reclaim**.

### Flow A — Standard registration (simple)

1. **Discover root & registrar policy**: client queries a root resolver (or the SNS root) to find registrar endpoints and fees.
    
2. **Availability check**: client queries registrar (STP) `CheckAvailability(name)`.
    
3. **Payment**: client uses **SVTP** to pay registration fee or lock funds in escrow (escrow flow). Payment proof or receipt returned.
    
4. **Minting**:
    
    - Registrar verifies payment, then mints NFT on registry chain `tx = register(name_hash, owner_pubkey, metadata_ptr)`.
        
    - Registrar publishes initial authoritative RRS (signed by owner) in SCASS and writes `metadata_ptr` to on-chain NFT.
        
5. **Propagation**: registrar announces new name via DNRP gossip and updates SNS root pointers.
    
6. **Client verifies**: client sees on-chain tx + fetches signed RRS from SCASS, verifies signature against `owner_pubkey`.
    

### Flow B — Blind auction (vanity / privacy)

1. Registrar opens auction window for premium name.
    
2. Participants submit **blinded bids** (hashes) and commit deposits.
    
3. Reveal phase: bidders reveal bids and randomness; highest bidder wins.
    
4. Winner pays final price via SVTP; registrar mints NFT and stores metadata.
    

Blind auctions prevent frontrunning and name-squatting.

### Flow C — Transfer between users

1. Owner initiates transfer via on-chain `transfer(NFT, new_owner_pub)`, optionally using escrow or payed transfer.
    
2. Registrar / chain confirms tx; resolvers now find `owner` changed.
    
3. New owner publishes signed RRS (or reuse old RRS) and updates SCASS metadata pointer.
    

Transfers are atomic on-chain.

### Flow D — Update records (owner-run)

1. Owner constructs new RRS with incremented `nonce` and signs it.
    
2. Owner uploads RRS to SCASS (get `scass_hash`).
    
3. Owner calls `UpdateMetadataPointer(name_hash, scass_hash)` on-chain (optional) or publishes to authoritative resolver over STP with `UpdateRRS` signed with owner key.
    
    - Two modes:
        
        - **On-chain pointer update** (authoritative but slower due to chain latency).
            
        - **Off-chain signed RRS publication**: owner publishes signed RRS via their authoritative STP server; resolvers fetch and verify signature and optionally cache.
            
4. Resolvers validate owner signature and `nonce`; if valid, new RRS becomes authoritative.
    

**Design choice**: Using signed off-chain RRS reduces chain write costs and latency; the chain is used for ownership anchors and contested transfers.

### Flow E — Emergency revocation / pre-signed revocation

- Owners may create a **pre-signed revocation certificate** (`revoke_cert`) signed by the owner and stored off-chain or on-chain; this allows recovery if owner private keys are compromised (e.g., store revocation with multi-sig or time-lock).
    
- Registrar accepts `revoke_cert` when presented with required proofs (time-lock expiry, multi-sig).
    

---

# Resolution flow (how name -> resource happens) — step-by-step

We present the canonical resolver algorithm, intended to be deterministic and secure.

1. **Client query**: application asks local resolver for `alice.star` record `A` or `SRV`.
    
2. **Local cache**: check cache and TTL; if valid return.
    
3. **Root & registrar lookup**:
    
    - Local resolver may consult **root index** stored in SCASS or query root resolvers via STP (discovered via bootstrap list).
        
4. **Find authoritative resolver(s)** for `domain.star`:
    
    - Use on-chain NFT metadata pointer (if cached) to get authoritative SCASS URL or STP endpoint.
        
    - If missing, query SNS root for registrar info (STP), or consult DNRP for recommended nodes.
        
5. **Fetch RRS**:
    
    - Fetch signed RRS from authoritative resolver over STP or directly from SCASS (faster if cached).
        
    - Validate `signature` against `owner_pubkey`. Verify `nonce` monotonic and signature chain.
        
    - Optionally check on-chain NFT owner to ensure owner in RRS matches chain (fast read from chain RPC).
        
6. **Return record**: if signature and owner match, return to client. Cache per TTL.
    
7. **Fallback & data integrity**:
    
    - If RRS signature missing or invalid, resolver should check on-chain pointer/tx and request owner to re-publish (or treat as NXDOMAIN).
        
8. **Negative caching**: standardized negative TTLs; invalid records are negative-cached but with short TTL to allow owner to remediate.
    

Resolvers should use SAP for authenticating the administrative channels, and can optionally require client SAP sessions to provide access to private records.

---

# Record types (complete & StarNet-specific)

StarDNS supports standard-like and StarNet-specific record types:

- `A` — maps to SIHP address (primary)
    
    - `{ "type":"A", "value":"SIHP:0x..." }`
        
- `SRV` — service discovery
    
    - `{ "type":"SRV", "service":"_shtp", "target":"host.star", "port":800, "priority":10, "weight":5 }`
        
- `TXT` — free text metadata (e.g., verification tokens)
    
- `CERT` — SIKMP certificate pinning: `{sikmp_pub, usage}`
    
- `MX`/`MAIL` — mailbox delegation: `{inbox, relay}` (SMTP uses this)
    
- `CNAME` — alias (maps name to another name) but strongly discouraged for root names in StarDNS design (use delegation instead)
    
- `SCASS` — content pointer: `{ content_hash, content_type, integrity_proof }` — used by SAMSP, SDIP
    
- `DNRP-ATTR` — reputation hints (signed attestations) to guide resolver choice
    
- `POLICY` — registrar-specified policy (e.g., require KYC for subdomain)
    
- `DELEGATION` — explicit delegation record: points to another SIHP public key / authoritative resolver endpoint
    
- `ENC-TXT` — encrypted text recorded that only designated parties (via SIKMP) can decrypt (for private data)
    

All record payloads must be canonicalized and the owner must sign the canonical serialization.

---

# Security & validation (precise rules)

- **Canonical verification**: resolvers MUST verify `signature` over deterministic serialization (canonical CBOR) with owner SIKMP key.
    
- **Chain-of-trust**: resolvers optionally cross-check `owner_pubkey` against the on-chain NFT registry record (fast chain RPC or light client verification).
    
- **Replay protection**: `nonce` field must increase; resolvers reject records with older `nonce` unless accompanied by valid on-chain pointer change.
    
- **Delegation**: delegation must include a signed delegation object by the parent owner; delegated owner then signs RRS for subdomain.
    
- **Private records**: encrypted RRS entries use ephemeral symmetric keys shared via SAP/GSP or pre-shared keys. Resolvers must not reveal encrypted blobs to unauthorized clients.
    
- **Bootstrapping**: resolvers ship with hard-coded root pointers (trust anchors) and a list of root registrar public keys (on-chain root validators). Root rotation must be multi-signature and announced on-chain.
    

---

# Resolver network & P2P behavior

- Resolvers form a **peer-to-peer overlay** using DNRP for reputation and SIHP for routing. Key behaviors:
    
    - **Gossip**: authoritative resolvers (owner-run) announce updates via DNRP gossip so other resolvers can prefetch high-demand records.
        
    - **Discovery**: clients discover resolvers via SNS root or local configuration; DNRP can recommend resolvers based on latency, reputation, and privacy policy.
        
    - **Privacy-resolvers**: offer privacy-preserving resolution: client sends encrypted query tunneled through SIHP to a resolver; resolver returns signed record (no metadata leak to intermediate relays).
        
    - **Oblivious resolution**: optionally use ODoH-like patterns where resolver is split between a front-end and resolution backend to hide client identity.
        
    - **Caching & TTL**: standard TTL semantics with negative caching rules.
        
    - **Zone transfer equivalent**: authoritative resolvers supporting `AXFR`-like transfers over STP for large delegations; authenticated by owner.
        

---

# QoL & unique features

Some features that make StarDNS better than legacy DNS:

### 1. Identity-bound names

Names are strictly tied to SIKMP identities; ownership transfers are atomic and auditable on-chain.

### 2. Signed RRS + offline verification

Clients can verify signature without querying chain; offline verification later reconciles with on-chain owner record.

### 3. Seamless service discovery (SRV → SIHP)

Applications can directly route to services by SRV records that contain SIHP addresses and service metadata (no separate port mapping).

### 4. Private (encrypted) records

Owners can publish encrypted records accessible only to authorized parties via SIKMP keys or ephemeral SAP sessions — great for private service endpoints, per-user settings, or hidden inboxes.

### 5. Lease & time-limited names

Support for **short-lived leases** (e.g., `dev-XXXXX.star`) that expire and return to pool automatically — useful for ephemeral tenants and test environments.

### 6. Blind auctions & privacy-preserving registration

Blind auctions prevent front-running; ZKP-based private ownership flows allow users to register without revealing identity until they want to.

### 7. Multi-signature & shared ownership

Names can be owned by multisig wallets or governance groups (useful for projects & organizations).

### 8. Registrar policies & delegated trust

Root registrars can define policies (KYC, restricted names, reserved lists). Delegation of authority is first-class.

### 9. Marketplace & transfer primitives

Integrated marketplace for buying/selling names, cross-chain transfers, escrow via SVTP, and programmatic auctions.

### 10. Integration with app-level features

- **Mail**: MX/Mail records map to SMTP relays in StarNet (secure, end-to-end).
    
- **Service health**: SRV records have health metadata; resolvers can consult DNRP for current health and pick healthy relays.
    

---

# Registrar economics & governance

- **Fee model**: flat fee + periodic renewal or one-time purchase; premium names via auctions.
    
- **Payment mechanics**: use **SVTP** for payments; registrar can accept multiple currencies via adapters.
    
- **Governance**:
    
    - Root operators managed by on-chain multisig or DAO.
        
    - Dispute resolution via arbitration smart contract and optional community governance; appeals cause name freezes until resolved.
        
- **Anti-squatting**: implemented via auctions and dynamic pricing; reserved names maintained by root governance.
    

---

# Interoperability & migration

- **Bridging legacy DNS**: StarDNS can map delegated DNS zones into `.star` via TXT or SCASS manifest import. Tools are provided to import DNS zones and generate SCASS-backed RRS and owner tokens.
    
- **DNS records compat**: support for common DNS records (A/AAAA/CNAME/SRV/TXT) plus StarNet-specific ones.
    
- **Resolvers**: support a compatibility mode for traditional DNS clients via gateways that translate queries (but these gateways are best-effort and should not be used for security-critical uses).
    

---

# Governance, trust & root rotation

- **Root system**: root zone (the `.star` root) is anchored to a set of root operator identities registered on-chain. Root operator set rotation is a multi-party on-chain governance event requiring threshold signatures.
    
- **Trust anchors**: resolvers include root operator public keys; rotation event includes signed manifest placed on chain/SCASS and advertised via DNRP.
    

---

# Privacy & censorship-resistance details

- **Anonymized queries**: use SIHP multi-hop tunnels; the resolver cannot learn client network identity.
    
- **Oblivious designs**: combine proxy front-ends and back-end resolvers for query obliviousness.
    
- **Distributed roots & mirrors**: no single point-of-failure; owner updates are anchored on-chain so censoring a single mirror does not remove name.
    
- **Name takedown policy**: only owner or governance (via on-chain dispute resolution) can force changes; emergency freeze possible but audited on-chain.
    

---

# Examples: concrete usage & pseudo-API

### Register programmatically (pseudo-Rust)

```rust
// 1. Check availability
let avail = registrar.check_availability("alice.star").await?;

// 2. Pay fee via SVTP
let payment_proof = svtp.pay(&invoice).await?;

// 3. Mint
let rrs = build_rrs(...); // signed RRS by owner SIKMP key
let scass_hash = scass.put(&rrs).await?;
let tx = registrar.mint("alice.star", owner_pubkey, scass_hash, payment_proof).await?;

// 4. Wait for chain confirmation & use
```

### Resolve name (client resolver logic)

```rust
// Resolve name:
if let Some(cached) = cache.get(name) { return cached; }
let nft = chain.query_nft(name_hash).await?;
let scass_ptr = nft.metadata_ptr;
let rrs = scass.get(scass_ptr).await?;
verify_signature(rrs, nft.owner_pubkey)?;
cache.store(name, rrs, ttl=rrs.ttl);
return rrs;
```

---

# Benefits (concise, persuasive)

1. **Censorship resistance & auditability**: Ownership & transfers anchored on-chain; every change is auditable.
    
2. **Stronger identity binding**: names map to cryptographic identities (SIKMP/SIHP), reducing impersonation risk.
    
3. **Privacy-first discovery**: queries can be resolved without revealing client identity to third-parties.
    
4. **Service-native records**: direct integration with StarNet services → no awkward DNS hacks.
    
5. **Flexible economics**: built-in registrar + SVTP integration for marketplaces and leasing.
    
6. **Better developer UX**: signed RRS and SCASS storage allow fast resolution, offline verification, and safe delegation.
    
7. **Extensibility**: TLVs, encrypted records, and delegated policies support future features without breaking compatibility.
    

---

# Risks & mitigations (pragmatic)

- **Key compromise**: pre-signed revocations, multi-sig ownership, and attested recovery flows reduce damage.
    
- **Registrar centralization**: make root operator governance decentralized and transparent; use DAO for policy changes.
    
- **Chain latency**: use off-chain signed RRS for low-latency updates; chain only for ownership anchors.
    
- **Squatting speculation**: auctions and progressive pricing discourage mass hoarding.
    

---

# Roadmap (practical incremental plan)

1. **MVP**:
    
    - NFT-based name ownership on a simple chain; SCASS-backed signed RRS; authoritative resolver code; basic registrar server with STP API.
        
    - Client resolver library with chain & scass integration.
        
2. **QoL features**:
    
    - Registrar web UI, CLI, SDKs.
        
    - Integration with SMTP/SMSG/SAMSP SRV bindings.
        
    - Basic auctions and transfers via SVTP.
        
3. **Privacy & scale**:
    
    - Blind auctions, ZKP registration flows, oblivious resolvers, DNRP reputation integration.
        
    - Tree-based GSP + resolver federation for very large-scale delegation.
        
4. **Ecosystem**:
    
    - Marketplace, name insurance products, registrar plugin ecosystem (KYC, special TLDs).
        
    - Interop gateway services for legacy DNS where needed.
        

---

