# StarNet

**Purpose:** StarNet is a privacy-first, peer-to-peer internet stack and ecosystem that replaces and extends TCP/IP + DNS with cryptographically-anchored naming, authenticated transport, and privacy-preserving routing. It is designed for modern applications — messaging, web, media, gaming, distributed compute, value transfer — while guaranteeing anonymity, integrity, and auditability.

This document describes StarNet end-to-end: architecture, components, protocols, data models, security properties, operator models, developer UX, example flows, and recommended next steps for prototyping and production.

---

# 1. High-level summary

StarNet is composed of four cooperating layers:

1. **Network Layer (SIHP, SIHPCMP, DNRP)** — anonymous, public-key-based routing (SIHP = Secure Identifiable Hash Protocol), diagnostic/control (SIHPCMP), and decentralized reputation/gossip (DNRP).
    
2. **Transport Layer (STP, SUTP, SMTPT)** — reliable (STP) and unreliable (SUTP) transport tuned for anonymity tunnels; modern congestion control (LEDBAT) and mandatory per-packet authentication.
    
3. **Session Layer (SAP, GSP, IVP, SAFN)** — mutual authentication and authenticated key exchange (SAP), group key management (GSP), advanced identity proofs (IVP), and feature negotiation (SAFN).
    
4. **Application Layer (SNS/StarDNS, SIKMP, SSTTP/HSTTP, SMSG, SMTP, SAMSP, SDIP, SDEP, SREPS, SGLP, SVTP, etc.)** — end-user and developer-facing protocols built on the secure transport and session layers.
    

A few cross-cutting systems:

- **SCASS** — content-addressable storage for blobs and manifests.
    
- **SIKMP** — master identity & key management (the “identity layer”).
    
- **StarDNS / SNS** — decentralized naming, registrar, and resolver ecosystem for `.star` and other TLDs.
    
- **SVTP** — payment & escrow primitives integrated into applications.
    

---

# 2. Design goals & core principles

- **Privacy & Anonymity:** routing via multi-hop, garlic+onion-like SIHP tunnels; client identity not revealed to relays.
    
- **Security by default:** mandatory authentication and encryption (no plaintext fallbacks). PFS for session keys; signatures for identity-critical operations.
    
- **Authenticity & Auditability:** name ownership on-chain (NFTs), signed records, auditable registry, revocation paths.
    
- **P2P-first:** decentralized discovery and reputation; optional authoritative services for convenience but not required.
    
- **Usability:** human-readable names (StarURI), protocol-first conventions, developer-friendly APIs and libraries.
    
- **Composability:** modular protocols that combine (e.g., SAP + STP + SHTP) for robust applications.
    

---

# 3. Core components (brief)

### 3.1 SIHP (Network)

- **What it does:** anonymous addressing using cryptographic public keys; multi-hop encrypted routing over UDP bootstrap.
    
- **Why it matters:** hides real IPs, resists traffic analysis, and provides stable cryptographic node identities.
    

### 3.2 STP / SUTP (Transport)

- **STP:** reliable, ordered stream (TCP-equivalent) with mandatory AEAD, LEDBAT congestion control, 64-bit connection IDs.
    
- **SUTP:** datagram, best-effort, low-latency (UDP-like) with per-datagram MACs for authenticity.
    
- **SMTPT / SMTPT variants:** multi-stream/ multipath optimizations.
    

### 3.3 SAP (Session)

- **Secure Auth Protocol** analogous to TLS: mutual ECDHE, signatures using SIKMP keys, HKDF key derivation, session tickets, rekeying.
    

### 3.4 SIKMP (Identity)

- **Key & identity management:** master identities, device keys, rotations, pre-signed revocations, attestations.
    

### 3.5 SCASS (Storage)

- **Content-addressed storage:** persistent content blobs and manifests; used by SAMSP, SDIP, StarDNS metadata.
    

### 3.6 StarDNS / SNS (Naming)

- **Registrar + resolver ecosystem:** names as NFTs on-chain; signed off-chain records in SCASS; SRV/SVC/SCASS records for discovery; auctions, leasing, delegation.
    

### 3.7 Application protocols (selected)

- **SHTP/HSTTP:** web content transfer over STP.
    
- **SMSG:** real-time messaging, presence, group via GSP.
    
- **SMTP:** store-and-forward secure mail built for StarNet.
    
- **SRTP (StarNet media):** real-time audio/video with SUTP media and STP control.
    
- **SAMSP:** adaptive streaming using manifests + peer chunking.
    
- **SDEP, SREPS:** distributed compute with attestation.
    
- **SGLP:** gaming lobby, matchmaking, and low-latency state via SUTP.
    
- **SVTP:** payments and escrow primitives.
    

---

# 4. Naming, URIs and StarURI conventions

- **Names**: `label.tld` where TLDs are minted on-chain or community-created.
    
- **StarURI** grammar (canonical): `protocol#sub:domain.tld:port/path?` with shorthand markers:
    
    - `#user@domain` — mail shorthand.
        
    - `&user@SIHP:port` — STSH shorthand for remote shells.
        
- **Records & lookup:** signed RRS stored in SCASS; on-chain NFT anchors ownership; resolvers validate signatures and optionally check chain.
    

**Why this matters:** developers and users get human-friendly names plus cryptographic guarantees (who owns a name, which service endpoints are valid).

---

# 5. Security model & properties

- **Authentication:** SAP mutual handshake with SIKMP-backed signatures. All application-critical ops require signatures.
    
- **Confidentiality:** AEAD (e.g., XChaCha20-Poly1305) for transport; optional additional application-level encryption for forward secrecy beyond session lifetime.
    
- **Integrity:** Message MACs, signed manifests and RRS.
    
- **Non-repudiation & audit:** on-chain NFTs + signed RRS provide auditable ownership history.
    
- **Forward secrecy:** ephemeral ECDHE keys for session key derivation.
    
- **Key compromise mitigations:** pre-signed revocation certificates, multisig ownership, SREPS attestation for critical services.
    
- **Anti-DoS:** capability tokens, rate-limiting, optional proof-of-work on new handshakes at scale.
    

---

# 6. Typical end-to-end flows (concise)

### 6.1 Web request

1. Client parses StarURI (e.g., `hsttp#lilith.starchat.me`).
    
2. Resolve domain via StarDNS → SRV or A→SIHP.
    
3. Establish SAP → derive session keys.
    
4. Open STP stream → request via SHTP/HSTTP → receive signed manifest & content (verify signatures).
    
5. Optionally fetch SCASS blobs for static assets or call SDIP for site search.
    

### 6.2 Secure email

1. Sender resolves recipient via StarDNS (`#lilith@inapar.ka`).
    
2. Sender encrypts message body to recipient SIKMP key (E2E).
    
3. Sender connects to recipient's mail relay (STP + SAP) and submits message via SMTP-over-STP.
    
4. Recipient retrieves via STP or receives SUTP push notification.
    

### 6.3 Voice/video call

1. Initiate via SMSG / SRTP session negotiation (STP control).
    
2. Exchange ICE-like candidates (SIHP endpoints) and media keys (HKDF from SAP).
    
3. Media over SUTP with NACK/FEC + jitter buffering + key rotation.
    

### 6.4 Distributed compute

1. Submitter uses SDEP to post task manifest (WASM) and offers payment (SVTP).
    
2. Scheduler assigns worker; worker executes in WASM sandbox, optionally under SREPS attestation.
    
3. Result signed and stored in SCASS; payment settled via SVTP.
    

---

# 7. Governance, economics & operation

- **Root operators & TLD governance:** root TLDs are controlled by multisig or DAOs; TLD creation and policies are on-chain.
    
- **Registrar economics:** name sales, renewals, auctions (blind or open), lease models.
    
- **Payment integration:** SVTP allows escrow, micropayments, and multi-currency settlement.
    
- **Marketplace & secondary markets:** names and services traded, transfers atomically recorded on-chain.
    
- **Operator trust model:** operators (resolvers, relays, indexers) earn reputation in DNRP; users choose based on latency/privacy/reputation.
    

---

# 8. Developer experience & APIs

- **SDKs & client libraries:** canonical libraries for Rust, TypeScript, Python to parse StarURI, resolve, create SAP sessions, and send/receive STP/SUTP traffic.
    
- **Manifest & record schemas:** canonical CBOR/Protobuf definitions for RRS, SVC, manifests, and task objects.
    
- **CLI & toolchain:** name registration CLI, SCASS uploader, local resolver, dev modes (simulate STP/SUTP).
    
- **Test harnesses:** in-memory STP for unit tests; containerized nodes for integration.
    

---

# 9. Privacy & compliance considerations

- **Private records & encrypted metadata:** owners can publish encrypted records for authorized discoverers only.
    
- **Oblivious resolvers & privacy-forward routing:** design patterns to prevent resolvers learning client identity.
    
- **Moderation & takedown policy:** on-chain dispute resolution and optional freezes; policy and governance must balance privacy & legal compliance (operators may opt into KYC policies for certain TLDs).
    
- **Auditable protocols:** disputes are logged and resolved on-chain, preventing secret censorship.
    

---

# 10. Scalability & resilience

- **P2P overlay**: DNRP and SIHP allow dynamic routing and many peers.
    
- **Caching layer**: resolvers and edge caches with SCASS-backed manifests reduce load.
    
- **Multipath & multiplexer**: SMTPT / multipath STP alleviate single-path congestion.
    
- **Delegated indexing**: SDIP & indexer federation reduce centralized load.
    
- **Autoscaling**: nodes and relays can be spun up and advertised; reputation chooses preferred relays.
    

---

# 11. Migration & interoperability

- **Bridges to legacy systems**: gateways translate DNS->StarDNS, SMTP->StarNet mail; useful for migration and legacy compatibility.
    
- **Import/Export**: DNS zone importers and exporters allow admins to port data.
    
- **Interoperability layers**: plug-in adapters for blockchain bridges, currency adapters for SVTP.
    

---

# 12. Operational checklist (for launching a node / service)

- Provision SIHP keys and register node identity in SIKMP.
    
- Configure local resolver and root trust anchors (chain root keys).
    
- Run SIHP relay or bootstrap via known relays.
    
- Deploy STP/SUTP endpoint with SAP certificate (SIKMP).
    
- Register service in StarDNS (mint or point to authoritative RRS in SCASS).
    
- Monitor: DNRP reputation, metrics (Prometheus), key rotation logs, and audit logs.
    

---

# 13. Example ecosystem scenarios

- **University**: `uakron.uni` runs a TLD/subdomain for course mirrors, SCASS-hosted static content, and SAMSP for lecture video streaming via institutional CDN + P2P.
    
- **Indie streaming**: creators publish manifests in SCASS and use SAMSP + DNRP to advertise peers; clients stream via SUTP.
    
- **Secure messaging**: communities use SIKMP-managed keys and SMSG + GSP group chats with automatic rekeying when members join/leave.
    
- **Decentralized compute**: researchers publish tasks and accept results from attested workers; payments via SVTP and results in SCASS.
    

---

# 14. Risks, mitigations & trade-offs

- **Centralization pressure** on registrars or popular relays → mitigate with multisig root governance and DNRP-based discovery.
    
- **Key compromise** → multi-sig, pre-signed revocations, emergency flows.
    
- **Regulatory pressure** → optional opt-in KYC registrars; but privacy-first resolvers and off-chain RRS keep censorship-resistant options.
    
- **Usability** → providing easy-to-use SDKs, hosting options, and clear keys/backup workflows is essential.
    

---

# 15. Roadmap & recommended next steps

**Phase 0 — Prototype**

- Implement core SIHP routing + bootstrap relays.
    
- Implement STP & SUTP basic transports with SAP handshake skeleton.
    
- Build SCASS content store and simple SNS/StarDNS registry prototype (off-chain for speed).
    

**Phase 1 — MVP**

- On-chain lightweight NFT registry for names; registrar server and CLI.
    
- Working SHTP + SHTP client example, SMSG basic chat, SMTP mail demo.
    
- SDKs (Rust + TypeScript) with canonical parsers and resolver logic.
    

**Phase 2 — Scale & QoL**

- DNRP reputation network, GSP group keys, SAMSP streaming + ABR, SDEP worker pool.
    
- Blind auctions, ZKP registration flows, oblivious resolvers, SREPS attestation integration.
    

**Phase 3 — Ecosystem**

- Marketplace, governance DAO, bridges to legacy DNS and blockchains, broad developer adoption and toolchains.
    

---

# 16. Glossary (short)

- **SIHP**: Secure Identifiable Hash Protocol — anonymous routing using public-key addressing.
    
- **STP**: Secure Transfer Protocol — reliable transport (TCP-like).
    
- **SUTP**: Secure Unreliable Transport Protocol — datagram transport (UDP-like).
    
- **SAP**: Secure Authentication Protocol — session handshake (TLS-like).
    
- **SIKMP**: Secure Identity & Key Management Protocol — identity, keys, attestations.
    
- **SCASS**: Content-addressable storage system.
    
- **StarDNS / SNS**: Name system and registrar integrated into StarNet.
    
- **SVTP**: Secure Value Transfer Protocol — payments/escrow primitives.
    
- **DNRP**: Distributed Node Reputation Protocol — gossip-based reputation system.
    
- **SHTP/HSTTP**: StarNet web-transfer protocols (secure, signed).
    

---

# 17. Examples & one-line cheatsheet

- `ssttp#sn:uakron.uni:800/` → secure site (SHTP) on university mirror
    
- `#lilith@inapar.ka` → mail to user `lilith` at `inapar.ka`
    
- `&admin@0xABCD:2222` → remote shell to SIHP literal
    
- `samsp#vid:coolshow.vid` → adaptive streaming manifest fetch + media over SUTP
    
- `sglp#match:arena.game` → game lobby/matchmaking
    
