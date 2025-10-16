
1. A precise, canonical **StarURI** grammar (ABNF) that covers the `protocol#sub:domain:port?/path?` style you sketched plus the mail/ssh shorthand forms.
2. Clear **normalization rules** (how domain names look, allowed chars, IDN handling).
3. **TLD policy & registry rules** (how TLDs are created / reserved / minted).
4. Exactly how **subdomains, delegation, wildcard, and dynamic records** work.
5. The **resolution algorithm**: how a client turns a StarURI into a concrete SIHP+port and connects using SAP/STP/SUTP.
6. **Per-protocol examples** mapping StarURI → concrete behavior for Web, Mail, Game, Torrent, Media, Remote Shell, Data Transfer, etc.
7. UX / security notes (privacy, caching, validation).
8. A few suggested implementation knobs (defaults, TTLs, fallback rules) and examples you can drop into code.

I’ll be explicit and practical so you can implement or prototype directly.

---

## 1) Canonical StarURI grammar (ABNF)

This is the canonical parser for the scheme you proposed. It deliberately diverges from RFC3986 and uses `#` and `&` as “protocol shebang” markers per your examples.

```
StarURI   = [ProtoMarker] Target [ ":" Port ] [ "/" PathAndQuery ]
ProtoMarker = (SchemeName "#") / ( "@" ) / ( "&" ) ; see notes
SchemeName = 1*( ALPHA / DIGIT / "-" )
Target    = UserPart "@" HostOrSIHP / HostOrSIHP / SubAddr
UserPart  = 1*( unreserved / pct-encoded )
HostOrSIHP = DomainName / SIHPLiteral
SIHPLiteral = "SIHP:" 1*HEXDIG
SubAddr   = SubLabel ":" DomainName  ; for protocol#sub:domain usage
Port      = 1*DIGIT
PathAndQuery = *(unreserved / pct-encoded / "/" / "?" / "&" / "=" / ":" / "-" / "." / "_" )
DomainName = Label *( "." Label )
Label     = 1*63( LDH / ulabel )     ; LDH = A-Z a-z 0-9 - ; ulabel = Unicode allowed
```

**Special shorthand markers (convention):**

- `proto#sub:domain.tld:port/path` — explicit protocol, optional sublabel. Example: `ssttp#sn:uakron.uni:800/`.
    
- `#user@domain.tld` — shorthand for mail delivery (the leading `#` indicates mailbox). E.g. `#lilith@inapar.ka`.
    
- `&user@SIHP:PORT` — shorthand for remote shell (STSH). `&` indicates a secure shell request to a SIHP literal or a domain which resolves to SIHP. E.g. `&lilith@0xABCD...:2222`.
    
- If **no leading marker** is present and the context expects a protocol (e.g., a browser address bar), the client should attempt to infer protocol from default port or present UI to choose.
    

> Note: `@` is reused as a separator: `user@host`. `#` and `&` are _leading_ protocol-specifiers (like shebangs).

### Examples that parse:

- `ssttp#sn:uakron.uni:800/` → scheme `ssttp`, sub `sn`, domain `uakron.uni`, port `800`.
    
- `hsttp#lilith.starchat.me` → scheme `hsttp`, sub `lilith`, domain `starchat.me`.
    
- `ismbs#mb:nyya.san` → scheme `ismbs`, sub `mb`, domain `nyya.san`.
    
- `#lilith@inapar.ka` → mail address (canonical mail shorthand).
    
- `&lilith@SIHP:2222` → remote shell to SIHP literal.
    

---

## 2) Normalization & allowed characters (precise)

- Domain labels use Unicode **NFC** normalization. After NFC, apply **nameprep-style** mapping:
    
    - Convert case-insensitively (domain labels treated case-insensitive).
        
    - Strip leading/trailing whitespace.
        
    - Map equivalent confusable characters must be optional policy — by default, do **not** normalize confusables (to avoid surprising homograph resolution); root registrars may enable profile for particular TLDs.
        
- Valid characters in a label:
    
    - ASCII letters (A–Z, a–z), digits (0–9), hyphen `-`.
        
    - Non-ASCII characters allowed (IDN) — implement punycode mapping for wire representation when needed (store canonical label bytes = punycode for consistent hashing).
        
    - Max label length 63 Unicode code points (enforce punycode suitable).
        
    - Full domain length max 255 characters (applies to wire canonical form).
        
- Case: normalized to lowercase for ASCII letters.
    
- When serializing record signatures, **canonical CBOR** or deterministic format must be used — clients and resolvers MUST canonicalize names the same way before verifying signatures.
    

---

## 3) TLD policy & how TLDs are created

- TLDs (e.g., `.uni`, `.star`, `.mail`, plus user-created) are **on-chain namespaces** with a root operator or governance policy. Two creation modes:
    

1. **Official root-controlled TLDs**
    
    - Root multisig/DAO mints TLD NFTs and publishes registrar policy (fees, reserved names, KYC rules). Examples: `.star`, `.edu`.
        
2. **User-created / community TLDs**
    
    - Anyone can propose a new TLD via on-chain transaction and deposit. Acceptance requires:
        
        - Registrar review or DAO vote (policy) OR
            
        - Paid creation with higher fee and ephemeral cooldown to avoid squatting.
            
    - Keep a reputation system (DNRP) to prevent spam TLD proliferation. Optionally support free experimental TLD namespace with limited discoverability.
        

**Reserved/blocked names**: Root policy can reserve sensitive names (`www`, `admin`, `root`, country names) per governance.

**TLD metadata** must include:

- `owner_sihp` (controller)
    
- `policy` object (price, reserved labels, KYC requirement)
    
- `default_resolver_hints` (SCASS pointer or STP endpoints)
    

---

## 4) Domain name structure & subdomains (rules & delegation)

- **Registration** occurs at label level under a TLD (e.g., `alice.uni`). Owner can create subdomains arbitrarily by publishing signed delegation RRS (no additional on-chain mint required).
    
- **Subdomain ownership**: by default, subdomain control belongs to domain owner. Domain owners can delegate subdomain control to other identities by publishing a signed `DELEGATION` record:
    
    - `DELEGATION { sub: "shop", delegate_to: "SIHP:0x1234", scope: "full|limited", ttl, signature }`.
        
- **Subdomain registration marketplace**: domain owners can sell or lease subdomains via SVTP escrow flows.
    
- **Wildcards**: domain owner can sign `*.domain.tld` RRS to allow wildcard resolution. Wildcards are honoured by resolvers only if explicitly present and signed.
    
- **Canonical aliasing (CNAME)**: allowed as `ALIAS` record mapping name to another name. Avoid for apex/root where it conflicts with other records; prefer `DELEGATION` or `SCASS` manifest pointer.
    

---

## 5) URL and URI formatting (path/query semantics)

StarURI path and query syntax follows mostly RFC3986 but with the StarURI grammar above. Important rules:

- Path and query characters: allow the usual unreserved characters plus percent-encoding. Percent-encode bytes via UTF-8 for non-ASCII.
    
- Fragment (post-`#`) is **reserved** for app use (but remember we use `#` in the start of the string for protocol marker; fragments are not part of our canonical StarURI top-level marker).
    
- **Default ports** by protocol when omitted (see section below).
    
- If a path is empty, treat as `/` for HTTP-like protocols.
    

---

## 6) Default ports & protocol mapping (useful table)

|Protocol (proto shebang)|Default Port|Transport|Use-case|
|---|--:|---|---|
|`shtp`|800|STP|Simple web content|
|`hsttp`|8000|STP|Hardened web|
|`smtp`|2500|STP|Mail submission / relay|
|`smsg`|5222|STP|Instant messaging|
|`srTP` (media) control|none (STP for control)|STP/SUTP|Media session control|
|`stsh`|2222|STP|Secure Terminal Shell (control and multiplex)|
|`sdep`|9000|STP|Distributed compute control|
|`sreps`|9001|STP|Attestation|
|`samsp` (manifest)|1935|STP (manifest) + SUTP (media)|Media streaming|
|`sglp`|27000+|STP (lobby) + SUTP (game)|Gaming|
|`sstp`|(random; per-swarm)|STP/SUTP|Swarm transfer control|
|`sutp`|dynamic|SUTP|Datagram-only services|

Clients use these defaults whenever port is omitted.

---

## 7) How StarDNS records map to services (concrete record usage)

StarDNS RRS should include these first-class record types for service discovery:

- `A` → `SIHP` address (single-target). Example: `A = SIHP:0x1234...`
    
- `SRV` → service locator: `{service="_shtp", proto="stp", priority, weight, port, target:"host.star"}`. Target can be name (resolvable) or SIHP pointer.
    
- `SCASS` → content-address pointer `{hash, size, content-type}` used by web/media/torrent.
    
- `SVC` → service manifest pointer with structured hints: `SVC{ endpoints: [ {protocol, sihp, port, priority}], health_hint, recommended_transport }`.
    
- `MAIL`/`MX` → mailbox/relay mapping `{inbox:"mail.alice.star", relay:"mx1.star"}`
    
- `DELEGATION` → subdomain delegation as mentioned above.
    
- `ENC-TXT` → encrypted metadata accessible only to authorized identities.
    

**Service discovery examples:**

- **Web (SHTP/HSTTP)**: client resolves `_shtp._stp.uakron.uni` SRV → gets `target` = `web1.uakron.uni` and `port` = 800 (or SIHP). If SRV returns multiple endpoints, the client picks by priority/weight and may consult DNRP for reputable nodes.
    
- **Mail**: resolve `MAIL` or `_smtp._stp.domain.tld` SRV to locate mail relays (SIHP). If `MAIL` record points to `mail.alice.star` with `relay: mx1.star`, client connects to `mx1.star` on port 2500 over STP and uses SAP authentication to submit mail.
    
- **Games**: resolve `_sglp._sudp.match.host` SRV for lobby; in-game state uses SUTP addresses in `SVC` entries.
    
- **Torrent/Swarm (SSTP)**: `SCASS` pointer references `.swarm` manifest stored in SCASS; `SVC` may list multiple peers serving chunk via SUTP. Client uses swarm manifest to fetch pieces via SSTP/SMTPT channels.
    
- **Media (SAMSP)**: manifest is retrieved via STP from SCASS pointer in `SCASS` record; chunks fetched via SUTP from peers listed in manifest `available_peers`.
    
- **Remote Shell (STSH)**: `stsh#user@domain:2222` → resolve domain to SIHP via `A` or SRV for `stsh` service. Connect via STP to SIHP:port and open channel per STSH multiplexer.
    

---

## 8) Resolution algorithm (step-by-step, precise)

Given a StarURI, the resolver/client executes:

1. **Parse & normalize** the StarURI (apply canonical lowercasing, punycode).
    
2. **Identify protocol & target**:
    
    - If leading `#` or `&`: treat specially (mail or stsh).
        
    - If `proto#sub:domain` pattern: extract `proto`, `sub`, and `domain`.
        
3. **Look up authoritative RRS**:
    
    - Check local cache (TTL).
        
    - Query chain for name NFT to verify owner (optional fast path).
        
    - Fetch signed RRS from SCASS pointer (from on-chain metadata) OR query authoritative resolver via STP.
        
    - Validate `signature` against `owner_pubkey`. If invalid, reject and optionally perform on-chain check.
        
4. **Select a service endpoint**:
    
    - If RRS contains `SVC` or `_proto` SRV records, select endpoint by `priority/weight`.
        
    - If only `A` (SIHP) present, use its SIHP address and default port for protocol.
        
    - If multiple endpoints exist, consult DNRP reputation and latencies.
        
5. **Handle dynamic records**:
    
    - If the chosen endpoint is a service manifest, retrieve manifest via STP and fetch endpoint list; validate manifest signature.
        
6. **Establish transport & session**:
    
    - If endpoint expects SAP per policy: start SAP handshake to obtain `SessionKeys` (client authenticates via SIKMP).
        
    - For control operations, open STP to the endpoint; for media/datagrams, open SUTP channel.
        
7. **Execute protocol** (SHTP/HSTTP for web, SMTP for mail, STSH for shell, etc).
    
8. **Caching & verification**:
    
    - Cache the final resolved mapping with TTL from RRS; always verify signatures on cached data periodically and refresh on TTL expiry.
        

---

## 9) Examples & end-to-end flows

### Web server example

`ssttp#sn:uakron.uni`  
Resolution:

- Query `sn.uakron.uni` record set. If there is SRV `_ssttp._stp.sn.uakron.uni` → return endpoints like `target=web1.uakron.uni` and `port=800`.
    
- Resolve `web1.uakron.uni` yields `A = SIHP:0xA1B2...` or `SVC` manifest.
    
- Client retrieves site manifest from SCASS or from STP endpoint; verifies signature.
    
- Client opens SAP then STP to SIHP:800 and requests content over SHTP/HSTTP.
    

Benefits: locked-to-owner manifests, signed resources, easy mirror discovery.

### Mail example

`#lilith@inapar.ka` or explicitly `smtp#lilith@inapar.ka`  
Flow:

- Resolve domain `inapar.ka` for `MAIL` record → `relay = mx1.inapar.ka`.
    
- Client uses SAP to authenticate to `mx1.inapar.ka` and transfers message using SMTP-over-STP. The message body is encrypted end-to-end to `lilith`'s SIKMP key (so relay cannot read). Message metadata stored in SCASS for retrieval by POP/IMAP-like clients over STP or push notification via SUTP.
    

### Remote shell example

`&lilith@SIHP:2222` (or `stsh#lilith@lilith.starchat.me:2222`)  
Flow:

- If domain given, resolve to SIHP. If SIHP literal, skip resolution.
    
- Client opens SAP with server SIHP, authenticates, then opens STP and starts STSH multiplex. Authentication may include device keys or agent forwarding.
    

### Game server example

`sglp#match:arena.game` or simply `arena.game` with `_sglp` SRV.  
Flow:

- Resolve `_sglp._stp.arena.game` → lobby server endpoints (STP). Client joins lobby via STP; match seeds contain SUTP addresses for in-game state updates. Use DNRP to find low-latency peers.
    

### Torrent / Swarm

`sstp#swarm:some_hash.star` or `scass://<hash>`  
Flow:

- Resolve swarm manifest from SCASS (via SCASS record or SVC). Get list of peers with SUTP endpoints. Use SSTP / SMTPT multipath to request chunks; verify content hash on assembly.
    

### Media streaming (SAMSP)

`samsp#vid:coolshow.vid`  
Flow:

- Retrieve manifest (STP) — signed by publisher. Client fetches chunk list, then opens SUTP channels to peers/edge caches listed in manifest. ABR logic in client picks the rendition.
    

---

## 10) Dynamic endpoints, ephemeral SIHPs, and mobile devices

- Owners can publish **dynamic endpoints** by writing a `DYNAMIC` RRS that lists short-lived SIHP addresses or a `SERVICE-HINT` pointing to an authoritative resolver. Example use: mobile device publishes ephemeral SIHP forwarded by a relay; resolver maps name to relay that proxies to device.
    
- For highly dynamic services, use a **SRV-style** `SVC` with many endpoint hints and health-check metadata.
    

---

## 11) Subdomain delegation & name resale patterns

- Domain owners may sell/lease subdomains programmatically via SVTP escrow; contracts lock payments and only release based on on-chain proofs.
    
- Subdomain delegation uses signed `DELEGATION` records with explicit `scope` (e.g., only email control, only web subdomain, etc.). Delegations can be time-limited.
    
- To list a subdomain for sale, owner publishes a `SALE` TXT or SCASS manifest with terms; buyer uses SVTP to escrow funds and the registrar executes subdomain transfer (off-chain signature + optional on-chain pointer update).
    

---

## 12) Security & privacy controls (best practices)

- **Require SAP for sensitive updates**: resolvers only accept RRS updates from authoritatively signed connections or with owner signatures.
    
- **Encrypted records**: If records contain private information, owner must encrypt them using recipient SIKMP keys or ephemeral SAP-based symmetric key exchange.
    
- **Cache pinning & manual override**: clients may pin `CERT` records (SIKMP public keys) to detect impersonation.
    
- **Revocation**: pre-signed revocation certificate or multi-sig revocation flow for compromised keys.
    

---

## 13) UX guidelines & developer ergonomics

- Offer friendly client libraries that:
    
    - Parse StarURI string into canonical form.
        
    - Resolve names and validate signatures automatically.
        
    - Provide fallback policies (e.g., try SRV → A → SCASS manifest).
        
- Plugins for browsers/server frameworks to accept `ssttp#...` and map into internal route handling.
    
- CLI shortcuts for mail/shell shorthand (`#user@domain` and `&user@SIHP`) to pipe into SMTP/STSH clients.
    

---

## 14) Example canonical StarURI use-cases (compact)

- University mirror: `ssttp#sn:uakron.uni/`  
    → web manifest fetch -> SHTP over STP to SIHP endpoints.
    
- P2P IM site: `hsttp#lilith.starchat.me/rooms/42`  
    → fetch startext via HSTTP, enforce script signing via HSTTP policies.
    
- Message board: `ismbs#mb:nyya.san/board/otaku`  
    → BBS-style interactive protocol via STP with STSH-like multiplexing.
    
- Gopher-like: `mbtp#sn:cave.bat`  
    → Megabat retrieval (lightweight menus) via STP, small-messages.
    

---

## 15) Implementation knobs & sensible defaults

- TTL defaults: `3600s` (1h) for most RRS; `300s` for dynamic endpoints.
    
- Cache negative TTL: `60s`.
    
- Handshake timeouts: SAP handshake 30s, STP connect 5s, SUTP short (1s) for real-time.
    
- Max label length: 63; max total domain length: 255 canonicalized bytes.
    
- Registration pricing: base low-cost + premium auctions.
    
- Root/operator rotation: multi-sig with on-chain governance.
    

---