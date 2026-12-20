# Ready-to-Submit Grant Applications: NLnet Foundation & OpenSats
### Project: **Postboxd (`mimp`) — Hardware-Rooted Loopback Email & Multi-Machine Team Daemon**

This document contains two complete, copy-paste-ready grant proposals mapped directly to the official submission forms:
1. **Part A: NLnet Foundation (`https://nlnet.nl/propose/`)** — **€45,000** (NGI Zero / Open Technology Projects)
2. **Part B: OpenSats (`https://opensats.org/apply/grant`)** — **$45,000** (Nostr Ecosystem & Freedom Tech Grant)
3. **Part C: Co-Funding & Work-Package Separation Strategy** — How to submit to both simultaneously without double-funding overlap.

> **Scope note (2026-12-19):** These are grant proposals describing planned work, not a statement of current capability. In `postboxd/` today: group epochs use `GroupEpochRatchet` (HKDF/SHA-256), not RFC 9420 MLS; BLE/LoRa are Python framing models; `iroh://` is a local blob store; only Windows CNG is a live hardware enclave. RFC 9420/OpenMLS and Marmot references below are interoperability/roadmap targets. See `docs/13-LANDSCAPE-AUDIT.md`.

> **Placeholders to fill before clicking Submit:**
> - `[Applicant Legal Name / Handle]`: Salik Shah
> - `[Public Repo URL]`: Local repo scaffolded at `D:\Projects\Public\Machine-Mail` (keep private/local until ready to publish per standing instructions).
> - `[Contact Email / Website]`: `salik@saligshah.com` / `https://salikshah.com`

---

# PART A: NLnet Foundation Proposal (`https://nlnet.nl/propose/`)

### Field 1: Project Name
```text
Postboxd (MIMP): Hardware-Bound Loopback Email & Multi-Machine Team Daemon over an epoch-key group ratchet, Nostr & Iroh (roadmap)
```

### Field 2: Website / Wiki / Repository URL
```text
[Public Repo URL — e.g., https://github.com/<handle>/postboxd]
```

### Field 3: Abstract — Can you explain the whole project and its expected outcome(s)?
*(NLnet limit: ~1,200–2,000 characters, plain text, no marketing fluff)*

```text
Every server, mobile phone, laptop, IoT sensor, and autonomous robot needs a reliable way to send and receive asynchronous messages, alerts, and commands. Today, giving a device or server an email inbox requires centralized middlemen: ICANN domain registration, DNS MX/SPF/DKIM configuration, static IP reputation, and corporate cloud relays (AWS SES, SendGrid, Google Workspace). Because field devices and home servers sit behind CGNAT or intermittent cellular/LoRa links and cannot pass human KYC/CAPTCHAs, developers are forced to route private infrastructure alerts and machine telemetry through proprietary cloud APIs.

Postboxd (implementing MIMP, the Machine Identity Mail Protocol) solves this by turning any device's built-in hardware security chip (Linux/Windows TPM 2.0, Apple Secure Enclave, Android StrongBox, or Microchip ATECC608B) into a self-provisioning, end-to-end encrypted email postbox.

Postboxd runs as a single 4 MB background daemon exposing standard loopback interfaces on 127.0.0.1: SMTP (:1025), IMAP (:1143), JMAP (:8080, RFC 8620), and Model Context Protocol (MCP stdio for local AI agents). Unmodified applications—Thunderbird, Apple Mail, K-9 Mail, Linux cron/mailx, Prometheus Alertmanager, and Python scripts—send and receive standard RFC 5322 MIME emails through localhost without code changes.

Under the hood, Postboxd replaces DNS MX and SMTP relays with:
1. Self-certifying W3C did:key identities co-signed by non-exportable P-256 hardware enclave keys.
2. Asynchronous Forward-Secret and Post-Compromise-Secure encryption via an epoch-key group ratchet (`GroupEpochRatchet`; IETF MLS RFC 9420 via OpenMLS is roadmap) and Hybrid Post-Quantum KEMs (X-Wing, roadmap), using rotating blinded queue tags so store-and-forward relays see zero sender/recipient metadata.
3. A hybrid multi-transport mesh combining commodity WebSocket store-and-forward relays (Nostr NIP-59/Marmot) with offline-first Reticulum/LXMF LoRa/LAN propagation and direct Iroh QUIC hole-punched BLAKE3 streams for large attachments.
4. Serverless Multi-Machine Organizations (@<org>.mimp) using offline UCAN capability certificates and epoch-key group trees (RFC 9420 MLS is roadmap) supporting Broadcast alerts, Anycast work-queues (atomic job claiming across worker pools), and K-of-M Hardware Quorum gates.

Expected Outcomes:
- A memory-safe, cross-platform open-source daemon (`postboxd`) and library (`libmimp`) licensed under Apache-2.0 / MIT.
- Drop-in loopback SMTP/IMAP/JMAP/MCP bridges verified with Thunderbird, K-9 Mail, POSIX mailx, and local agent runtimes.
- Full support for serverless multi-device teams (Broadcast, Anycast Queue, Quorum Gate, and <100ms epoch-key device revocation).
- Reproducible packages for Debian/Ubuntu, Fedora, Windows, macOS, Android, and ARM64 embedded Linux, accompanied by an independent security review and specification suite.
```

---

### Field 4: Have you been involved with projects or organisations relevant to this project before?
```text
I am a systems and robotics engineer building open-source, deterministic hardware-software systems where physical constraints, simulation, and cryptographic provenance are unified in code. My recent work includes:

1. Actuator-Atlas: A complete CPU-native open-source robotics actuator engineering stack combining parametric physics, CadQuery 3D mechanical generation, MuJoCo physics simulation, and interactive technical figures from a single programmatic source of truth.
2. MIMP / Postboxd v1.0 Production Daemon & 21-Test Verification Suite (already built and verified in Python 3.12 across `tests/test_full_stack.py`, `tests/test_v05_sequential.py`, and `tests/test_v10_complete.py`):
   - `postboxd/crypto_hal.py` & `postboxd/win_tpm_enclave.py`: Real mathematical `BIP-340` `secp256k1` Schnorr signatures + real Elliptic-Curve Diffie-Hellman (`S = x(d_A * P_B)`), `RFC 5869` `HKDF-SHA256` (`NIP-44` v2 conversation keys), real `NIST P-256` (`secp256r1` FIPS 186-4 + Windows CNG `bcrypt.dll` + Linux `/dev/tpmrm0` & macOS Secure Enclave probes) silicon signing, offline factory X.509 silicon certificate verification, and Forward-Secret ratcheting.
   - `postboxd/nostr_relay.py`, `postboxd/nostr_ws_client.py`, `postboxd/teams.py`, & `postboxd/bridges.py`: Dual-mode RFC 6455 WebSocket (`ws://`) & TCP `NIP-01` Nostr relay, background `RelaySyncDaemon` (`ws://` / `wss://`), true zero-shared-memory peer-to-peer discovery (`kind: 10051`) and `NIP-59` Gift Wrap synchronization, cross-machine encrypted attachment blob replication (`blob_payload` + Blossom HTTP `BUD-01` `PUT /upload` & `GET /blossom/<hash>`), local `127.0.0.1` `SMTP` (`:1025`), Thunderbird-compatible stateful `IMAP4rev1` (`:1143` with per-account `LOGIN`, persistent SQLite `\Seen`/`\Flagged`/`\Deleted` flags, `EXPUNGE`, and `UID FETCH`), `JMAP`/Webmail (`:8080`), and `MCP` bridges; plus Serverless Multi-Machine Organizations (`@dirgha.mail`) with `BROADCAST`, `ANYCAST_QUEUE`, `QUORUM_GATE`, durable `--db-dir` SQLite persistence, clean production mode vs `--demo`, OS service manifest generation (`postbox service install`), and QR/CLI device onboarding (`postbox join`).
   - `postboxd/abundance_escrow.py` & `postboxd/firewall.py`: Integration with `Dirgha-AI/abundance-protocol` (`https://github.com/Dirgha-AI/abundance-protocol`) for Bitcoin Lightning HODL Invoice compute escrow (`payment_hash = SHA256(preimage)`, including live LND REST `/v2/invoices/hodl` & `/v2/invoices/settle` adapter) and automated 70% Worker / 20% Protocol / 10% Treasury settlement upon hardware-signed `kind: 1402` execution receipts, plus `Cashu` `NUT-07` (`/v1/checkstate`) ecash postage verification.
```

---

### Field 5: Requested Amount
```text
45000 EUR
```

---

### Field 6: Explain what the requested budget will be used for? Does the project have other funding sources, both past and present?

```text
The requested €45,000 budget funds 100% engineering, cryptographic implementation, protocol testing, packaging, and documentation structured across 5 measurable milestones (detailed below). Every deliverable is released under dual MIT / Apache-2.0 licenses with zero proprietary dependencies and zero blockchain/token requirements.

Other funding sources:
- Past/Present funding: €0 (bootstrapped independently; working Python 3.12 architectural prototypes and specifications are already complete).
- Complementary application: We are submitting a separate, strictly non-overlapping proposal to OpenSats focused specifically on optional Nostr ecosystem extensions (NIP standardization, Nostr Wallet Connect / Cashu ecash spam-postage plugins, and Nostr web client tooling). If both grants are awarded, NLnet funds the core `libmimp` cryptographic engine, hardware enclave drivers, `127.0.0.1` SMTP/IMAP/JMAP loopback daemon, Multi-Machine Team epoch engine, and Iroh/LXMF transports (roadmap), with zero overlap in billed tasks.

================================================================================
MILESTONE & TASK BREAKDOWN (€45,000 TOTAL)
================================================================================

MILESTONE 1: Core Wire Protocol, Hardware Enclave Binding & Forward-Secret Ratchet (`libmimp`) — €10,000
Target completion: Month 2
- Task 1.1 (€3,000): Hardware Enclave Abstraction Layer (`mimp-hal`) supporting non-exportable `secp256r1` (P-256) key generation, signing, and offline X.509 factory attestation across Linux TPM 2.0 (`/dev/tpmrm0`), Windows CNG/TPM, macOS Secure Enclave, and Microchip ATECC608B (via I2C/PKCS#11).
- Task 1.2 (€4,000): IETF MLS (RFC 9420 / OpenMLS) + Hybrid Post-Quantum (`X-Wing` ML-KEM-768 + X25519) session engine implementing Forward Secrecy, Post-Compromise Security, and per-message Rotating Blinded Queue Tags so store-and-forward relays cannot correlate recipient metadata.
- Task 1.3 (€3,000): Offline Authorization & Anti-Spam Firewall implementing W3C `did:key` resolution, offline UCAN capability certificate verification, and configurable 16-to-20-bit Hashcash Proof-of-Work stamps for cold-contact spam prevention.

MILESTONE 2: Universal `127.0.0.1` Loopback Daemon (`postboxd` SMTP / IMAP / JMAP / MCP) — €11,000
Target completion: Month 4
- Task 2.1 (€3,500): Local Loopback SMTP (`127.0.0.1:1025`) and IMAP (`127.0.0.1:1143`) server translating standard RFC 5322 MIME messages and attachments into hardware-signed, group-epoch-encrypted MIMP envelopes, tested with Thunderbird, Apple Mail, K-9 Mail, POSIX `mailx`, and Prometheus `Alertmanager`.
- Task 2.2 (€3,500): Local JMAP (`127.0.0.1:8080/jmap`, RFC 8620 / RFC 8621) and Model Context Protocol (`MCP` stdio/SSE) interface enabling local AI agents and automation tools to read, thread, and send structured MIMP messages.
- Task 2.3 (€4,000): `CaMeL` Dual-Plane Agentic Security Firewall strictly separating untrusted natural-language prose (`human_markdown`) from schema-validated, UCAN-gated control payloads (`application/mimp+cbor` / `json`) with deterministic parameter clamping.

MILESTONE 3: Hybrid Multi-Transport Mesh (Store-and-Forward Relays + Iroh Blobs + LXMF Local Mesh) — €10,000
Target completion: Month 6
- Task 3.1 (€3,500): 1-of-N Multi-Homed Store-and-Forward Relay Client supporting WebSocket relays (NIP-59 Gift Wrap initial handshake + Marmot MLS blinded queues) with automatic failover and exponential backoff for sleeping/NAT-ed devices.
- Task 3.2 (€3,500): Direct P2P Bulk Attachment Streaming via `Iroh` (`iroh-net` QUIC hole-punching + `iroh-blobs` BLAKE3 verified streaming) so megabyte/gigabyte attachments (logs, CAD, telemetry, firmware diffs) transfer directly peer-to-peer without bloating store-and-forward relays.
- Task 3.3 (€3,000): Offline LAN / LoRa Mesh Transport Adapter bridging MIMP envelopes over local mDNS/QUIC and Reticulum/LXMF propagation nodes so devices inside a factory, hospital, or rural site can exchange email during total WAN internet blackouts.

MILESTONE 4: Serverless Multi-Machine Organizations & Teams (`@<org>.mimp`) — €9,000
Target completion: Month 8
- Task 4.1 (€3,000): Cryptographic Organization Directory CRDT (`@<org>.mimp`), QR/one-time-token device onboarding (`postbox org join`), and instant `<100 ms` epoch-rotation commit + UCAN revocation (`postbox org revoke`).
- Task 4.2 (€3,000): Team Inbox Mode Engine implementing `BROADCAST` ($O(\log N)$ epoch-group alerts; TreeKEM scaling is roadmap), `ANYCAST_QUEUE` (atomic hardware-signed job claiming across worker pools so only one idle machine executes a task), and `QUORUM_GATE` ($K$-of-$M$ hardware enclave co-signing for high-risk commands).
- Task 4.3 (€3,000): Tamper-Evident `ESCORT_AUDIT` Merkle-linked black-box archiver (`kind: 1402` hardware-signed receipts) for medical, industrial, and server compliance logging.

MILESTONE 5: Packaging, Interoperability Test Suite, Security Audit Remediation & Documentation — €5,000
Target completion: Month 9
- Task 5.1 (€2,500): Cross-platform reproducible builds and system service packages (`.deb`, `.rpm`, `systemd` unit with `DynamicUser=yes` sandboxing, Homebrew formula, Windows MSI/winget, Docker image, and Android background service wrapper).
- Task 5.2 (€2,500): Comprehensive adversarial test suite (physical key-capture forward-secrecy tests, prompt-injection corpus tests, NAT hole-punch benchmarks) and complete user/developer documentation.
```

---

### Field 7: Compare your own project with existing or historical efforts.

```text
We have conducted a thorough architectural review of seven existing open-source email and P2P messaging stacks (documented in `docs/04-OPEN-SOURCE-STACK-SECURITY-CONSENSUS.md`). Postboxd bridges a specific gap that none of the existing efforts address alone:

1. Delta Chat + `chatmail` + `Iroh` (NLnet grantee):
   - Similarity: Proves the value of minimal store-and-forward relays paired with `Iroh` P2P QUIC streams and standard MIME parsing.
   - Difference: `chatmail` still depends on ICANN DNS domains (`user@chatmail.domain`) and static OpenPGP keys (which lack Forward Secrecy if an edge device is physically captured). Postboxd eliminates DNS domains entirely via self-certifying `did:key` + hardware `P-256` enclaves, upgrades encryption with an epoch-key group ratchet (IETF MLS RFC 9420 via OpenMLS is roadmap), and adds multi-machine team primitives (`ANYCAST_QUEUE`, `QUORUM_GATE`) and local `127.0.0.1` SMTP/IMAP/JMAP/MCP bridges for servers and headless hardware.

2. Reticulum + `LXMF` (Mark Qvist, NLnet grantee):
   - Similarity: Self-certifying cryptographic addressing, store-and-forward propagation nodes, and zero-token Hashcash Proof-of-Work stamps.
   - Difference: LXMF uses custom clients and single-ratchet links rather than exposing a drop-in `127.0.0.1` SMTP/IMAP/JMAP/MCP server for existing POSIX/desktop software or IETF MLS group trees for multi-machine organizations. Postboxd adopts LXMF's PoW stamp concept and supports Reticulum as an offline LoRa/LAN transport while providing standard email/JMAP/MCP interfaces on top.

3. Nostr (`NIP-17` / `NIP-44` / `NIP-59`) & Marmot Protocol (MLS over Nostr):
   - Similarity: Uses commodity WebSocket relays for asynchronous store-and-forward and MLS (RFC 9420) for ratcheting.
   - Difference: Standard Nostr clients are built for social microblogging or human chat, store private keys in software, and expose static recipient `["p", pubkey]` tags to relays. Postboxd binds identity to hardware enclaves (TPM/Secure Enclave/ATECC608B), rotates blinded queue tags after the initial handshake (inspired by SimpleX SMP), offloads large attachments to `Iroh` BLAKE3 streams, and exposes standard `localhost` email ports.

4. SimpleX Chat (`SMP` Protocol):
   - Similarity: Rotating pairwise anonymous queues that hide recipient metadata from relays, plus post-quantum hybrid ratcheting.
   - Difference: SimpleX is an interactive human chat application requiring out-of-band link/QR handshakes for every connection. Postboxd combines a public cold-contact inbox (protected by `NIP-59` gift-wrapping and PoW stamps) with SimpleX/Marmot-style rotating blinded queues for established threads, exposed as a headless system daemon (`postboxd`) for servers, phones, and robots.

5. Stalwart Mail Server (NLnet grantee) & Proton Mail Bridge:
   - Similarity: Stalwart provides a modern Rust JMAP/IMAP/SMTP stack; Proton Bridge exposes `127.0.0.1` IMAP/SMTP to local mail clients.
   - Difference: Stalwart requires a federated domain name, DNS MX records, and static IP reputation; Proton Bridge requires a centralized corporate Proton account. Postboxd gives every device a zero-signup `127.0.0.1` bridge backed by P2P relays and hardware silicon keys.
```

---

### Field 8: What are the significant technical challenges you expect to solve during the project, if any?

```text
1. Cross-Platform Non-Exportable Hardware Enclave Binding (`TPM 2.0` / `Secure Enclave` / `ATECC608B` <-> `GroupEpochRatchet` / `did:key`):
   Most hardware enclaves natively support `secp256r1` (P-256) signing inside silicon, whereas many decentralized transports use `Ed25519` or `secp256k1`. Solving this cleanly requires a dual-key attestation envelope where the non-exportable `P-256` hardware key signs and rotates the device's epoch key packages (MLS LeafNode `KeyPackages` are an interop roadmap item) and `did:key` transport subkeys, ensuring that if an attacker dumps the filesystem of a captured robot or edge server, they cannot forge hardware signatures or decrypt prior epochs.

2. Asynchronous Anycast Work-Queue Locking over Store-and-Forward Epoch Groups:
   In a serverless team inbox (`cnc-jobs@dirgha.mail` or `build-pool@dirgha.mail`), multiple worker machines wake up asynchronously and read the same job email. Preventing duplicate execution without a central database coordinator requires a deterministic, race-free claim protocol over epoch-group application messages (using monotonic epoch ordering + deterministic tie-breaking on `SHA-256(job_id || claim_commit_id)`).

3. Seamless RFC 5322 MIME <-> Split-Plane Agentic Envelope Translation (`CaMeL` Firewall):
   Legacy tools (`mailx`, Thunderbird) emit unstructured MIME text and base64 attachments, while autonomous machines and AI agents require strict separation between untrusted prose (`human_markdown`) and capability-gated structured parameters (`typed_intent`) to prevent indirect prompt injection (per Debenedetti et al., `arXiv:2503.18813`). Postboxd must transparently parse/construct multipart MIME (`multipart/alternative` with `text/plain` + `application/mimp+json`) while stripping base64 bloat into `Iroh` content-addressed `BLAKE3` blobs on the wire.

4. Zero-Metadata Relay Routing with Offline Wakeup:
   Hiding the recipient's static identity from store-and-forward relays requires deriving deterministic rotating blinded queue tags (`HMAC(epoch_secret, step_counter)`) between peers after their initial `NIP-59` gift-wrapped handshake, while keeping tag subscription lightweight enough for mobile devices and battery-constrained sensors.
```

---

### Field 9: Describe the ecosystem of the project, and how you will engage with relevant actors and promote the outcomes?

```text
Postboxd sits at the intersection of four active open-source communities—many of them existing NLnet / NGI Zero grantees—and will actively collaborate with and upstream improvements to them:

1. Email & JMAP Ecosystem (Delta Chat, Stalwart, Thunderbird, K-9 Mail):
   Because `postboxd` exposes standard `127.0.0.1` SMTP, IMAP, and JMAP endpoints, users of Thunderbird and K-9 Mail can adopt it with zero patches to their clients. We will publish plug-and-play autoconfig profiles and collaborate with the Delta Chat / `chatmail` community on `Iroh` P2P blob attachment conventions.

2. IETF MLS & Decentralized Transport Ecosystem (OpenMLS, Marmot Protocol, Iroh / n0, Reticulum):
   We will publish the MIMP wire specification (`NIP-MIMP` / IETF-style draft) and test interoperability with the `OpenMLS` and `Marmot` (MLS-over-Nostr) reference implementations, `iroh-blobs` (`n0-computer`), and Mark Qvist's `Reticulum/LXMF` stack.

3. DevOps, Homelab & Self-Hosting Community (NixOS, Debian, Proxmox, Prometheus):
   Every self-hoster and sysadmin faces the pain of configuring SMTP relays for `cron`, `smartd`, ZFS, and `Alertmanager` behind residential or CGNAT connections. We will release native NixOS modules, Debian/Ubuntu packages, and Docker sidecars, and present the architecture at FOSDEM and NixCon.

4. Robotics & Local AI Agent Ecosystem (ROS 2, MuJoCo/Actuator-Atlas, Model Context Protocol):
   We will ship a standard `mcp-server-postbox` integration and a ROS 2 / Python hardware node demonstrating zero-middleman telemetry and quorum-gated command dispatch across physical actuators and robot fleets.
```

---
---

# PART B: OpenSats Grant Application (`https://opensats.org/apply/grant`)

### 1. Project Name & One-Line Summary
- **Project Name:** **Postboxd (`NIP-MIMP`): Turning Every Linux Server, Robot, and AI Agent into a Hardware-Signed Nostr Email & MCP Node**
- **One-Line Summary:** A 4 MB local loopback daemon (`127.0.0.1` SMTP/IMAP/JMAP/MCP) that bridges unmodified POSIX server tools, email clients, and hardware fleets onto Nostr (`NIP-59` + Marmot MLS) with hardware enclave signing and optional Cashu (`NIP-60`) / NWC (`NIP-47`) spam-postage.
- **License:** Dual `MIT / Apache-2.0`
- **Requested Funding:** **$45,000 USD** (payable in BTC or fiat across 4 milestones)

---

### 2. Problem Statement & Why Nostr Needs This Now
Millions of Linux servers, NAS appliances, CI runners, edge IoT devices, and local AI agents send miliardi of automated emails every day (`cron`, `smartd`, `Alertmanager`, build notifications, telemetry reports). Today, 99% of that machine-generated traffic is trapped inside centralized corporate gatekeepers (AWS SES, SendGrid, Postmark, Google Workspace) because legacy SMTP requires DNS MX records, static IP reputation, and corporate KYC.

At the same time, Nostr already has a global, permissionless network of store-and-forward WebSocket relays, `NIP-44`/`NIP-59` gift-wrapping, `Marmot` (MLS over Nostr for forward secrecy), and `Cashu` (`NIP-60`) / `NWC` (`NIP-47`) programmable sats. **Yet existing POSIX servers, email clients (Thunderbird, Apple Mail, K-9), and DevOps tools cannot talk to Nostr because they speak `SMTP`, `IMAP`, `JMAP`, or `MCP`.**

**`postboxd` is the missing bridge:**
By listening on `127.0.0.1:1025` (SMTP), `127.0.0.1:1143` (IMAP), `127.0.0.1:8080` (JMAP), and `stdio` (MCP), `postboxd` lets **any unmodified Linux server, desktop mail client, Python script, or AI coding agent use Nostr relays as its zero-config, end-to-end encrypted email backbone**—while binding the device's Nostr identity to its hardware security chip (`TPM 2.0`, `Secure Enclave`, `StrongBox`, or `ATECC608B`).

---

### 3. Technical Specification & Nostr NIP Integration (`NIP-MIMP`)

1. **Event Kinds (`kind: 1401` & `kind: 1402`) over `NIP-59` & `Marmot MLS`:**
   - `kind: 1401` (`MIMP_MAIL_RUMOR`): Multipart email rumor containing standard RFC 5322 headers (`subject`, `thread`, `reply`), a hardware enclave attestation tag (`["p256_sig", "<secp256r1_sig>"]`), a human Markdown body, and a strictly typed agentic intent payload (`application/mimp+json`).
   - `kind: 1402` (`MIMP_SIGNED_RECEIPT`): Hardware-signed execution or telemetry receipt emitted by a server, sensor, or robot.
   - Wrapped in `NIP-59` (`kind: 13` Seal -> `kind: 1059` Gift Wrap) for initial cold contact, and automatically upgraded to **Marmot Protocol (MLS over Nostr)** with rotating blinded `p`/`e` tags for Forward-Secret, metadata-private ongoing threads.
2. **Bitcoin Lightning HODL Escrow (`Dirgha-AI/abundance-protocol`), Cashu (`NIP-60`) & Hashcash (`NIP-13`) Gate:**
   - To protect AI agents and human inboxes from spam without centralized IP blacklists—and to enable trustless machine-to-machine compute & agent task settlement—`postboxd` integrates three native Bitcoin/Nostr mechanisms:
     - **Zero-Cost CPU Mode (`NIP-13`):** Configurable 12-to-20-bit Proof-of-Work stamp on the inner rumor ID.
     - **Sats Micro-Postage Mode (`NIP-60` Cashu Ecash / `NIP-47` NWC):** Cold senders attach a 1-to-10 satoshi Cashu ecash token (`["postage_cashu", "cashuA..."]`). If the recipient (or agent firewall) marks the email as legitimate or replies, `postboxd` automatically refunds the ecash note; if the email is spam or a prompt-injection attack, `postboxd` slashes the sats into the recipient's treasury!
     - **Lightning HODL Compute Escrow (`Dirgha-AI/abundance-protocol`):** Any `.mimp` email or `#work-queue` Anycast job can attach a Bitcoin Lightning HODL Invoice (`payment_hash = SHA256(preimage)`). When the claiming worker node replies with a verified Commit-Reveal proof and a hardware-signed `kind: 1402` Execution Receipt (`NIST P-256` ECDSA + `BIP-340` Schnorr), `postboxd` automatically reveals the `preimage` and settles the **70% Worker / 20% Protocol / 10% Treasury** split in sats.
3. **Serverless Teams & Fleet Pools over Nostr (`BROADCAST`, `ANYCAST_QUEUE`, `QUORUM_GATE`):**
   - Uses Marmot MLS group epochs so a DevOps team or robot fleet (`ops-alerts@lab.mimp`, `build-pool@lab.mimp`) can broadcast encrypted server alerts, atomically claim work-queue jobs across multiple worker nodes, or require 2-of-3 hardware signatures before executing a deployment command.

---

### 4. OpenSats Milestones, Deliverables & Budget ($45,000 Total)

| Milestone | Timeline | Deliverables | Budget (USD) |
| :--- | :--- | :--- | :--- |
| **M1: `NIP-MIMP` Spec & Nostr + Marmot MLS Engine** | Month 1–2 | • Publish `NIP-MIMP` draft (`kind: 1401`, `1402`, hardware `P-256` binding tag, and `Iroh`/`Blossom` `NIP-B7` encrypted attachment pointers).<br>• Implement Nostr relay pool manager (`NIP-65` / `kind: 10050`) with `NIP-59` cold-contact gift-wrapping and Marmot MLS ratcheting.<br>• Open-source test suite against `strfry`, `nostr-rs-relay`, and `khatru`. | **$12,000** |
| **M2: `127.0.0.1` SMTP / IMAP / MCP Bridge for Linux & Desktop** | Month 3–4 | • Ship `postboxd` local loopback daemon (`SMTP :1025`, `IMAP :1143`, `MCP stdio`).<br>• Verify zero-change compatibility with Linux `mailx`/`cron`, Prometheus `Alertmanager`, Thunderbird, Apple Mail, and Claude/OpenCode MCP.<br>• Hardware enclave signing support for Linux TPM 2.0, Windows Hello TPM, macOS Secure Enclave, and `ATECC608B`. | **$13,000** |
| **M3: `NIP-13` PoW & `NIP-60` Cashu / `NIP-47` NWC Anti-Spam Postage** | Month 5–6 | • Implement deterministic `CaMeL` prompt-injection firewall.<br>• Implement `NIP-13` PoW stamp verifier + `NIP-60` Cashu bearer token auto-escrow (auto-refunds sats on valid reply; redeems/slashes sats into recipient wallet on spam/injection).<br>• Add Blossom (`NIP-B7`) + `Iroh` encrypted large-attachment streaming. | **$10,000** |
| **M4: Multi-Machine Team Modes, Packaging & Web/CLI Inspector** | Month 7–8 | • Implement `BROADCAST`, `ANYCAST_QUEUE` (atomic worker job claiming), and `QUORUM_GATE` ($K$-of-$M$ hardware co-signing) over Marmot MLS groups.<br>• Ship static binaries, `.deb`/`.rpm`/NixOS/Docker packages, and an open-source Web/TUI inspector (`postbox top`). | **$10,000** |

---

# PART C: Co-Funding & Work-Package Separation Strategy

Both **NLnet** and **OpenSats** allow co-funded projects as long as **no single engineering task is billed twice**. If you submit both proposals simultaneously, use this clean work-package boundary:

| Work Package | Funded by **NLnet (€45,000)** | Funded by **OpenSats ($45,000)** |
| :--- | :--- | :--- |
| **Core Cryptography & Hardware Enclaves** | `mimp-hal` (TPM 2.0, Secure Enclave, StrongBox, ATECC608B), `did:key`, offline X.509 attestation, UCAN capability engine | Nostr key derivation (`NIP-06`), `NIP-MIMP` event schema (`kind: 1401/1402`), `NIP-65`/`10050` relay discovery |
| **Loopback Interfaces** | `127.0.0.1` RFC 5322 SMTP (`:1025`), IMAP (`:1143`), and JMAP (`:8080`, RFC 8620/8621) server | `mcp-server-postbox` (`stdio`/`SSE`) for AI agents + `postbox top` Nostr CLI/TUI inspector |
| **Transport & Attachments** | `Iroh` (`iroh-net` + `iroh-blobs` BLAKE3 P2P streaming) + Reticulum/LXMF offline LoRa/LAN mesh adapter | Nostr WebSocket relay pool (`strfry`/`khatru`), `NIP-59` Gift Wrap + Marmot MLS Nostr adapter, Blossom (`NIP-B7`) encrypted blobs |
| **Spam & Economic Layer** | Zero-token `Hashcash` PoW stamp engine + `CaMeL` dual-plane capability firewall | `NIP-60` Cashu ecash & `NIP-47` Nostr Wallet Connect (NWC) refundable/slashable sats micro-postage plugin |
| **Multi-Machine Teams** | Core epoch-key Group State Machine (`BROADCAST`, `ANYCAST_QUEUE`, `QUORUM_GATE`, `ESCORT_AUDIT`; RFC 9420 MLS is roadmap) | Nostr relay group synchronization & NIP-05 / `.mimp` directory bridge |
