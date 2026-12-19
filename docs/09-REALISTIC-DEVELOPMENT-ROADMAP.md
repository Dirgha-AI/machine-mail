# Realistic Full-Scope Step-by-Step Development Plan (`postboxd` / MIMP)

This document lays out the realistic engineering roadmap to take **Postboxd (`mimp`)** from specification to a production-ready, cross-platform open-source daemon running on mobile phones, laptops, Linux servers, AI agent containers, and industrial hardware.

---

## 1. Realistic Engineering Scope: What We Build Now vs. What Comes in Production

To avoid "boil-the-ocean" vaporware, development is structured into **three concrete releases**:

| Release | Scope & Target | What Is Real & Verified | Timeline |
| :--- | :--- | :--- | :--- |
| **`v0.1` (Built & Verified Today in `postboxd/`)** | **Complete Modular Local Daemon & Protocol Core (Python 3.12, Zero External Dependencies, SQLite)** | • Real `127.0.0.1` TCP **SMTP Server** (`smtplib` / `mailx` / Thunderbird compatible)<br>• Real `127.0.0.1` **JMAP / HTTP REST API** (`/jmap`, `/api/v1/inbox`, `/api/v1/teams`)<br>• Real **MCP (Model Context Protocol) JSON-RPC 2.0 Server** for AI agents<br>• Persistent **SQLite Mail & Merkle Audit Store** + content-addressed attachment blob store<br>• Full **`NIP-MIMP` (`1401`, `1402`, `1403`, `10051`) + `NIP-59` + Forward-Secret Ratchet + Blinded Queues**<br>• **`CaMeL` Firewall + `UCAN` Capabilities + `NIP-13` PoW + `NIP-60` Cashu Postage**<br>• Serverless **Multi-Machine Teams (`@<org>.mimp`)**: `BROADCAST`, `ANYCAST_QUEUE`, `QUORUM_GATE`, `ESCORT_AUDIT`, and instant epoch-key rotation revocation (`GroupEpochRatchet`) | **Immediate (Steps 2–7 below)** |
| **`v0.5` (Months 1–4 Grant Scope)** | **Live WAN Nostr + `Iroh` QUIC + Native OS Enclave Bindings** | • Native C/Rust FFI bindings to `/dev/tpmrm0` (`tss-esapi`), Windows CNG (`NCryptSignHash`), Apple `Security.framework`, Android `KeyStore`, and I2C `cryptoauthlib` (`ATECC608B`)<br>• Live WebSocket relay pool (`wss://nos.lol`, `wss://relay.damus.io`, local `strfry`)<br>• Live `OpenMLS` (RFC 9420) TreeKEM + `iroh-blobs` QUIC hole-punching<br>• Local `127.0.0.1:1143` stateful IMAP4rev1 server for Apple Mail & Thunderbird | **Months 1–4** |
| **`v1.0` (Months 5–9 Grant Scope)** | **Audited Static Binaries, Distro Packages, Reticulum LoRa Mesh & Mobile Wrapper** | • Single 4 MB static binary (`deb`, `rpm`, `winget`, `brew`, NixOS module, Docker sidecar)<br>• Android/iOS background service (`Postbox Mobile`) with QR team onboarding<br>• Reticulum / `LXMF` 915/868 MHz LoRa radio serial bridge for off-grid robotics<br>• External cryptographic audit (Least Authority / Cure53) | **Months 5–9** |

---

## 2. Step-by-Step Module Architecture (`D:\Projects\Public\Machine-Mail\postboxd\`)

```
D:\Projects\Public\Machine-Mail\
├── postboxd/
│   ├── __init__.py          # Package exports & version
│   ├── crypto_hal.py        # Step 2: Hardware Enclave HAL, did:key/npub, P-256 X.509 cert,
│   │                        #         Forward-Secret Ratchet, Blinded Queue Tags, NIP-59
│   ├── firewall.py          # Step 3: UCAN capability engine, NIP-13 PoW stamp, NIP-60 Cashu
│   │                        #         postage escrow, CaMeL dual-plane firewall, physics clamp
│   ├── storage.py           # Step 4: SQLite persistent store (inbox, outbox, threads,
│   │                        #         Merkle audit chain) + content-addressed attachment store
│   ├── teams.py             # Step 5: Serverless @org.mimp CRDT directory, epoch-group BROADCAST,
│   │                        #         deterministic ANYCAST_QUEUE lock, K-of-M QUORUM_GATE
│   ├── bridges.py           # Step 6: Real 127.0.0.1 TCP SMTP server, JMAP/HTTP JSON server,
│   │                        #         and MCP JSON-RPC 2.0 tool server for AI agents
│   └── cli.py               # Step 7: CLI entrypoint (`postbox init | status | send | serve`)
└── tests/
    └── test_full_stack.py   # Step 7: Automated end-to-end verification suite (12 integration tests)
```

---

## 3. Detailed Step-by-Step Execution Checklist

### Step 2: `postboxd/crypto_hal.py` — Silicon Identity & Cryptographic Engine
- [x] `HardwareEnclaveHAL`: Deterministic & random key generation for `secp256k1` (Nostr/transport) and non-exportable `secp256r1` (`P-256` hardware enclave).
- [x] Factory X.509 Silicon Certificate issuance & offline verification (`verify_x509_chain`).
- [x] `NIP-MIMP` rumor canonicalization (`kind: 1401`, `1402`, `1403`, `10051`) and `p256_sig` attachment.
- [x] `NIP-44` AEAD encryption + `NIP-59` 3-layer `Rumor -> Seal (13) -> GiftWrap (1059)` with randomized timestamp.
- [x] `RatchetSession`: Per-message forward-secret chain key ratcheting + immediate key erasure + rotating `blinded_queue_tag` derivation.

### Step 3: `postboxd/firewall.py` — `CaMeL` Agentic Firewall, UCAN & Postage Gate
- [x] `UCANToken`: Offline creation, attenuation, expiry check, and signature verification.
- [x] `PowStamp`: `NIP-13` leading-zero-bit SHA-256 miner and sub-millisecond verifier.
- [x] `CashuPostageGate`: `NIP-60` ecash token verification, auto-refund on legitimate reply, and auto-melt/slash on spam or prompt injection.
- [x] `CaMeLFirewall`: Enforces strict separation between `human_markdown` (quarantined display plane) and `typed_intent` (privileged control plane), blocks adversarial override phrases, and applies deterministic hardware safety bounds (`PhysicsClamp`).

### Step 4: `postboxd/storage.py` — SQLite Mail Store, Merkle Audit Log & Blob Engine
- [x] `PostboxStorage`: SQLite schema (`messages`, `threads`, `mls_groups`, `org_members`, `merkle_audit_log`, `blobs`).
- [x] `BlobStore`: Extracts attachments from outgoing MIME messages, computes `blake3`/`sha256` content address, encrypts with per-blob AEAD key, and stores locally for Blossom retrieval (`Iroh` is roadmap).
- [x] `MerkleAuditChain` (`ESCORT_AUDIT`): Links every `kind: 1402` hardware receipt to the previous receipt's hash (`prev_merkle_root -> new_merkle_root`) so tampering with any historical log entry is mathematically detectable.

### Step 5: `postboxd/teams.py` — Multi-Machine Organizations & Team Modes
- [x] `OrgDirectory`: Manages `@<org>.mimp` device aliases, hardware enclave public keys, and roles.
- [x] `TeamGroupEngine`:
  - `BROADCAST`: Delivers encrypted epoch messages to all subscribed devices.
  - `ANYCAST_QUEUE`: Evaluates eligible idle workers (`busy_pct < threshold`) and resolves simultaneous `kind: 1403` `ANYCAST_CLAIM` commits via deterministic `min(SHA256(job_id || claim_id))`.
  - `QUORUM_GATE`: Holds high-risk proposals until $K$-of-$M$ distinct Admin hardware enclave signatures are verified on the thread.
  - `revoke_member()`: Advances the group epoch $E \to E+1$ and locks out revoked devices in `<100 ms`.

### Step 6: `postboxd/bridges.py` — Real `127.0.0.1` TCP SMTP, JMAP/HTTP & MCP Servers
- [x] `LoopbackSMTPServer`: Multi-threaded TCP server on `127.0.0.1` speaking RFC 5321 (`EHLO`, `MAIL FROM`, `RCPT TO`, `DATA`, `QUIT`), parsing RFC 5322 MIME emails from Python `smtplib` or desktop clients, signing with `HardwareEnclaveHAL`, and routing into the MIMP bus.
- [x] `LoopbackJMAPServer`: HTTP JSON server on `127.0.0.1` implementing `/jmap` (`Email/query`, `Email/get`, `Email/set`) and `/api/v1/status`.
- [x] `PostboxMCPServer`: Model Context Protocol JSON-RPC 2.0 dispatcher exposing `tools/list` and `tools/call` (`postbox_send`, `postbox_inbox`, `postbox_claim_job`, `postbox_cosign_quorum`, `postbox_verify_audit_chain`).

### Step 7: `postboxd/cli.py` & `tests/test_full_stack.py`
- [x] End-to-end test suite verifying all 12 functional and adversarial security invariants over real loopback sockets and SQLite persistence.
