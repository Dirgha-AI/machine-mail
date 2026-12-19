# Open-Source Landscape Audit — the niche around Machine Mail

**Date:** 2026-12-19 · **Method:** GitHub API licence/activity verification +
raw LICENSE/README checks per repo. Star counts are as-of that date.
Licence is the deciding constraint more often than technology: several
best-in-class projects are AGPL/GPL/custom-licence and cannot be linked into
an MIT OR Apache-2.0 codebase.

## How to read verdicts

- **Adopt** — integrate (code, protocol, or patterns) now
- **Interoperate** — wire-compatible, separate process/library, no code copy
- **Watch** — track; concepts only (often licence-blocked)
- **Reject** — wrong shape and/or licence poison for this codebase

## Licence poison summary (do not link/copy)

| Licence | Projects | Handling |
|---|---|---|
| AGPL-3.0 | SimpleX, libsignal, Stalwart (or proprietary SELv3), Briar Desktop | Concepts only; network-copyleft kills a daemon-as-service |
| GPL-3.0 | Session/libsession, Briar Android, Meshtastic fw+python, RNode firmware, Proton Bridge, NomadNet | Stock-hardware/serial-boundary interop only; never import |
| Custom (MIT-like + harm/AI-training bans) | Reticulum, LXMF | Sidecar process only, pending licence counsel |
| CC BY-NC-SA 4.0 | Sideband | Never embed; UX reference only |
| MPL-2.0 (file copyleft) | chatmail/core | Interoperate as separate daemon; don't vendor files |
| CLA / review each file | anything `NOASSERTION` on GitHub API | Verify the LICENSE file directly before any reuse |

Clean (MIT/Apache/Unlicense/BSD): OpenMLS, Marmot+MDK, chatmail/relay,
Cwtch, Matrix SDKs, XMTP, iroh family, libp2p family, Cashu CDK/Nutshell,
Blossom spec/servers, UCAN impls, did:key spec, nostr-double-ratchet, Mailpit.

---

## Layer 1 — Decentralised secure messaging & email

| Project | Licence | Verdict | Key point |
|---|---|---|---|
| **Marmot spec + MDK** (`marmot-protocol/marmot`, `…/mdk`) | MIT | **Interoperate (groups)** | Adopted MLS-over-Nostr spec; MDK (Rust/OpenMLS, used by White Noise) has the partition/convergence model Machine Mail groups must match or fragment from the ecosystem |
| **OpenMLS** (`openmls/openmls`) | MIT | **Adopt as engine of record** | RFC 9420, SRLabs-audited, under MDK+XMTP+Wire. Re-implementing MLS is explicitly rejected |
| **NIP-17/44/59** (`nostr-protocol/nips`) | spec (no licence) | **Adopt (1:1 substrate)** | Gift wraps hide metadata; but spec admits: no FS/PCS/PQ in NIP-44, NIP-17 doesn't scale past ~10 recipients, `p` tag still exposed |
| **nostr-double-ratchet** (`irislib`) | MIT | Adopt algorithm/vectors | MIT-clean FS+PCS 1:1 option; 25★ TS prototype — port the algorithm, don't depend on the library |
| **chatmail/core** + **chatmail/relay** (ex-`deltachat/*`) | MPL-2.0 / MIT | **Interoperate (email)** | Only production E2E email stack (Autocrypt/OpenPGP over SMTP/IMAP). No FS/PCS, no attestation/mesh/postage. Machine Mail must federate at MIME level or forfeit "inbox" |
| **SimpleX** (`simplex-chat`) | AGPL-3.0 ⚠️ | Watch/differentiate | Best metadata design (no IDs, queue-as-capability), 19.9k★. Licence blocks code; ID-less model clashes with attested identity + postage |
| **Briar/Bramble** (`briar/briar`) | GPL-3.0 ⚠️ | Watch (design) | Only mature offline BLE/Wi-Fi sync design; transport plugins + DTN retransmission are the reference. Android-only, GPL |
| **Cwtch** (`git.openprivacy.ca`, not GitHub) | MIT | Watch | Metadata-context threat model (Who/Where/When/How) worth adopting wholesale; Tor-only |
| **Session** (`session-foundation/*`, ex-oxen-io archived) | GPL-3.0 ⚠️ | Reject code | Staked service-node swarm ≈ our redundant-custody idea, but network-specific and GPL |
| **Matrix** (Megolm prod / MLS MSC4256 exp.) | Apache-2.0 | Watch MLS | Documented failure mode to avoid: server-controlled membership (ghost members). MLS not shipped |
| **XMTP** (`xmtp/libxmtp`) | MIT | Interoperate (learning) | Proves MLS-over-store-and-forward at scale; identity roots in EVM — rails we deliberately avoid |
| **Signal libsignal** | AGPL-3.0 ⚠️ | Reject code | Cite double-ratchet/Sesame algorithms only (already clean-roomed by nostr-double-ratchet) |
| **mls-rs** (`awslabs/mls-rs`) | Apache-2.0 | Watch (fallback engine) | Conformance-validated, no full audit; SQLite transaction discipline worth mirroring |

## Layer 2 — Mesh transports, P2P blobs, capabilities

| Project | Licence | Verdict | Key point |
|---|---|---|---|
| **Reticulum + LXMF** (`markqvist/*`) | Custom ⚠️ | **Interoperate via sidecar** | Only real LoRa DTN stack; runs on Python hosts (needs `cryptography` dep), never on MCUs. Custom licence bans AI-training use — sidecar isolation + counsel required. MCU path = **microReticulum** (Apache-2.0, ESP32) |
| **Bitchat** (`permissionlesstech/bitchat`, Swift Unlicense; Android MIT) | Clean | Watch / phone-gateway later | BLE is real but **phone-only** (iOS/Android); no official headless daemon. Borrow courier/spray-and-wait + Noise patterns; persistent peer ID leaks presence by design |
| **iroh / iroh-blobs** (`n0-computer/*`) | Apache-2.0/MIT | **Adopt (optional extra)** | Official Python wheels exist for core QUIC streams (not blobs — FFI excludes them). BlobTicket addressing maps to attachments; implement SHA-256 blob framing over streams |
| **libp2p family** (spec/go/rust/js/py) | MIT/Apache | Watch | Mature elsewhere, weakest in Python; running two P2P stacks is unjustified — pick iroh |
| **Meshtastic** (fw + python) | GPL-3.0 ⚠️ | Interoperate as radio edge | Stock nodes via own thin PhoneAPI/serial client only; importing their Python makes us GPL. Frames too small for mail bodies |
| **Yggdrasil** | LGPL-3.0+exc. | Watch | IPv6 overlay over IP — solves censorship-resilience, not offline radio |
| **UCAN** (spec + rs/ts/go/ucanto) | Spec CSL / Apache | **Adopt model, own minimal verifier** | Delegation semantics fit mailbox grants; no confinement/revocation-in-partition; no Python impl exists. Bind UCAN to hardware-attested DID = our differentiator |
| **Blossom** (NIP-B7/BUD-01…, `hzrd149/blossom`) | Unlicense | **Adopt client** | SHA-256-addressed HTTP blobs, near-stdlib client. Specs still draft; encrypt-before-upload is client's job (we do) |
| **Ceramic/IDX** | Apache/MIT | Reject | JS-only, chain-anchored, decaying (last pushes 2024–25) |

## Layer 3 — Mail servers, agent mail, ecash postage, identity, AI safety

| Project | Licence | Verdict | Key point |
|---|---|---|---|
| **Stalwart** (`stalwartlabs/stalwart`) | AGPL-3.0 or SELv3 ⚠️ | Interoperate as binary only | Production JMAP/IMAP/SMTP reference behaviour; never embed |
| **Proton Mail Bridge** | GPL-3.0 ⚠️ | Pattern reference | Proves loopback IMAP/SMTP bridge in production — to a closed service. Loopback shape itself is **not novel** |
| **Nostr Mail Bridge** (`nogringo/nostr-mail-bridge`) | MIT | **Must cite/differentiate** | Nearest prior art: SMTP(25) ↔ NIP-59. But public MX + bridge-held key + no IMAP/JMAP/loopback/attestation. Do not claim "first SMTP↔decentralised bridge" |
| **AgentMail** (+ python/node/mcp clients MIT) | SaaS closed | Watch (competitor) | Owns hosted deliverability (DKIM/IP reputation/SOC2) and "email for agents" positioning. We sell local attestation/privacy instead |
| **MCP email servers** (Wh1isper BSD-3 449★; GongRzhe MIT stale; 20+ clones) | Mixed | Borrow patterns | Category saturated: all are clients to remote IMAP/Gmail. Licence-less repos = no rights, reject. Our MCP must be the attested daemon's own surface |
| **Mailpit** / **GreenMail** | MIT / Apache-2.0 | Adopt (test infra) | SMTP capture/test servers for the dev loop |
| **Cashu CDK / Nutshell** | Apache/MIT; MIT | **Interoperate (protocol)** | Speak NUT HTTP API from stdlib; run Nutshell (Python) as test mint. Rust CDK doesn't embed |
| **Rythm** (SaaS) | Closed | Watch (competitor) | **Non-refundable** Cashu cover-charge email postage already in production since 2025 (Gmail/Outlook). Our claim must be *refundable bonds + machine recipients* |
| **NIP-13 PoW** | spec | Adopt concept | Difficulty-commitment trick (`nonce` tag); cite Hashcash (1997) email precedent |
| **NIP-60 / NIP-47 (NWC)** | spec / Apache (Alby Hub) | Watch | Wallet-state sync / remote wallet control; core NWC can't create/cancel hold invoices |
| **x402** (`x402-foundation/x402`) | Apache-2.0 | Watch (HTTP tasks) | 402 machine payments, `upto` ≈ bounded escrow; SMTP has no 402 handshake — not an email-postage substitute |
| **LND hold invoices** | MIT | Adopt via REST | `AddHodlInvoice` accepted-state is the escrow primitive; timeouts/policy are ours |
| **did:key spec** (w3c-ccg) | spec | **Adopt (implemented 2026-12-19)** | P-256 `0x1200`/`zDn…`, secp256k1 `0xe7`/`zQ3sh…` — now conformant in `crypto_hal.py` with spec-vector tests. No maintained Python library exists (we wrote the encoder) |
| **CaMeL** (arXiv:2503.18813; `google-research/camel-prompt-injection`) | paper / Apache-2.0 | Adopt design, reject code | Research artifact, explicitly not maintained/secure as a product. Capability tags + tool-boundary policy is the design to port into the daemon |
| **Apache James** | Apache-2.0 | Watch | Clean-licence heavyweight Java mail server; interop test peer at most |

## What is actually novel (honest assessment)

**Do not claim first:** loopback IMAP/SMTP bridging (Proton Bridge);
SMTP↔decentralised bridging (Nostr Mail Bridge); hosted agent email
(AgentMail); generic MCP-over-IMAP (dozens); non-refundable ecash postage
(Rythm, in production); PoW postage (Hashcash/NIP-13); did:key encoding;
control/data-flow prompt-injection defence (CaMeL).

**Novel as an integrated whole (not found anywhere):**

1. A **loopback-only** daemon exposing SMTP+IMAP+JMAP+MCP from one
   **hardware-attested P-256 did:key** host.
2. **Refundable ecash bonds for machine mail** — forfeit on verified abuse,
   return on accept, auto-refund after locktime (NUT-10 `after` leaves;
   mint-dependent today, design sketch "ShieldMail" only).
3. **HODL escrow bound to email task acceptance** semantics.
4. **Hardware attestation bound to capability delegation** (UCAN-over-attested-DID) —
   every comparable system binds identity to a software key only.

## Architecture consequences (adopted)

- **Stdlib core + optional extras/sidecars.** "Stdlib-only" cannot survive
  contact with real transports; sidecar processes also isolate licences
  (Reticulum, Meshtastic, Stalwart).
- **Year 1 transports:** loopback/IP (done), iroh streams (optional extra),
  Blossom client (done-ish), UCAN-shaped internal capabilities.
- **Group messaging:** Marmot/MDK interop via spec; OpenMLS engine via
  Rust sidecar/FFI when group E2E becomes core — not a Python MLS rewrite.
- **BLE/LoRa:** keep framing models; define serial/KISS/PhoneAPI bridge
  interface now; real radios via phone gateway (Bitchat), RNS sidecar, or
  microReticulum on MCU — in that order of effort.
- **Email interop:** Autocrypt/OpenPGP header compatibility with chatmail
  is required for the "inbox" claim (MPL core stays external).
