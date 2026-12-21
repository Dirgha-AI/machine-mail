# Machine Mail: Device-Rooted Identity, Capability-Gated Agent Mail, Refundable Postage and a Paid Inbox in a Loopback Mail Daemon

Salik Shah, Dirgha (corresponding author)

Preprint — v0.1.1, 21 December 2026

Revision — 21 December 2026: post-v0.1.1 `main` (waves R1–R6, unreleased), with cloud-sandbox deployment evidence.

## Abstract

Every server, robot, drone and AI agent that needs asynchronous mail today must rent a cloud mailbox: a domain, DNS MX/SPF/DKIM records, KYC and a per-message fee; devices behind CGNAT, on intermittent links, or inside a factory with no WAN have no inbox at all. Machine Mail (`postboxd`, implementing the Machine Identity Mail Protocol, MIMP) is a loopback mail daemon that derives a self-certifying address from a device's own keys, exposes SMTP, IMAP4rev1, JMAP and MCP endpoints on `127.0.0.1` and carries sealed envelopes over relays or offline bearers. Dirgha Inbox is the human-facing console on the same engine: a Gmail-style monochrome web application where a human and a bounded swarm of agent teammates review machine mail together, approval of a typed command is refused unless the sender is a verified machine, the message is not quarantined and the capability covers the command, and recipients may set a price for priority access behind one escrow state machine. Version 0.1.1 (21 December 2026) adds a TLS-required IMAP/SMTP gateway verified end-to-end with stock K-9 Mail on Android over Tailscale (INBOX and Sent mailboxes, per-message UIDs, RFC 5322 SMTP parsing), a 24-tool MCP server whose HTTP bridge lets a live coding agent read and reply through the running inbox, and a redesigned console. Post-release waves on `main` (unreleased after the v0.1.1 tag) add seven mailboxes with durable per-message UIDs, RFC 3501 SEARCH criteria and IDLE push, FTS5-ranked search, a read-only JMAP subset, an opt-in outbound DKIM relay, opt-in inbound SPF/DKIM/DMARC verification and an MX listener, an allowlist HTML sanitiser, forward schema migrations, RBAC/proxy-header auth, rate limits and quotas, and signed new-mail webhooks. We contribute an integration, not a primitive: `did:key` identity that can be bound to a hardware-held key, capability-gated inbound agent mail, refundable postage and a gated paid inbox in one loopback system, explicitly built on prior art credited in Section 2. On Windows 10 with 8 GB RAM and Python 3.12.6 we measure a median 216.4 ms loopback SMTP send-to-inbox round trip (n = 10), a 1.27 s console start to first healthy response and a 26.8 MB working set, and count 1,616 test functions across 107 test modules on `main` (1,150 across 88 at the v0.1.1 tag; the recorded v0.1.1 local run reports 1,117 passed and 29 skipped; CI was last reported green on `main` at `dcef8eb`). In dated field observations (2026-12-19 to 2026-12-21), a sealed gift wrap crossed a public relay and arrived as a `VERIFIED_MACHINE` thread under a second identity, a live coding agent completed a list, read, reply and new-mail sequence over MCP in 13 s, 6 of 22 public Nostr relays answered from this network, and in a cloud microVM sandbox experiment the daemon started healthy in 101 ms, a phone mail crossed a public relay into the sandbox identity as `VERIFIED_MACHINE` (trust 850) and a reply returned to the phone inbox. We do not claim MLS conformance, production hardware attestation, real BLE/LoRa drivers, a full internet mail service (the opt-in MX listener is receive-only, cleartext and does not sign outbound mail), live payment-rail credentials, or an independent audit.

## 1 Introduction

Machine-generated mail is trapped inside centralised relays. A Linux server emails through a hosted API; a robot or drone behind CGNAT cannot email at all; an AI agent gets an address only by renting a SaaS inbox. Inbound mail has also become an attack surface for agents, because a single poisoned message can hijack an agent's tools when prose and commands share one channel. And the mailbox is increasingly a market: strangers want a recipient's attention, and recipients increasingly want to be paid for it.

Machine Mail asks a different question: what if the device is the mail server, its identity is derived from its own keys (and held in its own silicon where an enclave exists), and the transport is whatever is available, whether relay, LAN or radio? Dirgha Inbox then asks what the human-facing mail client for such machines should look like: not a webmail bolted onto a cloud provider, but a console where trust verdicts, quarantined prose, capability-gated typed commands and money are first-class and enforced in one store.

We built `postboxd`, a Python standard-library daemon implementing MIMP: SMTP, IMAP4rev1, JMAP/webmail and Model Context Protocol (MCP) JSON-RPC on `127.0.0.1`, so existing clients and agent harnesses work unchanged. Identity is a `did:key` over secp256k1 and, where available, a non-exportable P-256 enclave key; messages are sealed NIP-59-style envelopes over Nostr relays, with Blossom for blobs and models for BLE and LoRa; inbound prose is quarantined as display-only text and only capability-authorised typed intents can act; cold senders attach refundable proof-of-work or ecash postage. On the same store, `inbox/` adds Dirgha Inbox: deterministic triage, Avatar swarm triage, a Paid Inbox, SQLite persistence, content-addressed attachments, SSE updates, a TLS-required IMAP4rev1+SMTP gateway, a PWA and a 24-tool MCP server.

This is version 0.1.1 (21 December 2026), after tags `v0.1.0` (commit `292dcc7`) and `v0.1.1` (commit `7f0e2bd`). Relative to the v0.5 draft (19 December 2026) the core mechanisms are unchanged, but the product now has its public name (Machine Mail, a Dirgha project; the console remains Dirgha Inbox), a demo organisation `dirgha.mail` (`laptop@dirgha.mail`, `phone@dirgha.mail`, `linux@dirgha.mail`), and two capabilities that were only protocol-tested before: stock K-9 Mail on Android verified end-to-end against the TLS gateway over Tailscale (INBOX synced, Sent via `\Sent`, replies as new UIDs, RFC 5322 `DATA` parsing), and a live coding agent (opencode) listing, reading, replying and composing through the running console over the MCP HTTP bridge. The test suite has grown from a 460-test prototype to 1,150 test functions across 88 modules at the tag — and to 1,616 test functions across 107 modules on the unreleased `main` after waves R1–R6 (FTS5 search, durable IMAP mailboxes/SEARCH/IDLE, outbound DKIM relay, read-only JMAP, per-user isolation and quotas, inbound SPF/DKIM/DMARC, webhook, RBAC/proxy auth, packaging, an MX listener, an HTML sanitiser and schema migrations) — the MCP server from 23 to 24 tools (`inbox_compose`), and the console has been redesigned. Source code, tests and evidence are available at `github.com/Dirgha-AI/machine-mail`; the project is dual-licensed MIT OR Apache-2.0 and described as a pre-audit research release. This paper is a prototype description with measurements, not a security proof.

### 1.1 Contributions

- **(a) Integration.** One loopback system in which attestable `did:key` identity, capability-gated inbound mail, refundable postage and a gated paid inbox share one message path and one store; each element exists separately (Section 2).
- **(b) Identity and envelopes.** A stdlib `did:key` encoder for secp256k1 (`0xe7`) and compressed P-256 (`0x1200`) checked against the spec's generator-point vector; NIP-44 v2 checked against the official vectors; a NIP-59 wire-conformant seal/gift-wrap with NIP-01 ids and BIP-340 signatures on both layers. Third-party NIP-59 interop is not yet tested.
- **(c) Agent firewall.** A CaMeL-style split plane at the mail boundary: display-only prose versus UCAN-authorised typed intents, deterministic physical bounds, nonce-fenced untrusted MCP output, a prompt-injection guard (114 of 114 corpus cases blocked), and a store-enforced approval gate.
- **(d) Postage and Paid Inbox.** Refundable postage bonds (verifier implemented, lifecycle mint-dependent) and, on the same store, a Paid Inbox with recipient price policies, fixed-price acceptance, a ranked priority-slot auction in which winners pay their own bid, an escrow state machine (`ESCROWED`, `PRIORITY`, `REFUNDED`, `SLASHED`), five rail implementations behind one interface, replay-safe settlement and earnings receipts. Refund-on-reply and slash are unit-tested escrow-engine methods the store/compose reply path does not call yet.
- **(e) Dirgha Inbox and standard clients.** A zero-dependency console, PWA and companion surfaces: store-enforced gate, deterministic triage, a bounded host-scored Avatar swarm that only proposes, a TLS-required IMAP4rev1+SMTP gateway serving stock clients (K-9 Mail on Android verified 2026-12-21; Thunderbird desktop not run), and a 24-tool MCP server with a live HTTP bridge.
- **(f) Implementation and dated measurements.** An open-source, dependency-free reference with 1,616 test functions across 107 modules on `main` (1,150 across 88 at the v0.1.1 tag), a five-cell CI matrix plus audit gates last reported green on `main` at `dcef8eb`, a 39-claim evidence map (22 mapped, 15 partial, 2 gap), fresh single-host measurements on 2026-12-21, a cloud-sandbox deployment experiment on 2026-12-21, and field observations from 2026-12-19 to 2026-12-21. The full suite was not re-run for this paper; Section 5.4 separates CI-verified, locally recorded and freshly measured numbers.

### 1.2 Non-claims

We do not claim the first loopback mail bridge (Proton Mail Bridge), the first SMTP-to-decentralised bridge (Nostr Mail Bridge), the first hosted agent-email service [37] or agent-email task protocol (OpenAgentEmail), the first Gmail-style open-source inbox [35], the first paid inbox (Earn.com, BitBounce, attention bonds), the first ecash or proof-of-work postage (Rythm; Hashcash/NIP-13), the first `did:key` encoding, or the first control/data-flow defence against prompt injection (CaMeL). We implement neither RFC 9420 MLS, nor production hardware attestation, nor real BLE/LoRa radio drivers, nor a complete internet mail service (the opt-in MX listener is receive-only, cleartext and does not sign outbound mail), nor live payment-rail settlement, nor a native Android application.

## 2 Background and related work

### 2.1 Secure messaging and group protocols

Signal's Double Ratchet [17] established forward secrecy and post-compromise security for 1:1 messaging; `libsignal` [51] is AGPL-3.0, so we cite the algorithm, never the code. On Nostr, NIP-17, NIP-44 and NIP-59 [4] provide private messages inside gift wrap; relays see opaque events, but the specs note no forward secrecy, post-compromise security or post-quantum protection in NIP-44, a practical limit of about ten recipients for NIP-17, and an exposed `p` tag. Our pairwise layer is a persistent Double Ratchet checked against a pinned 12-step transcript generated from the public specification plus property and state-compromise tests, a self-consistency check rather than an external conformance claim; NIP-44 v2 is checked against the official vectors. Marmot [28] defines MLS-over-Nostr groups and MDK [29] (Rust, on OpenMLS [27]) is used by White Noise; OpenMLS is the engine of record (RFC 9420 [13], MIT, independently audited), and re-implementing MLS in Python is not our plan. SimpleX [47], Briar [46], Cwtch [48], XMTP [49] and Matrix [50] are related messaging systems whose models (ID-less queues, DTN sync, metadata contexts, EVM-rooted identity, server-controlled membership) we cite but do not adopt. Our group epoch ratchet is an HKDF/SHA-256 construction modelled on MLS semantics, not RFC 9420, and is not described as MLS; real OpenMLS lives only behind an optional Rust subprocess sidecar that must be built manually and is not wired into the default daemon path.

### 2.2 Email bridges, mail servers and open inboxes

Proton Mail Bridge [30] proves the loopback IMAP/SMTP bridge shape in production, but against a closed service under GPL-3.0; the shape is not novel. Nostr Mail Bridge [31] is the nearest prior art: SMTP on port 25 bridged to NIP-59, but with a public MX, a bridge-held key, and no IMAP, JMAP, loopback or attestation; we do not claim the first SMTP-to-decentralised bridge. Delta Chat and chatmail [32] are the only production end-to-end email stack (Autocrypt/OpenPGP over SMTP/IMAP); `chatmail/core` is MPL-2.0, inter-operates only as a separate process, and has no attestation, mesh or postage, so our "inbox" claim will require MIME-level interoperability with them (future work). Stalwart [33] is a production JMAP/IMAP/SMTP reference we may test against as a binary but never embed (AGPL-3.0); Mailpit and GreenMail [34] are test infrastructure.

An MIT-licensed open-source Gmail alternative [35] is the reference for Dirgha Inbox's design tokens and three-pane layout, while the implementation is original, zero-asset vanilla JavaScript with no build step. Console icons are Phosphor Icons (MIT) vendored inline [58]; the PWA ships DakYak mascot icons base64-embedded in `inbox/pwa.py`. No GPL or AGPL code was copied. The gateway targets stock clients: K-9 Mail / Thunderbird for Android [39] (Apache-2.0) and Thunderbird desktop [40], using IMAP4rev1 [5], SMTP [6], RFC 5322 [7], RFC 2047 [8] and RFC 6154 special-use mailboxes [9]; it advertises `INBOX` and `Sent` (`\Sent`) and speaks enough of the K-9 probe sequence to sync on a physical Android device.

### 2.3 Agent mail, postage and machine payments

Hosted agent-email services [37] hold the deliverability, DKIM reputation and compliance position we do not have; we position the opposite way: local, attested and self-contained. MCP email servers (for example `Wh1isper/mcp-email-server` [38], BSD-3) are clients to remote IMAP/Gmail accounts; ours is the daemon's own. OpenAgentEmail [36] (Apache-2.0) is the closest open-source agent-email peer and the source of our taxonomy: task states, the nonce-fenced `UNTRUSTED EXTERNAL EMAIL` treatment, the mail/task/approval tool split, and the rule that an approval records a decision and never executes it. Dirgha Inbox adopts these patterns; its gate is enforced server-side in the store, which OpenAgentEmail does not claim to do.

Rythm [54] has put non-refundable Cashu cover-charge email postage into production for Gmail and Outlook; our claim is therefore refundable bonds for machine recipients, not "postage first". Proof-of-work postage goes back to Hashcash [18] and now NIP-13 [4]; Cashu [20] provides Chaumian ecash [19] with NUT-10 `after` leaves for locktime; LND hold invoices [22] are the escrow primitive, with policy and timeouts ours; x402 [26] standardises HTTP 402 machine payments, but SMTP has no 402 handshake.

Paid inboxes are older than agent mail: Earn.com (formerly 21.co, acquired by Coinbase in 2018) charged senders a BTC price per message and paid for replies [55]; BitBounce (2017) was an email paywall with a free-sender allowlist [56]; attention bonds were analysed by Kraut et al. [52] and Loder, Van Alstyne and Wash [53]; CentMail attached charity stamps. The Paid Inbox synthesises these (reserve price, free-sender allowlist, escrow with capture, refund and slash, priority-slot auctions) behind the same capability gate and settlement ledger as the rest of the mail path.

On agent safety, CaMeL [23] is the reference for control/data-flow separation with capability tags; we adopt the design at the mail boundary and reject the research code. AP2 [25] and the MCP specification including its authorisation profile [24] are cited as context and not implemented. The Inbox has opt-in signed-request authentication (`INBOX_AUTH_KEYS`, NIP-98-style kind 27235 events, BIP-340, replay cache, viewer/approver/admin roles) for API and MCP clients, but it does not cover the browser console or the SSE stream (Section 6.3).

### 2.4 Mesh and decentralised transports

Reticulum/LXMF [42] is the only mature LoRa DTN stack, runs on Python hosts, and carries a custom licence that bans AI-training use: sidecar only. Bitchat [41] has real BLE mesh on phones but no headless daemon; its courier/spray-and-wait design is the reference. Meshtastic [43] is a GPL-3.0 radio edge we could interoperate with through a thin client but never import. iroh [44] is the clean QUIC option; Blossom [45] is a near-stdlib HTTP blob client. Our BLE and LoRa paths are framing models or injectable adapters with no radio drivers (Section 3.6).

### 2.5 Positioning

Every individual mechanism in Machine Mail has a stronger, more mature implementation elsewhere. The defensible claim is the combination: a loopback-only daemon exposing SMTP, IMAP, JMAP and MCP from one device-rooted `did:key`, with capability gating, refundable postage and a gated paid inbox on one message path and one store. Appendix A lists the landscape audit. **Sovereignty, not consensus.** The comparison to Bitcoin holds at one layer only. We take the sovereignty stance: keys are held by the device, the address is derived rather than rented, no account is needed, and verification is local. We deliberately do not take consensus: no global ledger, no mining, no shared state every participant must agree on, and no token issued or required. Each mailbox is its own authority, and the payment rails are optional adapters behind one escrow interface.

### 2.6 What is borrowed and what is new

Borrowed: the `did:key` method [1]; NIP-44 v2 and NIP-59 [4]; the Signal Double Ratchet [17]; IMAP4rev1 [5], SMTP [6], RFC 5322 [7] and JMAP [11, 12]; OpenMLS [27] (RFC 9420 [13]) as the group engine of record; RFC 9162 [14]; BIP-340 [16] and RFC 8032 [15]; Hashcash [18], Cashu [20] and LND hold invoices [22]; the CaMeL pattern [23]; OpenAgentEmail's taxonomy [36]; the Earn.com/BitBounce/attention-bond paid-inbox line [52, 53, 55, 56]; open-source webmail design tokens [35]; Phosphor Icons [58]; K-9 Mail [39]; and opencode [60] for the agent rehearsal. New in this paper and the implementation it describes are: (i) the integration itself, one loopback daemon and console in which device-rooted identity, capability-gated typed intents, refundable postage bonds and an escrowed paid inbox share one message path and one SQLite store, with the approval gate enforced in the store rather than the UI; (ii) the store-enforced agent gate with deterministic triage, nonce-fenced untrusted text and a bounded, host-scored Avatar swarm that proposes but never executes; (iii) a spec-conformant stdlib `did:key` encoder and a NIP-59 wire-conformant envelope layer; (iv) the gateway work (TLS IMAP/SMTP with scoped app passwords, per-message UIDs, `Sent`, RFC 5322 parsing, and a 24-tool MCP server with a live HTTP bridge, verified with K-9 Mail on Android and a live coding agent); and (v) a layered evidence base with fresh single-host measurements and dated field observations. We introduce no new cryptographic primitive, benchmark or mail standard, and we claim no borrowed component as novel.

## 3 System design

### 3.1 Loopback interfaces

`postboxd` binds `127.0.0.1`: SMTP on `:1025`, IMAP4rev1 on `:1143`, JMAP/webmail on `:8080`, MCP JSON-RPC over stdio, and a local Nostr relay on `:7777` (TCP and WebSocket [10]). `python -m inbox serve` adds the console and JSON API on `:8090` and its TLS-required IMAP4rev1 and SMTP gateway. Loopback trusts the local machine (`--host 0.0.0.0` is LAN-only and unauthenticated); the gateway is the exception and requires TLS and scoped app passwords.

### 3.2 Identity: device-rooted, attestable `did:key`

Each node holds a secp256k1 identity (Nostr `npub`, BIP-340 [16]) and, where an enclave exists, a non-exportable P-256 device key. Windows CNG is the only live hardware-key backend; Linux TPM 2.0 is optional and probe-first, macOS Secure Enclave and Android StrongBox are probe-only, ATECC608B is modelled, and the software fallback is never labelled hardware-backed. Addresses are `<handle>@<org>.mimp`; the demo organisation is `dirgha.mail` (`laptop@dirgha.mail`, `phone@dirgha.mail`, `linux@dirgha.mail`). The DID is W3C `did:key` [1] (multicodec `0xe7` or `0x1200`, base58btc), with a stdlib encoder tested against the spec's generator-point vector. A silicon certificate binds the enclave key to a factory CA; the built-in CA is a demo (`FACTORY_CA_IS_DEMO`) that the CLI refuses unless `--dev` or `MIMP_DEV_DEMO_CA=1`, production injects `MIMP_FACTORY_CA_SECRET_HEX`, and certificates carry a 24 h validity window bound to the subject key. Hardware attestations are VC-shaped [2] with an injectable evidence verifier, not certified W3C VCs. Helpers: NIP-19/NIP-05/`did:web` discovery, an address book and QR onboarding (versions 1 to 12, up to 367 bytes). The architecture supports attestation, but shipped certificates prove nothing about real hardware: "attestable", not "attested".

### 3.3 Sealed envelopes

Messages are canonical Nostr events in a NIP-59-style seal/gift-wrap with NIP-44 v2 (official vectors), rotating blinded tags and randomised timestamps. The wire encoding is NIP-59-conformant (`kind:13` Seal and `kind:1059` content are the bare NIP-44 v2 base64 string; legacy JSON wraps are decrypted on read), with NIP-01 ids and BIP-340 signatures enforced on both layers. The envelope is verified against the spec, our own client and one public relay, not a third-party NIP-59 client. A persistent pairwise Double Ratchet is checked against a pinned 12-step transcript plus property and state-compromise tests; the group ratchet is an HKDF/SHA-256 epoch construction (`GroupEpochRatchet`); neither is independently reviewed. Plaintext persists in SQLite, so there is no at-rest forward-secrecy or post-compromise-security claim; `MIMP_STATE_KEY` seals node secrets at rest and without it they are plaintext.

### 3.4 Split-plane agent firewall

Inbound subject, body and attachments are quarantined as display-only `human_markdown`; only schema-validated `typed_intent` payloads authorised by UCAN chains [3] trigger tool calls, and physical parameters pass `PhysicsClamp`. Chains are BIP-340 verified by our minimal verifier. This is a CaMeL [23] policy subset at the mail boundary, not an LLM-program interpreter: the agent may read prose, but prose cannot create authority; tested, not proven. Supporting pieces: a prompt-injection normalisation guard (114 of 114 corpus cases blocked, benign controls clean), scoped tool tokens enforced per MCP call, signed Ed25519 [15] tool receipts, an A2A card and an ACP bridge.

### 3.5 Postage and escrow

Cold senders attach Hashcash proof of work (NIP-13-style, over the event id) or a Cashu token [20]; accepted mail is refunded, abuse may be slashed; an optional LND REST [22] HODL escrow verifies TLS by default. No token is needed to run or send. Relay-side policy combines pluggable PoW, Cashu postage, reputation, per-DID quotas and injectable rspamd/CrowdSec adapters, with per-DID and per-IP token buckets (429/421) and deterministic fuzzing (100,000 policy mutations, no crash). Status: PoW and Cashu verifiers are tested; the refund/slash/auto-refund lifecycle is designed against NUT-10 `after` leaves and remains mint-dependent (NUT-10 semantics exercised against a Nutshell 0.20.2 mint [21] in earlier interop work). A Cashu wallet client (BDHKE, NUT-12 DLEQ when available) and an idempotent, testnet-default Abundance settlement adapter are implemented. The full bond lifecycle has not been run against a live mint in the Inbox.

### 3.6 Transports and platform backends: implemented vs modelled

Every bearer declares its availability, an honesty label (`real`, `simulated`, `mock`, `unavailable`) and a licence boundary in one transport registry, exposed as `postbox transports`.

**Table 1.** What exists in the prototype, and at what fidelity (v0.1.1).

| Bearer or backend | What exists in this prototype | Status |
|---|---|---|
| Loopback SMTP, IMAP4rev1, JMAP/webmail, MCP stdio | Real servers on `127.0.0.1`, exercised by tests | Implemented |
| Local Nostr relay (TCP + WebSocket) | Real relay on `:7777`; NIP-01/09/11/40/42/45/65, optional NIP-86, NIP-77 hook only | Implemented |
| `wss://` relay-sync client | Real client, TLS verified; live round trip 2026-12-20 | Implemented |
| Blossom HTTP blobs (BUD-01) | Real when configured; downloads verified against SHA-256 | Implemented (optional) |
| Windows CNG P-256 signing | Live hardware-key path on this machine; tests skip off Windows | Implemented |
| Linux TPM 2.0 | Optional, probe-first, injectable signer; skips cleanly without a TPM | Implemented (optional) |
| macOS Secure Enclave, Android StrongBox, ATECC608B, `iroh://` | Probe-only; software model; local content-addressed store only | Modelled |
| Bitchat BLE courier, Reticulum/LXMF, Meshtastic | Store-and-forward, JSON-lines sidecar and length-prefixed client over injected boundaries; no radio drivers | Modelled (injectable) |
| Group epoch ratchet; OpenMLS sidecar | HKDF/SHA-256 epochs (not RFC 9420); optional Rust subprocess, not wired into the default daemon | Modelled / sidecar |
| External internet mail (MX/SPF/DKIM/DMARC) | Opt-in receive-only MX listener (`inbox/mx.py`, `INBOX_MX_PORT`, local recipients only, cleartext, no STARTTLS/DKIM signing); opt-in inbound SPF/DKIM/DMARC verification (`INBOX_INBOUND_VERIFY=1`, SPF subset, no ARC); opt-in outbound SMTP relay with DKIM signing (`inbox/outbound.py`) | Implemented (opt-in) |

### 3.7 Storage and audit

SQLite WAL + FTS5, a content-addressed blob store and a Merkle audit chain over local events (tamper detection, not host security). The key-transparency log implements RFC 9162 [14] inclusion and consistency proofs (tested for every prefix pair up to 17 leaves, plus tamper cases), signed checkpoints, split-view detection and a witness mock; it is local, with no public witness or gossip.

### 3.8 Dirgha Inbox: console, taxonomy, gate and triage

`inbox/` is a zero-dependency web console and JSON API on the same engine: envelopes enter through `inbox/bridge.py` into `inbox/store.py`, which consults `inbox/triage.py` and is rendered by `inbox/server.py` and `inbox/ui.py`. Six demo threads in `dirgha.mail` (`th-001` to `th-006`) cover server health, a CNC spindle command, a fake invoice, a prompt injection, drone telemetry and a supplier quote. The UI is a Gmail-style monochrome three-pane console (folders Inbox, Priority, Starred, Needs review, Quarantined, Sent, Archive, Trash; search, labels, undo-send, threading, bulk actions, light/dark theme, accessible compose). The v0.1.1 redesign makes plain mail read cleanly, shows the Requested action gate only for machine actions, and folds Priority and routing details. Compose to a local `@dirgha.mail` recipient delivers to INBOX; an external recipient is saved to local Sent unless the opt-in outbound relay (`INBOX_OUTBOUND_RELAY`) is configured; identical resubmits within 10 s are deduplicated (`deduped: true`) and the Send button locks while in flight. A shared vocabulary (`inbox/taxonomy.py`) fixes four trust levels (`VERIFIED_MACHINE`, `CLASS_ONLY`, `UNVERIFIED_LEGACY`, `QUARANTINED`), three classifications, flags, four actions (`approve`, `reject`, `slash`, `refund`) and five task states. **The gate is enforced in the store, not the UI:** `approve` is refused with HTTP 403 unless the sender is `VERIFIED_MACHINE`, the message is not quarantined, and the capability covers the typed command; approve or reject refunds a locked postage bond, slash forfeits it to the treasury, and bulk actions gate per thread. An LLM hook may summarise threads but is never consulted by the gate; triage is deterministic with no model call on the decision path.

### 3.9 Avatars and bounded swarm triage

Avatars (`Triage`, `Sentinel`, `Ledger`, `Ops`) are persistent teammates with a role, instructions and memory. For a thread, up to `max_legs` Avatars each propose an action and a confidence; a host-side evaluator scores agreement plus confidence with a hard penalty for approving quarantined content and promotes the best leg only at a score of at least 70. The swarm proposes, never executes, and promotion does not bypass the gate; per-teammate budgets refuse over-budget calls with HTTP 409.

### 3.10 Paid Inbox: recipient price policy, auctions and escrow rails

A recipient sets a policy: reserve `base_price_sats`, auction on or off, priority `slots`, `window_seconds`, a `free_senders` allowlist and a `refund_on_reply` flag. A bid is held on a rail and enters `ESCROWED`; at fixed price, a bid at or above the reserve is captured on settlement and the thread becomes `PRIORITY`. In auction mode, bids inside the window are ranked by amount descending (ties earliest-first); the top `slots` are captured into `PRIORITY` and pay their own bid amount, and the rest are released as `REFUNDED`. This is a ranked priority-slot auction with the recipient price as reserve (not a Vickrey or generalised-second-price rule). Outcomes are capture on acknowledgement, release on reply (`refund_on_reply`) or slash to the treasury. Escrow states are `ESCROWED`, `PRIORITY`, `REFUNDED` and `SLASHED`; fiat and x402 bids stay `ESCROWED` until settlement. Limit: `refund_on_reply` and slash are unit-tested escrow-engine policy methods that the store/compose reply path does not call yet; the console gate's bond refund and slash act on the demo threads' postage bonds, not on Paid Inbox policy triggers.

**Table 2.** Paid Inbox rails behind one escrow interface.

| Rail | Implementation | Behaviour in this prototype |
|---|---|---|
| `ledger` | `LocalLedgerRail` | In-memory escrow for tests and demos; one shared ledger so earnings and withdrawals see every capture |
| `cashu` | `CashuBondRail` over `RefundableBondEngine` | NUT-10 bond semantics; verified against Nutshell 0.20.2 in interop docs; mock-tested in Inbox |
| `abundance` | `AbundanceRail` over `AbundanceBackend` | tUSD8 escrow API (`hold` = `POST /api/bank/escrows`, capture/release via `advance`); auth/CSRF headers, `Idempotency-Key` per bid, persisted escrow-id mapping, once-only terminal transitions; mock-daemon tested; optional LND HODL path in `postboxd/abundance_escrow.py` |
| `fiat` | `FiatInvoiceRail` (Stripe, Razorpay, Lemon Squeezy, Paddle) | Invoice created for the bid; HMAC-verified provider webhook marks it paid; fixed-price bids auto-capture on settlement |
| `x402` | `X402Rail` | 402 challenge plus `mark_settled` via `POST /api/x402/settle`; no live facilitator or USDC-on-Base settlement yet |

The fiat webhook endpoint verifies Stripe, Razorpay, Lemon Squeezy and Paddle HMAC signatures (401 on bad signature, 400 unknown invoice, 500 missing secret); settlement is replay-safe and idempotent, and `GET /api/earnings` and `POST /api/withdraw` record receipts. No provider keys live in the repository. Abundance's [57] HTTP escrow surface is a tUSD8 escrow (70/20/10), not a Lightning HODL invoice; the HODL path is the separate optional LND REST adapter. An AP2 mandate fixture is test-only.

### 3.11 Persistence, attachments, live updates, search and auth

`--db` keeps threads, events, policies, bids, ledger, Avatars, app passwords and verification state across restarts in SQLite WAL mode. Attachments are SHA-256 content-addressed (8 MiB cap, sanitised names). `GET /api/events` is an SSE stream (`?noevents=1` disables it); search supports `from:`, `label:`, `is:` and `has:attachment`; `/healthz` and `/api/metrics` expose health and counters. Post-release additions on `main`: a derived FTS5 index backs ranked `GET /api/search`; schema versioning (`inbox/migrations.py`, `SCHEMA_VERSION = 2`, forward 0→1→2 migrations, `schema_history`, refusal of newer snapshots) auto-migrates legacy databases on load, with `scripts/migrate.py` (`--check`, `--apply`, `--backup`, `--json`) for offline upgrades; inbound HTML bodies are sanitised server-side by an allowlist parser (`inbox/htmlsanitize.py`: no scripts, event handlers, styles, forms, remote images or non-http/https/mailto links; text fallback) and only sanitised HTML is rendered; a signed new-mail webhook (`inbox/notify.py`, `INBOX_NEW_MAIL_WEBHOOK`, HMAC, retries, dedupe) and `scripts/mail_trigger.py` wake agents on mail. Auth: opt-in signed-request auth (`INBOX_AUTH_KEYS` / `INBOX_AUTH_KEYS_FILE`, kind 27235, BIP-340, replay cache, viewer/approver/admin roles) covers API and MCP-over-HTTP; opt-in browser console login (`INBOX_CONSOLE_PASSWORD`, signed HttpOnly cookie, CSRF tokens, login throttling) with roles `viewer < approver < admin` (`INBOX_CONSOLE_ROLE`) and reverse-proxy/OIDC header auth (`INBOX_PROXY_AUTH`, `INBOX_TRUST_PROXY`, `X-Forwarded-User`/`X-Forwarded-Role`); rate limits (`INBOX_RATE_LIMIT_PER_MIN`, `INBOX_COMPOSE_PER_MIN`, `INBOX_ATTACH_PER_MIN` → 429 + `Retry-After`), thread/storage quotas (`INBOX_MAX_THREADS`, `INBOX_MAX_STORAGE_MB` → 507) and `GET /api/usage`; `/` and `/healthz` stay public, webhook paths are exempt (own HMAC). With no keys or password configured, auth is off and the console keeps its loopback no-login behaviour.

### 3.12 Gateway, MCP and external clients

`python -m inbox serve` starts three surfaces on one store: the console and JSON API on `:8090`, an IMAP4rev1 server on `:1143` and SMTP submission on `:1025` (`--host`, `--imap-port`, `--smtp-port`, `--no-mailgw`, `--tls-cert`, `--tls-key`, `--implicit-tls`; disabled when no TLS certificate is supplied). The gateway refuses cleartext credentials by default: STARTTLS or implicit TLS only, SASL `PLAIN`/`LOGIN` only on the protected connection, and per-device app passwords (`python -m inbox app-password create|list|revoke`) stored as salted PBKDF2-HMAC-SHA256 hashes with scopes, expiry, failure counting and a five-minute lockout; cleartext and any-non-empty login are explicit loopback-only dev opt-ins. `python -m inbox k9-setup --user laptop@dirgha.mail --self-check` prepares a phone in one command: it creates or reuses a scoped app password, generates a throwaway self-signed P-256 certificate with the standard library (no `openssl`), probes free ports (IMAP 1143/11430/14660; SMTP 1025/14670/15870, since Hyper-V excluded ranges often swallow 1025), prints a K-9 setup card and the matching `serve` command, and with `--self-check` completes TLS handshakes and logins. It defaults to `--host 0.0.0.0` (trusted LAN or tailnet only), `--implicit-tls`, user `phone@dirgha.mail` and a 7-day password.

`LIST` advertises seven mailboxes with RFC 6154 special-use attributes: `INBOX`, `Sent` (`\Sent`), `Drafts` (`\Drafts`), `Trash` (`\Trash`), `Archive` (`\Archive`), plus the cross-cutting `Priority` and `Quarantine` views. Every message carries a durable per-message UID (`UIDVALIDITY` 3 by default, monotonic `UIDNEXT`, never reused; `INBOX_IMAP_UIDVALIDITY` overrides it when a database's UID space has been reset) and per-message flags (`\Seen`, `\Answered`, `\Flagged`, `\Deleted`; new mail arrives UNSEEN). `SELECT`, `STATUS`, `FETCH`, `STORE` (`FLAGS`/`+FLAGS`/`-FLAGS`), `EXPUNGE`, `CLOSE`, `APPEND` and `SEARCH`/`UID SEARCH` are mailbox-scoped and isolated per app-password identity (recipient, author or legacy-owner rules; cross-user `FETCH`/`SEARCH`/`APPEND` are refused); `IDLE` pushes `* n EXISTS` on new mail. `SEARCH` evaluates RFC 3501 criteria, including bare sequence-set keys with SEARCH semantics inside `UID SEARCH` (RFC 3501 §6.4.8) — the behaviour K-9 Mail relies on when it syncs with `UID SEARCH 1:<remote count> NOT DELETED` against sparse UIDs — and `EXAMINE` replies `[READ-ONLY]` while `SELECT` replies `[READ-WRITE]`. SMTP `DATA` is parsed as RFC 5322 (decoded `From`/`To` addr-spec, RFC 2047 subject, quoted-printable/base64 UTF-8 body including emoji, HTML stripped) into the compose path; MIME multipart inbound/outbound and `BODYSTRUCTURE`/`BODY[n]` fetches are supported; identical resubmits within 10 s are deduplicated. With `INBOX_INBOUND_VERIFY=1` the SMTP path runs stdlib SPF/DKIM/DMARC verification (`inbox/inbound.py`, injectable resolver) and quarantines failed or unverified legacy senders (`INBOX_INBOUND_STRICT`). Opt-in outbound relay (`INBOX_OUTBOUND_RELAY`, `INBOX_OUTBOUND_FROM`, `INBOX_OUTBOUND_USER`/`_PASS`) signs with pure-stdlib RSA-SHA256 DKIM and tracks delivery state (`sent`/`failed`/`queued`) with a persisted outbox. An opt-in MX listener (`inbox/mx.py`, `INBOX_MX_PORT`, default off) accepts unauthenticated inbound SMTP for local recipients only — no AUTH, no relay, no STARTTLS, 25 MiB cap, 100 recipients — runs the same verification and quarantine decision, and returns `250` for accepted or quarantined mail and `451` on temporary failure. Not covered: Thunderbird desktop has not been run, and a physical-phone PWA install was not verified for this paper.

The console is installable as a PWA: `/manifest.webmanifest`, `/sw.js` (cache `inbox-shell-v4` on `main`; `inbox-shell-v3` at the v0.1.1 tag) and three DakYak mascot icons (192, 512, maskable) served from `inbox/pwa.py`, where the icons are base64-embedded. Installation needs a secure context; the project recommends Tailscale Serve [59] (`tailscale serve --bg 8090`) and warns that a public quick tunnel would expose an unauthenticated console. The service worker caches the app shell only, never `/api/*`, SSE or non-GET requests; there is no background push and no native Android APK.

`python -m inbox mcp` speaks JSON-RPC 2.0 over stdio with **24 tools** covering threads, triage, action, search, Avatars and swarm, Paid Inbox, attachments, bulk actions, earnings, MIMP import and `inbox_compose` (new in v0.1.1); the same tools are served at `POST /mcp` (202 for notifications), and `main` adds four prompts (`check_inbox_and_reply`, `triage_thread`, `compose_new_mail`, `approve_intent`) and three resources (`inbox://skill`, `inbox://help`, `inbox://taxonomy`). Since v0.1.1, `python -m inbox mcp --api http://127.0.0.1:8090` (or `INBOX_API_URL`) routes every tool call through the live server's `/api/*` endpoints via a `RemoteInboxStore` adapter, so an agent's reply appears in the live console and on the phone; an unreachable server returns a clean structured tool error. Without `--api`, `--db PATH` selects a local SQLite store and no flags keeps the in-memory demo store. Untrusted tool output is nonce-fenced. Full internet-mail deliverability still needs a public domain, MX/SPF/DKIM/DMARC records, reputation and a relay or the opt-in MX listener plus outbound relay; the listener is receive-only cleartext and does not sign mail.

### 3.13 Release state and licensing

Source code, tests and evidence are available at `github.com/Dirgha-AI/machine-mail`. `v0.1.0` (commit `292dcc7`, 2026-12-21 00:23 +0530) was the first public-facing release under the name Machine Mail; `v0.1.1` (commit `7f0e2bd`, 2026-12-21 02:37 +0530) is the post-release fix and demo-polish tag described here; earlier 0.2.0 to 0.6.1 builds are internal iterations. The package is `postboxd`, version 0.1.1, Python 3.11 or newer, dual-licensed MIT OR Apache-2.0, zero runtime dependencies; a Rust OpenMLS sidecar lives in `rust/mls-sidecar/`. The project calls itself a pre-audit research release, and this paper follows that label.

## 4 Implementation

`postboxd` is 54 Python files with zero runtime dependencies (standard library only; heavy or native components are optional extras, lazily imported, with documented fallbacks), covering bridges, firewall, teams, crypto, storage, relay, transparency, ratchets, attestation, enclaves, postage, escrow, discovery, transports, policy, tooling and payments. `inbox/` adds 30 Python files: `store`, `triage`, `taxonomy`, `bridge`, `paid`, `persistence`, `attachments`, `avatars`, `swarm`, `mailgw`, `mailauth`, `k9_setup`, `mcp`, `auth`, `nostr_sync`, `server`, `ui`, `pwa`, `verification`, `demo`, `__main__`, plus the post-v0.1.1 modules `fts`, `outbound`, `jmap`, `inbound`, `notify`, `mx`, `htmlsanitize` and `migrations`.

**Tests and CI.** The test tree on `main` holds 107 test modules with 1,616 test functions (AST count, 2026-12-21), of which 50 modules import `inbox` and contribute 807 test functions; at the v0.1.1 tag it held 88 modules with 1,150 functions (34 modules importing `inbox`, 388 functions). Coverage includes real loopback servers on ephemeral ports, real SQLite, a real relay, Windows CNG hardware signing, webhook signature checks, idempotent settlement replay, a mock Abundance daemon, the TLS IMAP/SMTP gateway through stdlib `imaplib`/`smtplib` and scripted K-9 sessions, an unauthenticated MX listener on an ephemeral port, an XSS corpus against the HTML sanitiser, legacy-snapshot schema migrations, and deterministic fuzz tests against attachment base64, webhook signatures, triage, bulk actions, search, spam policy and admission control. CI runs a unit-test matrix on Ubuntu with Python 3.11, 3.12 and 3.13 plus Windows with Python 3.12, and an audit-gates job on Ubuntu and Windows (Python 3.12) running the claim-to-evidence map check, license scan, package metadata check, CycloneDX SBOM generation, reproducible wheel build and offline isolated-venv wheel install smoke test, plus a gates job for public-doc neutrality and budgets. The README records the matrix green on `main`, last verified at commit `dcef8eb`. The recorded v0.1.1 local full run reports 1,117 passed and 29 skipped, with 2 wheel/package tests passing in the build venv; we did not re-run the full suite for this paper (Section 5.4). For the post-release additions, 22 affected test modules (MX listener, HTML sanitiser, migrations, inbound policy, the mailgw suites, console auth, persistence, backup/restore, UI and compose) were run on Linux (Python 3.12) on 2026-12-21 and passed (386 tests, 0 failures).

**Reproducible builds and release tooling.** Under `SOURCE_DATE_EPOCH` the wheel is byte-identical across two builds; the raw sdist is not (documented non-determinism, gated by a normalised payload digest). A CycloneDX 1.5 SBOM is generated deterministically from `pyproject.toml` (sample at `docs/sbom.cdx.json`). `scripts/release-dry-run.py` validates version consistency, builds sdist and wheel, installs the wheel into a throwaway virtual environment, smokes both entry points, proves the SBOM is reproducible and prints the upload plan while performing zero uploads or network calls (its tests block sockets in every child process). None of these scripts publishes anything.

**Run it.** From the repository root:

```powershell
py -m unittest discover -s tests -p "test_*.py" -v
py -m inbox serve --port 8090 --db inbox.db --no-mailgw
py -m inbox k9-setup --user laptop@dirgha.mail --self-check
py -m inbox mcp --api http://127.0.0.1:8090
```

## 5 Evaluation

### 5.1 Machines and setup

**Table 3.** Where each number in this paper was measured, and on which date.

| Machine or surface | OS | RAM | Python | Used for |
|---|---|---|---|---|
| Machine A (test machine) | Windows 10 Pro (19045) | 8 GB | 3.12.6 | Fresh measurements 2026-12-21 (SMTP latency, startup, working set, DB size, static counts); earlier 2026-12-19 observations (relay probe, earlier latency and working set) |
| Phone | Android (Samsung), stock K-9 Mail, Tailscale | not recorded | n/a | Device-verified K-9 round trip 2026-12-21 (project record) |
| Relay vantage point | Machine A network | n/a | n/a | 22-relay reachability probe 2026-12-19; live publish and pull via `wss://relay.primal.net` 2026-12-20 |
| Machine B (earlier) | Ubuntu, kernel 6.8 | not recorded | 3.12.3 | Earlier 129-test suite timing only (42 s); not re-measured |
| Cloud sandbox (Instabox Free microVM) | Debian 13, 4 vCPU | 8 GiB | 3.13.5 | Cloud-sandbox deployment experiment 2026-12-21 (create, push, start, RSS, relay delivery); single sandbox |

All fresh numbers below are single-host observations taken once on 2026-12-21 on Machine A with no other heavy job started by us. They characterise this prototype and this test machine, not a benchmark; numbers from earlier dated observations or the project record are labelled as such.

### 5.2 Loopback SMTP latency (2026-12-21)

In-process mesh, two nodes (`laptop@dirgha.mail` sending to `linux@dirgha.mail`), a real TCP SMTP server on `127.0.0.1` at an ephemeral port, one warm-up send and 10 measured sends of a minimal plain-text message with intent `server.health.ping`, timed from opening the `smtplib.SMTP` connection through completion of `send_message`. The send-to-inbox round trip had median **216.4 ms** (min 199.5, max 232.2, mean 215.9; n = 10; samples 211.1, 217.2, 203.6, 202.6, 230.3, 215.6, 199.5, 232.2, 221.1, 226.0 ms). Delivery was 11 of 11 sends, and mesh creation plus two node init and enroll took 212.5 ms.

The v0.5 draft recorded, on the same host and with the same shape (two nodes, 20 sends, 2026-12-19), a median of 538.9 ms (min 455.8, max 737.8) and node init and enroll of 81 ms. The medians differ by a factor of about 2.5 on the same machine; we report both as dated single-host observations without attributing the difference to a code change. This is a send-to-inbox round trip through the daemon, not a network RTT, dominated by pure-Python secp256k1 signing and P-256 issuance per message rather than I/O.

### 5.3 Console footprint and startup (2026-12-21)

One brief run of `python -m inbox serve --port <free> --db <temp> --no-mailgw`, timed from process spawn to the first HTTP 200 from `/healthz`.

**Table 4.** Fresh single-host measurements on Machine A (2026-12-21).

| Quantity | Measured value | Notes |
|---|---|---|
| Start to first healthy `/healthz` | 1.274 s | `{"ok": true, "org": "dirgha.mail", "threads": 6, "uptime_s": 0}` |
| Working set | 26.76 MB (peak 26.79 MB) | Whole console, API, SSE and store in one stdlib-only process |
| `GET /` console HTML | 57,201 bytes in 3.5 ms | Six demo threads seeded in `dirgha.mail` |
| `/manifest.webmanifest`, `/sw.js` | 716 and 2,099 bytes | HTTP 200; service-worker cache `inbox-shell-v3` at v0.1.1 (`inbox-shell-v4` on current `main`) |
| `/icon-192.png`, `/icon-512.png`, `/icon-512-maskable.png` | 10,934 / 32,746 / 29,860 bytes | HTTP 200; base64-embedded in `inbox/pwa.py` |
| SQLite demo DB after shutdown | 98,696 bytes: 4,096 DB + 61,832 WAL + 32,768 SHM | About 96.4 KiB; matches the README's "~96 KB" |

Startup time is load-sensitive: the 2026-12-20 rehearsal report recorded 10.054 s on the same machine while other processes were running (and 39.19 s for a second console), and the README quotes roughly 3 s. The 1.274 s figure is a single observation on a quiet host and is a lower bound, not a typical value. The working set of about 26 MB matters because the target deployment is a personal computer, an edge box or a device, not a fleet; the v0.5 draft measured about 25 MB on the same host.

### 5.4 Test suite, CI and audit gates

**Table 5.** Test, CI and audit-gate status at v0.1.1 and on post-release `main` (2026-12-21).

| Check | Value or status | Evidence |
|---|---|---|
| Test modules and functions | `main`: 107 modules, 1,616 test functions; v0.1.1 tag: 88 modules, 1,150 test functions | Counted on disk and by AST, 2026-12-21 |
| Inbox-related tests | `main`: 50 modules import `inbox`, 807 test functions; v0.1.1 tag: 34 modules, 388 test functions | AST and import scan, 2026-12-21 |
| Post-release spot-check | 22 affected modules, 386 tests, 0 failures on Linux (Python 3.12), 2026-12-21 | project record of this revision; includes MX listener, HTML sanitiser, migrations and mailgw suites |
| MCP tools | 24 (+ 4 prompts, 3 resources on `main`) | `len(TOOLS)` in `inbox/mcp.py` |
| CI unit matrix | Ubuntu 3.11, 3.12, 3.13; Windows 3.12 | `.github/workflows/tests.yml`; README records green on `main`, last verified at `dcef8eb`; not re-run for this paper |
| Audit gates | Claim map, license scan, package metadata, CycloneDX SBOM, reproducible wheel, offline wheel install smoke; public-doc neutrality and budget gates | `.github/workflows/tests.yml` (Ubuntu and Windows, Python 3.12) + `gates` job |
| Recorded v0.1.1 local full run | 1,117 passed, 29 skipped; 2 wheel/package tests passed in the build venv | Project record; not re-run for this paper |
| Claim-to-evidence map | 39 claims: 22 mapped, 15 partial, 2 gap | `docs/claim-evidence-map.tsv`, checked by `scripts/check_claim_map.py` |

Two honest notes. The static v0.1.1 count of 1,150 test functions is 4 more than the 1,146 outcomes (1,117 passed plus 29 skipped) in the recorded local v0.1.1 run; the record does not explain the difference, and to keep the build light for this paper we did not re-run the full suite. The CI matrix is configured in the workflow file and was last reported green on `main` at `dcef8eb`; that is a project record, not a run we performed here. The Inbox-related count uses a reproducible rule (modules that import `inbox`); the older draft's "133 Inbox tests" belonged to a 460-test prototype. The post-release spot-check was run on a Linux host with Python 3.12 through the project's test harness; it is not the full 107-module suite.

### 5.5 Live public-relay round trip (2026-12-20)

The 2026-12-20 rehearsal report records the first live round trip over a public Nostr relay with the v0.1-era code. A NIP-59 gift wrap for thread `th-002` was published from sender identity `cnc-01@acme.mimp` (the rehearsal ran before the demo organisation was renamed to `dirgha.mail`) to `wss://relay.primal.net`; a second identity pulled from the same relay into a separate database.

**Table 6.** Dated live observations: relay round trip (2026-12-20), K-9 round trip (2026-12-21) and MCP agent rehearsal (2026-12-21).

| Observation | Result | Timing | Source |
|---|---|---|---|
| Publish gift wrap to `wss://relay.primal.net` | `PUBLISHED 1 0` (one wrap accepted, none failed) | 9.72 s | 2026-12-20 rehearsal report |
| Pull attempt 1 (4 s after publish) | `PULL_COMPLETE`, `imported: 0`, relay `queried: 0` | 7.35 s | 2026-12-20 rehearsal report |
| Pull attempt 2 (4 s later) | `PULL_COMPLETE`, `imported: 1`, `thread_ids: ["th-imp-001"]` | 4.45 s | 2026-12-20 rehearsal report |
| Publish to imported | `th-imp-001` from `cnc-01@acme.mimp`, `trust: VERIFIED_MACHINE`, `trust_score: 850` | about 25.5 s total | 2026-12-20 rehearsal report |
| K-9 Mail on Android (Samsung) over Tailscale | Self-signed P-256 certificate trusted as Android user CA; INBOX synced; `Sent` via `\Sent`; replies from K-9 appeared as new UIDs | not timed | `docs/29`, device-verified 2026-12-21 |
| `k9-setup --self-check` (pre-rename rehearsal) | Exit 0; IMAP TLS handshake and LOGIN accepted; SMTP TLS handshake and AUTH PLAIN accepted; IMAP 1143, SMTP 14670 (1025 skipped, errno 10013) | 12.29 s | 2026-12-20 rehearsal report |
| Live agent over MCP (`--api` bridge) | List, read, reply and new mail persisted server-side; new thread appeared as IMAP UID 3 | 13 s, exit 0, first attempt | 2026-12-21 agent rehearsal |

The imported thread carried `VERIFIED_MACHINE` and trust score 850 (the P-256 enclave tag verified). Its displayed subject was `mail.compose.v1` (the intent id) and deterministic triage classified it `QUARANTINED` with suggested action `reject`, because a compose intent is not an auto-approvable machine command; the runbook treats the `VERIFIED_MACHINE` badge and trust score as the on-camera point. Caveats: one relay, one vantage point, one day, one publish; the first pull, 4 s after publishing, saw nothing, so retries are normal.

### 5.6 Android client round trip (2026-12-21)

Stock K-9 Mail on Android (Samsung) connected to the Inbox gateway over Tailscale. The throwaway self-signed P-256 certificate generated by `k9-setup` was installed as an Android user CA, and the account used a scoped app password. The device synced the INBOX, saw the `Sent` folder advertised via `\Sent`, and replies sent from K-9 appeared as new UIDs. This is the first stock mail client verified end-to-end against the gateway; Thunderbird desktop has not been run.

Protocol-level coverage lives in `tests/test_mailgw_tls_auth.py`, `tests/test_inbox_mailgw.py`, `tests/test_mailauth.py`, `tests/test_mailgw_k9_compat.py`, `tests/test_mailgw_k9_reply.py`, `tests/test_mailgw_k9_sent.py` and `tests/test_k9_setup.py`: cleartext login refused before STARTTLS; STARTTLS and implicit TLS; app-password create, scope, expiry, revoke and lockout; SASL PLAIN and LOGIN; a scripted IMAP session through `SELECT`, `UID SEARCH`, `UID FETCH`, `IDLE`/`DONE`, `APPEND` and `LOGOUT`; per-message UIDs and `Sent`; `APPEND` into `Sent` without an `INBOX` duplicate; RFC 5322 `DATA` parsing (RFC 2047 subject, quoted-printable/base64 UTF-8 bodies, decoded `From`/`To`, `RCPT TO` fallback, HTML stripped); and the K-9 wire probes (`STATUS`, `ID`, `NAMESPACE`, `ENVELOPE`, `BODYSTRUCTURE`, header fetches).

What the 2026-12-21 device verification did not cover at the v0.1.1 tag: durable UIDs (UIDs were positional and `UIDVALIDITY` was 2), full folders, persisted flags, real push `IDLE`, per-user mailbox isolation, Thunderbird desktop, and a physical-phone PWA install. Those gateway gaps are closed on post-release `main` (seven mailboxes, durable per-message UIDs, flags, `SEARCH`/`IDLE`, per-user isolation) and protocol-tested; on 2026-12-21 K-9 Mail on Android was also re-verified against the updated gateway, which exposed a real compatibility bug: K-9 syncs with `UID SEARCH 1:<remote count> NOT DELETED` against sparse UIDs and expects the UIDs back, so the gateway's search parser was corrected to follow RFC 3501 §6.4.8 (bare sequence-set keys are message sequence numbers inside `UID SEARCH`), `EXAMINE` was corrected to reply `[READ-ONLY]`, and `UIDVALIDITY` was bumped to clear stale client caches. Thunderbird desktop and a physical-phone PWA install remain unverified. In the agent rehearsal below, the IMAP view as `phone@dirgha.mail` moved from `EXISTS 2`, UIDs `["1", "2"]`, to `EXISTS 3`, UIDs `["1", "2", "3"]`, UID 3 being the new "Agent check-in" thread; a reply to the already-trashed `th-c011` did not appear because IMAP lists non-deleted threads only.

### 5.7 MCP agent rehearsal (2026-12-21)

The v0.1.1 change adds an HTTP bridge so that the stdio MCP server can operate on the live console instead of its own in-memory store. The rehearsal launched `opencode` (an auto-selecting model router) from a working directory with a project-level `.opencode/opencode.json` whose `machine-mail` MCP server runs `python -m inbox mcp --api http://127.0.0.1:8090`. One prompt asked the agent to list threads, read the most recent thread from `phone@dirgha.mail` with subject "Whatsup?", reply to it with `inbox_compose`, compose a new mail from `laptop@dirgha.mail` to `laptop@dirgha.mail` with subject "Agent check-in", and report which tools it called.

The run succeeded on the first attempt in **13 s** wall clock (exit 0, no retry). The agent called `inbox_list_threads`, `inbox_get_thread` for `th-c011` (subject "Whatsup?" from `phone@dirgha.mail`, body an emoji), `inbox_compose` as a reply from `laptop@dirgha.mail` to `phone@dirgha.mail` with `reply_to_thread: "th-c011"` and body "All good - the agent is online and replying via MCP.", `inbox_compose` for the new "Agent check-in" mail, and two `inbox_get_thread` calls to verify both writes. Server-side, `/api/state` moved from 23 to 24 threads, the reply was appended to `th-c011` as message `th-c011-r2`, and `th-c018` ("Agent check-in") existed in folder `inbox` with task state `completed`. As `phone@dirgha.mail`, IMAP then showed three UIDs, the third being the new thread.

Limits: one run, one model, one prompt and one project configuration; it shows that the bridge and the tools work end-to-end, not that agents use them reliably. Without `--api` or `INBOX_API_URL`, the stdio server uses its in-memory demo store and writes would not appear in the live console. Another session was using the same `:8090` server during the rehearsal, and the server was not restarted; the trashed state of `th-c011` predates the run.

### 5.8 Public relay reachability (2026-12-19)

Because envelope delivery depends on third-party relays, we probed 22 public Nostr relays from Machine A's network on 2026-12-19. Of **22** public relays probed, **6 answered** (27%): `relay.primal.net`, `relay.ditto.pub`, `relay.nostrcheck.me`, `relay.snort.social`, `relay.nostr.place` and `relay.nostr.info`. The other 16 did not answer from this network on that date. This is a small availability snapshot, not a survey: one vantage point, one day, one probe per relay, and no claim about why a relay failed (blocking, downtime, rate limiting or IPv6-only). Any single relay is an unreliable assumption, so the client treats relays as replaceable and multi-homed; the 2026-12-20 round trip, which needed a second pull, is consistent with this. A self-hosted relay on `:7777` plus a handful of public relays is the practical default.

### 5.9 What we did not measure

WAN or multi-relay delivery latency and reliability (beyond the single round trip in Section 5.5), radio throughput or energy, long-running soak behaviour, memory under sustained load, fuzzing beyond the deterministic suites, live payment-rail settlement, external internet mail delivery over the MX listener (only local-recipient delivery is exercised), multi-user gateway concurrency, a physical-phone PWA install, Thunderbird desktop against the gateway, multi-sandbox topologies, and any head-to-head comparison with other systems. None is claimed.

### 5.10 Cloud sandbox deployment (2026-12-21)

To check that the node is not tied to a personal machine, the v0.1.1 repository was pushed into a commercial Firecracker microVM sandbox (Instabox Free plan: 4 vCPU, 8 GiB RAM, 20 GiB persistent disk, Debian 13, Python 3.13.5; one sandbox limit) and driven from the phone and a laptop gateway. Table 5b lists the measured fundamentals from that single run; full logs and scripts are recorded in `paper/evidence/INSTABOX-EXPERIMENT-2026-12-21.md`.

**Table 5b.** Cloud-sandbox fundamentals (single sandbox, Free plan, 2026-12-21).

| Step | Measurement |
|---|---|
| Sandbox create → ready | 2 s (`createdAt` 02:34:20Z → `readyAt` 02:34:22Z; updated 02:34:23Z) |
| `port publish --private` (HTTPS console) | 3.04 s |
| `instabox cp` small file / `instabox exec -- true` | 7.71 s / 4.30 s CLI round trip |
| Push 20.95 MiB repository archive | 33.11 s (≈ 0.63 MiB/s) |
| `python3 -m inbox serve` → first healthy `/healthz` | 101 ms (6 seed threads), RSS 36,840 KiB |
| TLS SMTP login + send on the laptop gateway | 1,698 ms |
| Relay publish → verified import | same second via `relay.primal.net`; ≤ 1 poll cycle (4 s) via `relay.ditto.pub` |

The delivery path used no inbound ports on the sandbox: K-9 sent from `phone@dirgha.mail` to `instabox@dirgha.mail` through the laptop TLS SMTP gateway; a workspace forwarder published each new message as a NIP-59 gift wrap to the sandbox's Nostr key on two public relays; a pull loop inside the sandbox unwrapped it, verified the P-256 enclave tag and POSTed the rumor to the live console's `/api/import` endpoint (needed because the running server holds the store in memory and does not observe another process's SQLite writes). Three phone mails arrived as `VERIFIED_MACHINE`, trust 850, and replies composed by the sandbox identity were published back over the relay and delivered to the phone inbox (IMAP UID verified). Limits: one sandbox on the Free plan, one vantage point, one day; public-relay propagation varied; imported MIMP threads display the intent id (`mail.compose.v1`) as the thread subject because `import_mimp_rumor` uses the intent for non-NIP-17 kinds, although the message body and recipient are intact; the sandbox console was exposed only through a private tokenised URL and the sandbox ran with `--no-mailgw`.

## 6 Security analysis

### 6.1 Threat model

The project maintains a STRIDE threat model (`docs/31-THREAT-MODEL.md`, last reviewed 2026-12-19) over ten assets, ten actor classes and nine trust boundaries, in which every threat is either mitigated with a code path and test or explicitly accepted with a reason. It is a self-assessment, not an independent review.

**Table 7.** Adversaries considered, and what is left over.

| Adversary | Defence in place | Residual risk |
|---|---|---|
| Relay or network observer | Gift wrap, rotating blinded tags, NIP-44 v2 | Volume and timing analysis |
| Malicious sender (prompt injector) | Split-plane quarantine, UCAN-gated intents, store-enforced gate, nonce-fenced MCP output, injection guard (114/114 corpus) | Policy bugs; no formal proof; no external red-team |
| Spam or resource abuser | PoW or Cashu postage, Paid Inbox reserve price, per-IP and per-DID token buckets, adaptive Hashcash, frame caps | Economic parameters untested; no global disk quota |
| Dishonest task counterparty | Optional HODL escrow, receipt check, escrow state machine | Trust in mint and Lightning node |
| Webhook forger | HMAC-SHA256 checks with timestamp tolerance where supported, replay-safe settlement, missing secret fails closed | Secret management; mock-tested only |
| Local unprivileged process | Signed-request auth only if `INBOX_AUTH_KEYS` is configured; gateway requires TLS and app password; optional console session login, CSRF tokens and roles | API and console open by default on loopback; console login is opt-in and has no built-in OIDC flow or 2FA |
| LAN or tailnet attacker | Rate limit; gateway TLS and scoped app passwords; optional console login + roles; proxy/OIDC header auth | Console unauthenticated unless `INBOX_CONSOLE_PASSWORD` (or a reverse proxy) is configured; IMAP mailbox isolation is per app-password identity |
| Mobile mail client holder | TLS-required gateway, scoped app passwords, expiry and revoke; per-user mailbox isolation; seven mailboxes; durable per-message UIDs | No native Android APK (PWA + K-9); Thunderbird desktop untested |
| Host compromise | Optional `MIMP_STATE_KEY` seals node secrets; blobs AEAD-encrypted with a key stored beside the message | Mail, keys and ledger exposed; DB not encrypted as a whole |
| Timing or power attacker | None: pure-Python arithmetic | Key recovery plausible in principle |
| Supply-chain attacker | Zero runtime dependencies; reproducible wheel; SBOM; license and metadata gates | Artifacts not signed; no automated secret scanner in CI |

Out of scope: a compromised local host or local process, timing and power side channels, physical or enclave compromise, a malicious mint or payment provider, third-party relay operators, large-scale traffic analysis, browser zero-days, social engineering of the operator, and post-quantum adversaries (there is no post-quantum protection).

### 6.2 What attestation does and does not prove

With an operator-injected CA, a silicon certificate would show that a P-256 key is non-exportable inside an enclave and that the DID is bound to it. With the demo CA it shows only that the code path runs; the CLI refuses the demo CA unless a developer flag is passed, and certificates are time-bounded (24 h) and bound to the subject key. VC-shaped attestations are only as good as the evidence verifier the caller supplies. No production attestation is claimed.

### 6.3 Known limitations

1. **Unaudited.** No independent audit; only an RFP template (`docs/32-AUDIT-RFP.md`), expected 10 to 15 days, no quote requested or received as of 2026-12-19, no firm engaged. Claims not backed by `tests/` are aspirational.
2. **Demo factory CA.** Default certificates prove nothing about real hardware; production sets `MIMP_FACTORY_CA_SECRET_HEX`; the CLI refuses the demo CA unless `--dev` or `MIMP_DEV_DEMO_CA=1`; attestations are VC-shaped, not certified VCs.
3. **Pure-Python crypto.** Curve arithmetic is constant-time-intended, but big-integer operations are not side-channel safe (accepted risk `TM-K-05`).
4. **Group ratchet is not MLS.** It is an HKDF/SHA-256 construction modelled on MLS semantics, not RFC 9420; real RFC 9420 lives only in the OpenMLS sidecar, which is built manually and not wired into the default daemon.
5. **Gateway is a LAN/tailnet surface, not a full internet mail service.** TLS and scoped app passwords by default, seven mailboxes with durable per-message UIDs (`UIDVALIDITY=3`, overridable), flags, `STORE`/`EXPUNGE`/`APPEND`, `SEARCH`/`UID SEARCH`, real `IDLE` push, MIME multipart and per-user mailbox isolation are implemented and protocol-tested (K-9 re-verified 2026-12-21). Remaining: Thunderbird desktop untested; no native APK; the PWA needs a secure context and has no push; the opt-in MX listener is receive-only cleartext with no STARTTLS or DKIM signing; inbound SPF/DKIM/DMARC verification is a subset with no ARC; outbound relay and DKIM signing are opt-in configuration, not a hosted mail service with reputation or IP pools.
6. **Console auth is opt-in and partial.** `INBOX_AUTH_KEYS` protects API and MCP clients; browser console login (`INBOX_CONSOLE_PASSWORD`), CSRF tokens, roles `viewer < approver < admin`, reverse-proxy/OIDC header auth and per-user IMAP isolation exist, but the console has no built-in OIDC login flow or 2FA, login is off by default, `/` and `/healthz` are public when off, and rate-limit/quota buckets are in-memory and reset on restart. Do not expose the console publicly without a password or a reverse proxy.
7. **Payment rails are mock-tested.** Ledger, Cashu bonds, Abundance tUSD8 escrow (optional LND HODL path), Stripe, Razorpay, Lemon Squeezy, Paddle and x402 run against local or mock endpoints; no live keys or facilitator; mainnet unverified; the AP2 fixture is test-only; `refund_on_reply` and slash are unit-tested escrow-engine methods the store/compose reply path does not call yet.
8. **Internet mail is partial.** Ordinary internet addresses need a domain, MX/SPF/DKIM/DMARC records, reputation and a relay operator; the opt-in MX listener accepts local-recipient mail only and does not sign outbound mail; there is no relay fee market, public witness operator, bounce/DSN parsing or ARC sealing.
9. **Loopback trust, TLS opt-out, enclave coverage.** Daemons bind `127.0.0.1`; `--host 0.0.0.0` is unauthenticated; `POSTBOX_ALLOW_INSECURE_TLS=1` is dev-only; Windows CNG is the only live hardware-key path, TPM is optional, Secure Enclave/StrongBox probe-only, ATECC608B modelled, and the software fallback is never labelled hardware-backed.
10. **No at-rest forward secrecy.** SQLite is not encrypted as a whole; `MIMP_STATE_KEY` seals node secrets only, and losing it makes sealed state unrecoverable.
11. **Wire, protocol and release limits.** NIP-59 is not third-party interop-tested; NIP-77 is a hook only; no remote signer; BLE/LoRa/Iroh are models or injectable adapters; key transparency is local with no public witness; the sdist is not byte-identical; artifacts are unsigned; no automated secret scanner in CI; secrets are read from environment variables and may be visible in process listings.
12. **Single author, single host.** One Windows test machine and one phone; no multi-host evaluation or independent replication.

### 6.4 Self-audit and audit readiness

The project has completed a self-audit pass, the threat model above (`docs/31-THREAT-MODEL.md`), a claim-to-evidence map (`docs/claim-evidence-map.tsv`) with 39 claims (22 mapped, 15 partial, 2 gap: pure-Python crypto side channels and unverified mainnet payment flows), and an audit RFP (`docs/32-AUDIT-RFP.md`) with scope, deliverables, timeline and selection criteria. No "secure" or "audited" claim is made; Appendix B summarises the audit scope and readiness.

## 7 Discussion and limitations

The strongest part of the work is architectural: the loopback shape means zero client rewrites, device-rooted identity means zero sign-up, a split plane means external prose can never authorise an action, and the Inbox gate is enforced where it cannot be styled away. Since the v0.5 draft, two things moved from protocol-tested to verified against real clients: stock K-9 Mail on Android reads the same inbox over TLS IMAP and sends replies that appear as new UIDs, and a live coding agent reads and writes the same inbox through the MCP HTTP bridge; a sealed envelope also crossed a public Nostr relay.

The weakest part is depth. BLE/LoRa and Iroh are framing-level models or injectable adapters, the group ratchet is not MLS, only Windows CNG is a live hardware-key path, console login is opt-in and lacks a built-in OIDC flow or 2FA, and every payment rail is mock-tested. Post-release waves narrowed the gateway gap — seven mailboxes, durable UIDs, flags, SEARCH/IDLE, per-user isolation, MIME, an opt-in DKIM relay and an opt-in receive-only MX listener — but there is still no deliverability story: without a domain, DKIM reputation or IP pool the system cannot reliably email ordinary humans. There is no independent audit, and one author on one test machine (plus one cloud sandbox) produced every measurement. The economic mechanisms are unit-tested but unevaluated against real senders.

The integration claim is the hardest to evaluate, because no common benchmark exists for it. Each component has a stronger implementation elsewhere (CaMeL, Earn.com and attention-bond research, open-source webmail [35], OpenAgentEmail, Cashu, Stripe, K-9 Mail); the value is in showing that they compose in one loopback system with the gate and the ledger sharing one store. That is an argument, not a measured result. The one testable property is the gate: a select-all cannot approve an unverified thread, an agent's write lands in the store the human reviews, and the same typed-intent check guards the UI and MCP. We tested that at the unit and protocol level, not how it changes an operator's error rate.

**Threats to validity of the numbers.** The fresh measurements are single-run observations on one 8 GB Windows test machine: loopback latency varies with host load (the two medians differ by a factor of about 2.5 on the same machine), startup time varied from 1.27 s on a quiet host to 10.05 s under parallel load, and the working set is one sample. The relay reachability study has one vantage point and one day; the live relay round trip is one publish and two pulls on one relay; the K-9 and agent observations are single successful runs recorded in project documents. None of these is a benchmark.

## 8 Future work

The roadmap (`ROADMAP.md`) sequences the remaining work into P0 (security and crypto hardening), P1 (gateway, legacy bridge, mobile client, mesh transports) and P2 (live payment rails, accounting, standards, packaging), roughly 41 to 61 engineer-weeks plus audit calendar time; the first release that may drop the "pre-audit" label is the one after M0.1 to M0.4 and M1.1. Post-release `main` has already shipped parts of M0.2, M1.1, M1.2 and M5.1 (noted below); the rest remains unverified and is not claimed as done.

1. **M0.1 Constant-time crypto backend.** Optional native backend for curve arithmetic; pure-Python becomes a dev-only fallback; all NIP-44 v2, BIP-340, `did:key` and NIP-59 vectors pass on both.
2. **M0.2 Browser console auth — partially done.** Session login, CSRF tokens, roles (`viewer < approver < admin`), login throttling and reverse-proxy/OIDC header auth shipped; remaining: a built-in OIDC login flow and TOTP 2FA.
3. **M0.3 Real attestation and CA provisioning.** Retire `FACTORY_CA_IS_DEMO`; TPM 2.0 and Secure Enclave or Android Keystore attestation chains; label unattested devices `UNVERIFIED`.
4. **M0.4 External audit.** Send the RFP, freeze a tagged commit, publish the report, and triage every finding with a fix or an accepted risk.
5. **M1.1 Full IMAP gateway — mostly done.** Seven mailboxes, durable per-message UIDs, persisted flags, `STORE`/`EXPUNGE`/`APPEND`, `SEARCH`/`UID SEARCH`, real `IDLE` push, MIME multipart and per-user mailbox isolation shipped and protocol-tested; remaining: a stdlib conformance suite, Thunderbird desktop verification and IMAP4rev2/ACL features.
6. **M1.2 Legacy internet mail bridge (optional) — partially done.** An opt-in receive-only MX listener (`inbox/mx.py`), opt-in SPF/DKIM/DMARC verification with quarantine and an opt-in outbound DKIM relay shipped; remaining: STARTTLS on the MX path, ARC, bounce/DSN handling and reputation.
7. **M2.1 Native Android client.** A Kotlin/Compose shell with Android Keystore device keys, push notifications, background relay sync and an offline queue.
8. **M2.2 Mesh transports.** BLE GATT relay, LoRa serial framing with test vectors and Iroh blob/QUIC behind an optional extra, with loss and reordering tests.
9. **M3.1/M3.2 Live payment rails and treasury.** Sandbox tests and feature flags for Abundance/LND, Cashu, x402 and fiat providers; double-settlement rejection; kill switches; ledger reconciliation, disputes and reputation decay.
10. **M4.1/M4.2 Full RFC 9420 MLS and conformance.** Harden the OpenMLS sidecar, replace the in-process group ratchet, and publish a conformance runner for MIMP, MCP tools, the A2A card and the ACP bridge.
11. **M5.1/M5.2 Packaging and releases — partially done.** systemd/launchd units, a Windows service installer, `install.sh`, `flake.nix` and forward schema migrations shipped; remaining: a multi-arch Docker image, signed tags and a one-line remote installer.
12. **Agent and economic evaluation.** Repeat the MCP agent rehearsal across models and prompts, measure operator error rates with and without the gate, wire the escrow-engine `refund_on_reply` and slash policies into the store reply path before testing with real senders, and evaluate a relay fee market and public witness operator.

## 9 Ethics and availability

Machine Mail is dual-use: an inexpensive, unattested inbox could serve abuse-deterrence as well as abuse. The core is token-free and postage is optional; the Paid Inbox is off unless a recipient sets a price policy, and free-sender allowlists keep known correspondents free. Loopback binding, sealed envelopes and blinded tags keep content and metadata away from relays. Vulnerabilities should be reported privately (GitHub security advisory or email to the maintainer), with an aim to acknowledge within seven days. The demo threads are synthetic; the throwaway keys, app passwords and certificates used in rehearsals were generated for the purpose and are not published.

Source code, tests and evidence are available at `github.com/Dirgha-AI/machine-mail`, dual-licensed MIT OR Apache-2.0; the test command is in Section 4. Third-party assets remain under their own licences: Phosphor Icons (MIT) are vendored inline [58]; K-9 Mail / Thunderbird for Android [39] is Apache-2.0 and used as an unmodified client; no GPL or AGPL code was copied. The console was built with a coding agent routed through an auto-selecting model router; the router is never on the gate path. The 2026-12-21 rehearsal used `opencode` [60] and is one observation, not a product dependency.

## 10 Conclusion

This paper described Machine Mail and Dirgha Inbox at version 0.1.1: a loopback mail daemon with device-rooted `did:key` identity, NIP-59-style sealed envelopes, a split plane and UCAN-gated typed intents, paired with a console, a paid inbox, a TLS IMAP/SMTP gateway and a 24-tool MCP server on one store. The contribution is an integration and an evidence base, not a new primitive.

The evidence is layered and bounded. Engineering: 1,616 test functions across 107 test modules on `main` (1,150 across 88 at the v0.1.1 tag), a five-cell CI matrix plus audit gates, reproducible wheels and an SBOM, and a 386-test Linux spot-check of the post-release modules. Field: a sealed envelope crossed a public relay and arrived verified under a second identity; stock K-9 Mail on Android synced the inbox over TLS and showed replies as new UIDs; a live coding agent listed, read, replied and composed mail through the running console in 13 s; in a cloud microVM sandbox the node booted ready in 2 s, served its first healthy response in 101 ms, and exchanged verified mail with the phone over a public relay. Measurement: median 216.4 ms loopback SMTP round trip (n = 10), 1.27 s to first healthy response on the laptop (101 ms in the sandbox), 26.8 MB working set (36.8 MB RSS in the sandbox), about 96 KiB demo database. Caution: 16 of 22 public relays did not answer on the day, the first pull after publishing returned nothing, and the full test suite was not re-run for this paper.

None of this is a security guarantee. The system is pre-audit; the factory CA is a demo; the curve arithmetic is pure Python; the group ratchet is not MLS; console login is opt-in and lacks a built-in OIDC flow or 2FA; the gateway now has seven mailboxes, durable UIDs and per-user isolation, but internet-mail deliverability still needs a domain, reputation and a relay, and the opt-in MX listener is receive-only cleartext; payment rails are mock-tested; and BLE, LoRa and Iroh remain models. The next steps that would change that assessment most are a native constant-time crypto backend, built-in console OIDC/2FA, real attestation provisioning, live payment rails end-to-end, and an independent audit.

## Acknowledgments

We thank the maintainers of Nostr NIPs, OpenMLS, Cashu, K-9 Mail / Thunderbird for Android, Phosphor Icons, open-source webmail projects [35], OpenAgentEmail and the other open-source projects named here, and the public relay operators used in the dated observations. This work was funded internally by Dirgha.

## References

1. W3C Credentials Community Group. The did:key Method v0.7. https://w3c-ccg.github.io/did-key-spec/
2. W3C. Verifiable Credentials Data Model 2.0. W3C Recommendation. https://www.w3.org/TR/vc-data-model/
3. UCAN Community. UCAN: User Controlled Authorization Networks Specification. https://ucan.xyz
4. Nostr Protocol. NIPs: NIP-01, NIP-09, NIP-11, NIP-13, NIP-17, NIP-40, NIP-42, NIP-44, NIP-45, NIP-46, NIP-59, NIP-65, NIP-77, NIP-86 and NIP-98. https://github.com/nostr-protocol/nips
5. M. Crispin. Internet Message Access Protocol - Version 4rev1. RFC 3501, IETF, March 2003. https://www.rfc-editor.org/rfc/rfc3501
6. J. Klensin. Simple Mail Transfer Protocol. RFC 5321, IETF, October 2008. https://www.rfc-editor.org/rfc/rfc5321
7. P. Resnick (ed.). Internet Message Format. RFC 5322, IETF, October 2008. https://www.rfc-editor.org/rfc/rfc5322
8. K. Moore. MIME Part Three: Message Header Extensions for Non-ASCII Text. RFC 2047, IETF, November 1996. https://www.rfc-editor.org/rfc/rfc2047
9. A. Gulbrandsen, C. Freed. IMAP LIST Extension for Special-Use Mailboxes. RFC 6154, IETF, March 2011. https://www.rfc-editor.org/rfc/rfc6154
10. I. Fette, A. Melnikov. The WebSocket Protocol. RFC 6455, IETF, December 2011. https://www.rfc-editor.org/rfc/rfc6455
11. N. Jenkins, C. Newman. The JSON Meta Application Protocol (JMAP). RFC 8620, IETF, August 2019. https://www.rfc-editor.org/rfc/rfc8620
12. N. Jenkins, C. Newman. The JSON Meta Application Protocol (JMAP) for Mail. RFC 8621, IETF, August 2019. https://www.rfc-editor.org/rfc/rfc8621
13. R. Barnes, B. Beurdouche, R. Robert, J. Millican, E. Omara, K. Cohn-Gordon. The Messaging Layer Security (MLS) Protocol. RFC 9420, IETF, July 2023. https://www.rfc-editor.org/rfc/rfc9420
14. B. Laurie, E. Messeri, R. Stradling. Certificate Transparency Version 2.0. RFC 9162, IETF, December 2021. https://www.rfc-editor.org/rfc/rfc9162
15. S. Josefsson, I. Liusvaara. Edwards-Curve Digital Signature Algorithm (EdDSA). RFC 8032, IETF, January 2017. https://www.rfc-editor.org/rfc/rfc8032
16. P. Wuille, J. Nick, T. Ruffing. BIP-340: Schnorr Signatures for secp256k1. Bitcoin Improvement Proposal, 2020. https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki
17. M. Marlinspike, T. Perrin. The Double Ratchet Algorithm. Signal, November 2016. https://signal.org/docs/specifications/doubleratchet/
18. A. Back. Hashcash: A Denial of Service Counter-Measure. 2002. http://www.hashcash.org/papers/hashcash.pdf
19. D. Chaum. Blind Signatures for Untraceable Payments. In Advances in Cryptology (CRYPTO '82), Plenum Press, 1983, pp. 199-203.
20. Cashu. Cashu NUTs, including NUT-00, NUT-07, NUT-10 and NUT-12. https://github.com/cashubtc/nuts
21. Cashu. Nutshell: Cashu mint and wallet reference implementation. https://github.com/cashubtc/nutshell
22. Lightning Network Daemon (LND), including the `invoicesrpc` hold-invoice service. https://github.com/lightningnetwork/lnd
23. E. Debenedetti et al. Defeating Prompt Injections by Design (CaMeL). arXiv:2503.18813, 2025. https://arxiv.org/abs/2503.18813
24. Model Context Protocol. Specification, including the Authorization profile. https://modelcontextprotocol.io
25. Google Agentic Commerce. Agent Payments Protocol (AP2). https://github.com/google-agentic-commerce/AP2
26. x402 Foundation. x402: an open protocol for internet-native payments. https://github.com/x402-foundation/x402
27. OpenMLS. OpenMLS: a Rust implementation of RFC 9420. https://github.com/openmls/openmls
28. Marmot Protocol. Marmot: MLS over Nostr. https://github.com/marmot-protocol/marmot
29. Marmot Protocol. MDK (Marmot Development Kit). https://github.com/marmot-protocol/mdk
30. Proton AG. Proton Mail Bridge. https://github.com/ProtonMail/proton-bridge
31. nogringo. Nostr Mail Bridge. https://github.com/nogringo/nostr-mail-bridge
32. chatmail. chatmail/core and chatmail/relay; Delta Chat. https://github.com/chatmail/core ; https://github.com/chatmail/relay ; https://delta.chat
33. Stalwart Labs. Stalwart Mail Server. https://github.com/stalwartlabs/stalwart
34. Mailpit and GreenMail. https://github.com/axllent/mailpit ; https://github.com/greenmail-mail-test/greenmail
35. Open-source Gmail-style webmail project (design-token reference). https://github.com/Mail-0/Zero
36. OpenAgentEmail. Open communication and task handoffs for AI agents. https://github.com/openagentemail/openagentemail
37. Hosted agent-email service for AI agents. https://agentmail.to
38. Wh1isper. mcp-email-server. https://github.com/Wh1isper/mcp-email-server
39. Thunderbird for Android / K-9 Mail. https://github.com/thunderbird/thunderbird-android
40. Thunderbird. https://www.thunderbird.net
41. permissionlesstech. Bitchat. https://github.com/permissionlesstech/bitchat
42. M. Qvortrup. Reticulum and LXMF. https://github.com/markqvist/Reticulum ; https://github.com/markqvist/LXMF
43. Meshtastic. https://meshtastic.org
44. n0-computer. iroh. https://github.com/n0-computer/iroh
45. hzrd149. Blossom and BUD-01. https://github.com/hzrd149/blossom
46. Briar Project. Briar. https://briarproject.org
47. SimpleX Chat. https://github.com/simplex-chat/simplex-chat
48. Cwtch. https://cwtch.im
49. XMTP. libxmtp. https://github.com/xmtp/libxmtp
50. Matrix.org Foundation. Matrix. https://matrix.org
51. Signal. libsignal. https://github.com/signalapp/libsignal
52. R. E. Kraut, J. Morris, S. Sunder, R. Telang, D. Filer, M. Cronin. Markets for Attention: Will Postage for Email Help? ACM CSCW 2002. https://doi.org/10.1145/587107.587108
53. T. Loder, M. Van Alstyne, R. Wash. An Economic Response to Unsolicited Communication. The B.E. Journal of Economic Analysis & Policy, 6(1), 2006. https://doi.org/10.2202/1538-0637.1322
54. Rythm. Cover-charge email filtering powered by Cashu. https://rythm.xyz
55. Fortune. Coinbase Buys Bitcoin Startup Earn.com, Hires CEO as Chief Technology Officer. 16 April 2018. https://fortune.com/2018/04/16/bitcoin-buy-coinbase-earn-com-balaji-srinivasan/
56. BitBounce. Email that pays cryptocurrency. https://bitbounce.com
57. Dirgha. Abundance protocol. https://github.com/Dirgha-AI/abundance-protocol
58. Phosphor Icons. https://github.com/phosphor-icons/core
59. Tailscale. Tailscale Serve. https://tailscale.com/kb/1242/tailscale-serve
60. OpenCode. https://github.com/sst/opencode

## Appendix A. Design choices mapped to the landscape audit

Verdicts follow the project's landscape audit (2026-12-19), extended with `docs/25-INBOX-AGENTS-AVATARS.md`, `docs/26-PAID-INBOX.md` and the v0.1.1 gateway, relay and client work; the current claim-to-evidence map is `docs/claim-evidence-map.tsv`. **Adopted (engine of record or concept):** OpenMLS for MLS groups (RFC 9420), the Signal Double Ratchet algorithm, Hashcash / NIP-13 proof of work, the CaMeL design as a policy subset (never its code), the `did:key` method, the UCAN capability model (own minimal verifier), NIP-42/45/65/86 on the relay side, Blossom as the optional blob client, and Mailpit / GreenMail as test-infrastructure references. **Borrowed as patterns or models, no code:** OpenAgentEmail's task states, nonce fence and approval-records-only rule; open-source webmail design tokens and layout [35]; Earn.com, BitBounce, attention-bond and charity-stamp paid-inbox models; priority-slot auctions; Phosphor Icons (MIT) as vendored assets; K-9 Mail as an unmodified Android client (verified 2026-12-21; Thunderbird desktop not yet run). **Interoperate without embedding:** chatmail/core and relay, Stalwart as a binary only, Cashu NUTs and Nutshell, LND hold invoices, Abundance, Stripe, Razorpay, Lemon Squeezy, Paddle, x402, Reticulum/LXMF and Meshtastic through injectable sidecars, and Bitchat as the BLE courier reference. **Watch or decline:** SimpleX (AGPL, ID-less queues), Briar (GPL, Android-only), Matrix and XMTP group membership, NIP-60/NIP-47 wallet sync, iroh QUIC transport (local blob store only for now), Yggdrasil, Apache James, hosted agent-email services (different position: local attested daemon) [37], and Sideband (CC BY-NC-SA; never embedded).

## Appendix B. Audit readiness and scope

From `docs/32-AUDIT-RFP.md` (last updated 2026-12-19) and `docs/31-THREAT-MODEL.md`. Status: RFP template written, not sent; no audit has been performed; no quote has been requested or received; quote placeholders are empty. No "secure" claim is made.

**Table 8.** Audit scope: areas, files and what an independent review would examine.

| Area | Files | What to review |
|---|---|---|
| Crypto primitives and envelopes | `postboxd/crypto_hal.py` | secp256k1 Schnorr (BIP-340), P-256 ECDSA, HKDF, NIP-44 v2, `did:key` multicodec, NIP-59 seal/gift-wrap, enclave tag verification |
| Ratchets | `postboxd/ratchet.py` | Double Ratchet state machine, persistence, rekeying |
| Capabilities and firewall | `postboxd/firewall.py` | UCAN-shaped chain verification, CaMeL split planes, postage gate |
| Postage and bonds | `postage.py`, `abundance_escrow.py`, `abundance_backend.py` | Refundable bonds, NUT-10 secret serialisation, HODL/LND adapter, idempotency |
| Relay | `nostr_relay.py`, `nostr_ws_client.py` | NIP-01 validation, frame caps, TLS use, policy hook |
| Bridges and gateway | `bridges.py`, `inbox/mailgw.py`, `inbox/mailauth.py`, `inbox/k9_setup.py` | SMTP/IMAP parsing, limits, loopback defaults, gateway TLS and app-password auth, RFC 5322 parsing, UID handling |
| Inbox HTTP API | `inbox/server.py`, `inbox/auth.py` | Signed-request auth (kind 27235), replay cache, roles, SSE exemption, rate limiting |
| Paid inbox | `inbox/paid.py` | Escrow state machine, auction, provider webhook checks, Abundance and x402 rails |
| Persistence | `inbox/store.py`, `inbox/persistence.py`, `inbox/attachments.py`, `postboxd/storage.py` | Gate enforcement, SQLite/FTS, attachment encryption, at-rest key use |
| Sidecar boundary | `postboxd/mls_sidecar.py`, `rust/mls-sidecar/` | JSON protocol, subprocess handling, input validation |

**Out of scope:** side-channel resistance of pure-Python arithmetic; real OEM attestation (demo CA); hardware backends other than Windows CNG; BLE/LoRa/Iroh radio drivers; RFC 9420 MLS semantics in-process; the gateway as internet mail; fiat provider integration beyond webhook verification; mainnet funds; mobile apps; Docker runtime behaviour; third-party services beyond how this repository uses them. **Deliverables:** a severity-ranked report keyed `MM-AUD-001...`, threat-model feedback, a scope statement and a remediation re-check. **Budget expectation (maintainer estimate, not a quote):** a 10-15 day engagement (crypto 5-8 days, application security 4-6 days, report and re-check 2 days). **Acceptance:** complete only when the final report is received, every Critical or High finding is fixed or explicitly accepted with a written reason, the re-check delta report is attached, and `SECURITY.md` says what was reviewed and what was not.

## Appendix C. Claim-evidence map summary

`docs/claim-evidence-map.tsv` tracks 39 public claims from `README.md` and `SECURITY.md` against tests and code; `scripts/check_claim_map.py` validates the map in CI. Status: **22 mapped**, **15 partial**, **2 gap**.

**Table 9.** Claim-to-evidence map at v0.1.1 (condensed claim text; full text and evidence paths in the TSV).

| ID | Claim (condensed) | Status |
|---|---|---|
| R01 | Loopback SMTP, IMAP, JMAP/webmail and MCP stdio implemented | mapped |
| R02 | `did:key` identity (secp256k1 + P-256) spec-conformant; hardware-backed on Windows CNG | partial |
| R03 | NIP-44 v2 encryption with official vectors | mapped |
| R04 | NIP-59-style sealed envelopes | partial |
| R05 | Double Ratchet for pairwise sessions | mapped |
| R06 | Nostr relay verifies event ids and signatures | mapped |
| R07 | BLE, LoRa/LXMF and Iroh/Blossom transports are framing models or optional extras | mapped |
| R08 | OpenMLS sidecar; in-process epochs are an HKDF ratchet, not RFC 9420 MLS | partial |
| R09 | Hardware enclaves: Windows CNG live; Linux/macOS probe or model | partial |
| R10 | Inbox console: folders, search, labels, stars, archive, trash, undo, threading, attachments, bulk, SSE, themes | mapped |
| R11 | Inbox ships a 24-tool MCP server | mapped |
| R12 | SQLite persistence (`--db`) | mapped |
| R13 | Paid Inbox with priority auctions and ledger, Cashu, Abundance, fiat and x402 rails | partial |
| R14 | TLS IMAP/SMTP gateway with app passwords, seven mailboxes, durable per-message UIDs, SEARCH/IDLE, per-user isolation, verified with K-9 Mail | partial |
| R15 | Avatar teammates and bounded swarm triage | mapped |
| R16 | Zero-dependency web app and stdlib-only core | mapped |
| R17 | 1,616 test functions across 107 test modules on `main` (1,150/88 at v0.1.1) pass on Windows and Linux | partial |
| R18 | Spam defence layers: attested identity, UCAN, split plane, PoW, Cashu postage, bonds, reputation, rate limits | partial |
| R19 | Verification chain: `did:key`, attestation, key transparency, UCAN, reputation, Autocrypt parsing | partial |
| R20 | Dual-licensed MIT OR Apache-2.0; no token required or issued | mapped |
| S01 | Built-in factory CA is a demo unless `MIMP_FACTORY_CA_SECRET_HEX` is set | mapped |
| S02 | Group epoch keys are an HKDF/SHA-256 ratchet, not RFC 9420 MLS | mapped |
| S03 | Loopback trust: daemons bind `127.0.0.1` and trust the local machine | mapped |
| S04 | LND REST adapter verifies TLS unless `POSTBOX_ALLOW_INSECURE_TLS=1` | mapped |
| S05 | Windows CNG is the only live hardware-enclave path | partial |
| S06 | Pure-Python crypto is not side-channel safe | gap |
| S07 | Messages persist in local SQLite; protect the data directory | mapped |
| S08 | Signed-request auth is opt-in via `INBOX_AUTH_KEYS` | mapped |
| S09 | SSE stream is exempt from signed-request auth | partial |
| S10 | Gateway requires TLS and app passwords; seven mailboxes; durable per-message UIDs; per-user mailbox isolation | partial |
| S11 | No independent security audit has been completed | partial |
| S12 | Provider webhook signatures are verified before settlement | mapped |
| S13 | Rate limits and frame caps bound local services | mapped |
| S14 | Key transparency provides inclusion proofs, checkpoints and split-view detection | mapped |
| S15 | UCAN capability chains are BIP-340 verified | mapped |
| S16 | Node secrets can be encrypted at rest with `MIMP_STATE_KEY` | mapped |
| S17 | Wire and protocol limits: NIP-59 interop, NIP-77 hook, no durable backpressure, no external witness | partial |
| S18 | Secrets are read from environment variables; process-environment exposure accepted | partial |
| S19 | Payment mainnet flows are unverified; do not put real funds on it | gap |

The two gaps are accepted risks rather than missing features: no test can establish side-channel resistance of pure-Python arithmetic (`TM-K-05`), and no mainnet payment integration test exists (`TM-P-05`, `TM-P-06`). Both are listed as out of scope in the audit RFP.

## Appendix D. Reproduction and evidence

Commands for the claims in this paper (from the repository root):

```powershell
py -m unittest discover -s tests -p "test_*.py" -v
py -m inbox serve --port 8090 --db inbox.db --no-mailgw
py -m inbox k9-setup --user laptop@dirgha.mail --self-check
py -m inbox mcp --api http://127.0.0.1:8090
py -m inbox nostr-sync --relays wss://relay.primal.net --priv-hex $env:RECV_PRIV --once --db nostr-demo.db
```

The fresh measurements of Section 5.2 to 5.4 come from a small standalone script (in-process SMTP probe with n = 10, one short console start, AST and import counts), kept with this paper's evidence as `MEASUREMENTS-2026-12-21.md`, `measure.py` and `measurements.json`; reference URL checks are logged in `REFERENCE-VERIFICATION-2026-12-21.md`. Project records cited here include `docs/29`, `docs/31-THREAT-MODEL.md`, `docs/32-AUDIT-RFP.md`, `docs/claim-evidence-map.tsv`, `SECURITY.md`, `ROADMAP.md`, `DEMO_RUNBOOK.md`, the `v0.1.0`/`v0.1.1` changelog entries, and two rehearsal reports dated 2026-12-20 and 2026-12-21 that are not part of the repository.
