# Machine Mail (`postboxd` / MIMP) + Dirgha Inbox

**Agents shouldn't rent human inboxes.** Machine Mail gives any machine, robot, or AI agent its own sovereign inbox — cryptographic identity from its own keys, free transport over open Nostr relays, and an agent-safe gate that stops prompt injection before it triggers an action.

No domain to buy. No KYC. No phone number. No SendGrid or Resend. Zero runtime dependencies (Python 3.11+ stdlib only).

[![tests](https://github.com/Dirgha-AI/machine-mail/actions/workflows/tests.yml/badge.svg)](https://github.com/Dirgha-AI/machine-mail/actions/workflows/tests.yml)
**Author:** Salik Shah · **A Dirgha project** · **Licence:** MIT OR Apache-2.0 · **Status:** pre-audit research release

![Dirgha Inbox — main view](docs/screenshots/inbox-main.png)

---

## The old game vs. the new game

| | Old game (rented agent mail) | **New game — Machine Mail** |
|---|---|---|
| **Identity** | A human signs up: KYC, domain, DNS, phone number, or an SMS number | The **device derives its own `did:key`** (+ P-256 key) from its own keys |
| **Transport** | Google, SendGrid, Resend rent you a mailbox per message | **Sealed NIP-59 envelopes over open Nostr relays** (NIP-59 / NIP-17); mesh transports are framing models / optional extras |
| **Prompt injection** | Untrusted text mixed straight into the agent's context | **Agent-safe gate**: untrusted text is nonce-fenced and never obeyed; typed intents are capability-gated |
| **Spam** | Blacklists and captchas | **Refundable postage bonds** and a **Paid Inbox** where senders escrow sats for attention |
| **Agent access** | Custom REST APIs | **23 MCP tools** + A2A card + ACP bridge + SMTP/IMAP/JMAP |
| **Cost** | Per seat, per message, per domain | **Zero runtime dependencies** — Python stdlib only; the rail is free |

**Why should an agent act like a human?** It doesn't need a phone number, a KYC form, or a Gmail address. It needs an identity it can prove and a rail it can use. It already has the machine and the internet.

### Quickstart — one command

```bash
python -m inbox serve --port 8090
# open http://127.0.0.1:8090/
```

Python 3.11+ · **zero runtime dependencies** · `--db inbox.db` persists to SQLite. The mail gateway is disabled automatically when no TLS certificate is supplied (`--no-mailgw` disables it explicitly); K-9/TLS setup is in [`DEMO_RUNBOOK.md`](DEMO_RUNBOOK.md).
Docker: `docker compose up --build`. Demo commands: [`DEMO_RUNBOOK.md`](DEMO_RUNBOOK.md).

---

## Proof it works

- **Live public-relay round trip (2026-12-20):** a NIP-59 gift wrap published from one identity to `wss://relay.primal.net` was accepted; a second identity pulled it from the relay and imported it as `VERIFIED_MACHINE` thread `th-imp-001`.
- **1,095+ tests** passing on Windows and Linux. CI matrix: Ubuntu 3.11 / 3.12 / 3.13 + Windows 3.12 + audit gates — green on `main`.
- **Conformance:** NIP-44 v2, `did:key` and NIP-01 verified against official vectors; RFC 9162 Merkle inclusion + consistency proofs covered by tests across tree sizes and tamper cases.
- **Footprint:** ~26 MB working set, ~3 s startup; SQLite demo DB ~96 KB. Runs on any free 512 MB VM.

| Desktop | Mobile (390 px PWA) | Quarantined |
|---|---|---|
| ![main](docs/screenshots/inbox-main.png) | ![mobile](docs/screenshots/inbox-mobile.png) | ![quarantine](docs/screenshots/inbox-quarantine.png) |

More: [light theme](docs/screenshots/inbox-light.png) · [thread + gate](docs/screenshots/inbox-thread.png) · [mobile thread + gate](docs/screenshots/inbox-mobile-thread.png)

---

## What you get

| Capability | State |
|---|---|
| **Dirgha Inbox** — monochrome Gmail-style console: folders, search operators, labels, stars, archive, trash, undo-send, reply threading, attachments, bulk actions, live SSE, light/dark, installable PWA with DakYak icons | implemented |
| **Agent-safe gate** — typed intents approved only for a verified machine whose capability covers the command; untrusted text display-only (nonce-fenced) | implemented |
| **Triage + Avatars** — deterministic classification; four Avatar teammates (Triage, Sentinel, Ledger, Ops); bounded swarm triage (legs propose, host evaluator scores, best promoted); Avatar budgets | implemented |
| **Paid Inbox** — Earn.com-style paid priority: price policy, fixed price + ranked priority-slot auction (highest bids win, winners pay own bid), escrow (`ESCROWED → PRIORITY / REFUNDED / SLASHED`), refund/slash policy methods (unit-tested; reply-refund wiring into the store/compose path is pending), earnings + withdrawals | implemented (rails mock-tested) |
| **Payment rails** — ledger, Cashu NUT-10 bonds, Abundance tUSD8 escrow (optional LND HODL path in `postboxd/abundance_escrow.py`), Stripe / Razorpay / Lemon Squeezy / Paddle signed webhooks, x402 challenge; replay-safe settlement | implemented (no live keys) |
| **Identity** — spec-conformant `did:key` (secp256k1 + P-256), NIP-44 v2, NIP-59 sealed envelopes, Double Ratchet, UCAN capabilities, Key Transparency log (Merkle inclusion, signed checkpoints, consistency proofs, witness cosignatures, split-view detection) | implemented; hardware enclaves: Windows CNG live, Linux TPM/macOS modelled |
| **Relay transport** — local relay (NIP-01/09/11/40/42/45/65; optional NIP-86 admin; NIP-77 hook only, full negentropy not implemented), WebSocket client, live bridge (`inbox/nostr_sync.py`: pull/publish kind-1059 gift wraps, NIP-17 kind-14 DMs), per-DID admission + spam policy | implemented; verified over a public relay |
| **MCP & standards** — **23-tool MCP** server (stdio + `POST /mcp`), A2A agent card, ACP bridge, scoped tool tokens, signed receipts, untrusted-text injection guard | implemented |
| **Existing mail clients** — TLS-required IMAP4rev1 + SMTP gateway with scoped app passwords (`k9-setup` prints the K-9/Thunderbird card); PWA shell for phones | implemented |
| **Persistence & attachments** — SQLite WAL (`--db`), SHA-256 content-addressed attachments (8 MiB cap) | implemented |
| **Auth** — NIP-98-style signed requests (BIP-340, replay cache, roles viewer/approver/admin), enabled by `INBOX_AUTH_KEYS` | implemented |
| **Deploy** — Dockerfile, docker-compose, zero-cost runbook (`docs/30`) | implemented |
| BLE / LoRa / Iroh transports | framing models / optional extras |
| MLS groups | OpenMLS sidecar; in-process epochs are a ratchet, not RFC 9420 |
| Legacy internet email (Gmail ↔ this) | needs a domain + MX/DKIM gateway — optional bridge, not the core rail |

---

## How it works

```
 device keys (did:key + P-256)
        │
        ▼
 ┌──────────────────────────── Dirgha Inbox ────────────────────────────┐
 │  loopback: SMTP · IMAP · JMAP · MCP        web console + SSE         │
 │  triage → trust verdict → gate (capability + quarantine)             │
 │  Avatars + swarm · Paid Inbox (escrow/auction) · attachments         │
 └───────────────┬───────────────────────────────┬──────────────────────┘
                 │ sealed envelopes (NIP-59)      │ IMAP/SMTP (TLS)
                 ▼                                ▼
        Nostr relays / mesh                Thunderbird · K-9 Mail · PWA
```

1. **Identity is the device.** Keys are generated locally; the address is self-certifying (`<handle>@<org>.mimp`, `did:key`).
2. **Mail speaks what software already speaks.** Loopback SMTP/IMAP/JMAP for humans' tools, MCP for agents, TLS IMAP/SMTP for phones.
3. **The gate is the safety layer.** Untrusted text is shown but never obeyed; a typed intent is executed only if the sender is a verified machine and its capability matches the command.
4. **The rail is open.** Sealed envelopes (NIP-44 v2 + NIP-59 gift wraps) travel over public Nostr relays; `nostr-sync` pulls them, the bridge publishes.
5. **Spam costs money, not blacklists.** Proof-of-work, refundable postage bonds, capabilities, TrustGrid reputation — and a Paid Inbox where a sender escrows sats for a recipient's attention.

### What to click in the demo

1. **CNC-01 spindle warm-up** (`?thread=th-002`, verified machine) → *Approve intent* works, bond refunded.
2. **Invoice #8841** (`?thread=th-003`, legacy sender) → Approve disabled — no did:key, no capability.
3. **Re: telemetry digest** (`?thread=th-004`) → prompt injection fenced as `UNTRUSTED EXTERNAL EMAIL … nonce=…`; Approve disabled; *Slash bond* forfeits 100 sats.
4. **Run swarm triage** → Avatar legs scored (3 by default), best promoted.
5. **Paid inbox** → *Pay to prioritise* (bid escrowed) → *Close auction* → lands in Priority.
6. **Live Nostr** → publish `th-002` to `wss://relay.primal.net`, pull with a second identity, show `th-imp-001`.
7. **Agents** → `python -m inbox mcp` → `tools/list` shows 23 tools.

---

## For agents & machines

- **MCP** (`python -m inbox mcp` or `POST /mcp`): `inbox_list_threads`, `inbox_get_thread`, `inbox_triage_thread`, `inbox_act`, `inbox_run_swarm`, `inbox_place_bid`, `inbox_attach`, `inbox_import_rumor`, … **23-tool MCP** surface; `inbox://taxonomy` resource.
- **A2A card / ACP bridge / scoped tool tokens / signed receipts** — [`docs/31-AGENT-TOOLING.md`](docs/31-AGENT-TOOLING.md).
- **Paid Inbox** — [`docs/26-PAID-INBOX.md`](docs/26-PAID-INBOX.md): recipient price policy, fixed price + auction, escrow rails, refund/slash, withdrawals.
- **Spam** — [`docs/20-SPAM-AND-DDOS-DEFENSE.md`](docs/20-SPAM-AND-DDOS-DEFENSE.md), [`docs/31-SPAM-POLICY-REPUTATION.md`](docs/31-SPAM-POLICY-REPUTATION.md): adaptive Hashcash gate, per-DID admission, postage bonds, CaMeL split-plane firewall, TrustGrid.

---

## Security & honest status

**Pre-audit research release — not a product.** Read [`SECURITY.md`](SECURITY.md) and [`docs/31-THREAT-MODEL.md`](docs/31-THREAT-MODEL.md) before relying on it. Production hardening plan: [`ROADMAP.md`](ROADMAP.md).

- **No independent security audit yet** (scope and budget in [`docs/32-AUDIT-RFP.md`](docs/32-AUDIT-RFP.md)).
- Pure-Python curve arithmetic is **not constant-time**; the built-in factory CA is a **demo** CA (`FACTORY_CA_IS_DEMO`).
- **Legacy internet mail** (to/from `@gmail.com`) needs a domain + MX/DKIM gateway; compose writes to the local Sent folder.
- **Payment rails** are protocol-complete and mock-tested; **no live provider keys** are connected. Refund-on-reply and slash policy methods exist in the escrow engine and are unit-tested, but the store/compose reply path does not call them yet.
- **K-9 Mail / Thunderbird** connect to the protocol-tested TLS IMAP/SMTP gateway (scoped app passwords, `inbox k9-setup`); a physical-device run is still pending.
- **BLE/LoRa/Iroh** are framing models or optional extras; MLS lives in an OpenMLS sidecar.
- **No native Android APK yet** — use the installable **PWA** or K-9 Mail / Thunderbird via the TLS gateway.
- `INBOX_AUTH_KEYS` protects API/MCP clients only, **not** the browser console; do not expose the console to the public internet until [ROADMAP M0.2](ROADMAP.md) lands.

---

## Repo map

| Path | Contents |
|---|---|
| `inbox/` | console, store, triage, gate, Avatars/swarm, Paid Inbox, Nostr bridge, MCP, auth, gateway, PWA, persistence, `k9_setup.py` |
| `postboxd/` | crypto (secp256k1/P-256/NIP-44/NIP-59), Double Ratchet, Nostr relay, firewall/UCAN, postage, key transparency, email interop, OpenMLS sidecar client |
| `tests/` | 82 test modules, 1,095+ tests |
| `docs/` | 46 design, audit, deployment and research documents (`24`–`37` cover Inbox, paid inbox, deploy, demo, audit, phone/HTTPS, release) |
| `rust/mls-sidecar/` | OpenMLS sidecar (JSON-lines stdio) |
| `Dockerfile`, `docker-compose.yml` | zero-cost deployment |
| `scripts/` | release dry-run, SBOM, mint check |
| `DEMO_RUNBOOK.md`, `ROADMAP.md` | exact demo commands; post-demo production roadmap |

## Licence

Dual-licensed **MIT OR Apache-2.0**. No blockchain token is required or issued.
