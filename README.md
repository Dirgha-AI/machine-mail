# Dirgha Mail — Machine Mail (`postboxd` / MIMP) + Dirgha Inbox

**A free rail for messages.** Every machine deserves its own inbox — without a human creating an account for it.

[![tests](https://github.com/Dirgha-AI/machine-mail/actions/workflows/tests.yml/badge.svg)](https://github.com/Dirgha-AI/machine-mail/actions/workflows/tests.yml)
**Author:** Salik Shah · **Licence:** MIT OR Apache-2.0 · **Status:** pre-audit research release

![Dirgha Inbox — main view](docs/screenshots/inbox-main.png)

---

## 1. What is this?

Today, if a server, robot, or AI agent needs an email address, a **human** has to sign up somewhere: buy a domain, configure DNS, pass KYC, rent a mailbox from Google, SendGrid or Resend — or pay a startup to give the agent a phone number. The agent gets a human-shaped identity it did not choose and cannot own, and it pays rent on something that should be free: it already has the machine and the internet.

**Dirgha Mail** flips that. A device makes its own cryptographic identity from its own keys, runs a small local mail server on `127.0.0.1`, and speaks the protocols software already uses — SMTP, IMAP, JMAP, and MCP for agents. Messages travel as sealed envelopes over **Nostr relays** (or offline mesh) instead of a rented mailbox. **Dirgha Inbox** is the console where a human reviews what machines send — with a trust verdict on every message, untrusted text quarantined so it can never trigger an action, and a paid-priority inbox for attention.

**Why should an agent act like a human?** It doesn't need a phone number or a Gmail account. It needs an identity it can prove and a rail it can use. That is what this is.

| Name | What |
|---|---|
| **Dirgha Mail** | the product |
| **Dirgha Inbox** (`inbox/`) | the Gmail-style console + MCP server + gateway |
| **`postboxd`** (`postboxd/`) | the daemon / protocol library |
| **MIMP** | Machine Identity Mail Protocol |
| **DakYak** | brand (डाक = mail, carried by a yak) |

---

## 2. What you get

| Capability | State |
|---|---|
| **Dirgha Inbox** — monochrome Gmail-style web console: folders, search with operators, labels, stars, archive, trash, undo-send, reply threading, attachments, bulk actions, live SSE updates, light/dark, PWA install | implemented |
| **Gate** — typed intents are approved only for a verified machine whose capability covers the command; untrusted text is display-only (nonce-fenced) and can never trigger an action | implemented |
| **Triage + Avatars** — deterministic classification; four Avatar teammates (Triage, Sentinel, Ledger, Ops); bounded swarm triage (legs propose, host evaluator scores, best promoted); Avatar budgets | implemented |
| **Paid Inbox** — Earn.com-style paid priority: recipient price policy, fixed price + GSP-style auction, escrow (`ESCROWED → PRIORITY / REFUNDED / SLASHED`), refund-on-reply, earnings + withdrawal receipts | implemented (rails mock-tested) |
| **Payment rails** — ledger, Cashu NUT-10 bonds, Abundance HODL escrow, Stripe / Razorpay / Lemon Squeezy / Paddle signed webhooks, x402 challenge; replay-safe settlement | implemented (no live keys) |
| **Identity** — spec-conformant `did:key` (secp256k1 + P-256), NIP-44 v2 (official vectors), NIP-59 sealed envelopes, Double Ratchet, UCAN capabilities, Key Transparency log (Merkle inclusion proofs, signed checkpoints, consistency proofs, witness cosignatures, split-view detection) | implemented; hardware enclaves: Windows CNG live, Linux TPM/macOS modelled |
| **Nostr rail** — local relay (NIP-01/11/42/45/09/40/65/86/77), WebSocket client, live bridge (`inbox/nostr_sync.py`: pull/publish kind-1059 gift wraps, NIP-17 kind-14 DMs), per-DID admission + spam policy | implemented; verified over a public relay |
| **Agents** — **23-tool MCP** server (stdio + `POST /mcp`), A2A card, ACP bridge, scoped tool tokens, signed receipts, untrusted-text injection guard | implemented |
| **Existing mail clients** — TLS-required IMAP4rev1 + SMTP gateway with scoped app passwords; PWA shell for phones | implemented |
| **Persistence & attachments** — SQLite WAL (`--db`), SHA-256 content-addressed attachments (8 MiB cap) | implemented |
| **Auth** — NIP-98-style signed requests (BIP-340, replay cache, roles viewer/approver/admin), enabled by `INBOX_AUTH_KEYS` | implemented |
| **Deploy** — Dockerfile, docker-compose, zero-cost runbook (`docs/30`) | implemented |
| BLE / LoRa / Iroh transports | framing models / optional extras |
| MLS groups | OpenMLS sidecar; in-process epochs are a ratchet, not RFC 9420 |
| Legacy internet email (Gmail ↔ this) | needs a domain + MX/DKIM gateway — optional bridge, not the core rail |

---

## 3. How it works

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
4. **The rail is open.** Sealed envelopes (NIP-44 v2 + NIP-59 gift wraps) travel over public Nostr relays; `nostr-sync` pulls and publishes them.
5. **Spam costs money, not blacklists.** Proof-of-work, refundable postage bonds, capabilities, TrustGrid reputation — and a Paid Inbox where a sender escrows sats for a recipient's attention.

---

## 4. Quickstart (no dependencies)

```powershell
py -m inbox serve --port 8090 --db inbox.db     # http://127.0.0.1:8090/
```

Requires Python 3.11+ (tested on 3.12.6); **zero runtime dependencies**. In-memory demo by default; `--db` persists in SQLite. Add `--no-mailgw` if ports 1143/1025 are blocked. Handy URLs: `?thread=th-004`, `?folder=quarantined`, `?noevents=1`.

```powershell
py -m unittest discover -s tests -p "test_*.py"   # 1,000+ tests
py -m inbox mcp                                   # 23 MCP tools over stdio
py -m inbox nostr-sync --relays wss://relay.primal.net,wss://relay.ditto.pub --priv-hex <hex> --once
```

**Docker:** `docker compose up --build` → `http://127.0.0.1:8090`. **Auth:** set `INBOX_AUTH_KEYS='{"<pubkey_hex>":"admin"}'` before exposing anything; see `docs/30-FREE-DEPLOYMENT.md`.

### What to click in the demo

1. **CNC-01 spindle warm-up** (verified machine) → *Approve intent* works.
2. **Invoice #8841** (legacy sender) → Approve disabled — no did:key, no capability.
3. **Re: telemetry digest** (`?thread=th-004`) → prompt injection is fenced as `UNTRUSTED EXTERNAL EMAIL … nonce=…`; Approve disabled; *Slash bond* forfeits 100 sats.
4. **Run swarm triage** → four Avatar legs scored, best promoted.
5. **Paid inbox** → set reserve, *Pay to prioritise* → lands in Priority.
6. **Compose** with an attachment → Sent, with Undo.

---

## 5. Proof it works

- **Live public-relay round trip (2026-12-20):** a NIP-59 gift wrap published from one identity to `wss://relay.primal.net` was accepted; a second identity pulled it from the relay and imported it as `VERIFIED_MACHINE` thread `th-imp-001`.
- **Tests:** 1,000+ passing on Windows and Linux; CI matrix Ubuntu 3.11/3.12/3.13 + Windows 3.12 + audit gates — green on `main`.
- **Conformance:** NIP-44 v2, `did:key` and NIP-01 checked against official vectors; RFC 9162 Merkle inclusion proofs property-tested.
- **Footprint:** ~25 MB working set; stdlib only.
- **Docs:** 44 documents — threat model, audit RFP, self-audit log, free-deployment runbook, demo script, Android/external mail, paid inbox, spam/DDoS defense, landscape audit.

---

## 6. For agents and machines

- **MCP** (`python -m inbox mcp` or `POST /mcp`): `inbox_list_threads`, `inbox_get_thread`, `inbox_triage_thread`, `inbox_act`, `inbox_run_swarm`, `inbox_place_bid`, `inbox_attach`, `inbox_import_rumor`, … 23 tools; `inbox://taxonomy` resource.
- **A2A card / ACP bridge / scoped tool tokens / signed receipts** (`docs/31-AGENT-TOOLING.md`).
- **Paid Inbox** (`docs/26-PAID-INBOX.md`): recipient price policy, fixed price + auction, escrow rails, refund/slash, withdrawals.
- **Spam** (`docs/20`, `docs/31-SPAM-POLICY-REPUTATION.md`): adaptive Hashcash gate, per-DID admission, postage bonds, CaMeL split-plane firewall, TrustGrid.

---

## 7. Security and honest status

**Pre-audit research release — not a product.** Read [`SECURITY.md`](SECURITY.md) and [`docs/31-THREAT-MODEL.md`](docs/31-THREAT-MODEL.md) before relying on it.

- No independent security audit yet (scope and budget in [`docs/32-AUDIT-RFP.md`](docs/32-AUDIT-RFP.md)).
- Pure-Python curve arithmetic is not constant-time; the built-in factory CA is a **demo** CA (`FACTORY_CA_IS_DEMO`).
- Legacy internet mail (to/from `@gmail.com`) needs a domain + MX/DKIM gateway; compose writes to the local Sent folder.
- Payment rails are protocol-complete and mock-tested; no live provider keys are connected.
- BLE/LoRa/Iroh are framing models or optional extras; MLS lives in an OpenMLS sidecar.
- No native Android APK yet: use the installable **PWA** or K-9 Mail / Thunderbird via the TLS gateway.

---

## 8. Repository map

| Path | Contents |
|---|---|
| `inbox/` | console, store, triage, gate, Avatars/swarm, Paid Inbox, Nostr bridge, MCP, auth, gateway, PWA, persistence |
| `postboxd/` | crypto (secp256k1/P-256/NIP-44/NIP-59), Double Ratchet, Nostr relay, firewall/UCAN, postage, key transparency, email interop, OpenMLS sidecar client |
| `tests/` | 79 test modules, 1,000+ tests |
| `docs/` | 44 design, audit, deployment and research documents (`24`–`36` cover Inbox, paid inbox, deploy, audit, release) |
| `rust/mls-sidecar/` | OpenMLS sidecar (JSON-lines stdio) |
| `Dockerfile`, `docker-compose.yml` | zero-cost deployment |
| `scripts/` | release dry-run, SBOM, mint check |

## Licence

Dual-licensed **MIT OR Apache-2.0**. No blockchain token is required or issued.
