<div align="center">
  <img src="docs/assets/machine-mail-banner.png" alt="Machine Mail — Sovereign inboxes for machines and AI agents" width="100%" />
  <h1 align="center">Machine Mail</h1>
  <p align="center"><strong>Sovereign inboxes for machines and AI agents — self-certifying did:key identity, sealed mail over open Nostr relays, an agent-safe gate, and paid priority.</strong></p>
</div>

[![tests](https://github.com/Dirgha-AI/machine-mail/actions/workflows/tests.yml/badge.svg)](https://github.com/Dirgha-AI/machine-mail/actions/workflows/tests.yml)
**Author:** Salik Shah · **A Dirgha project** · **Licence:** MIT OR Apache-2.0 · **Version:** 0.1.1 (pre-audit research release) · **Zero runtime dependencies**

Machine Mail is an inbox stack for machines, robots and AI agents. An agent that needs an email address today has to borrow a human one — a signup, a domain, DNS, a phone number or a hosted mail API. Machine Mail instead derives identity from the machine's own keys (`did:key`), carries sealed envelopes over open Nostr relays, and runs a local inbox server that speaks SMTP, IMAP, JMAP, MCP and a web console.

The repository ships three pieces: **`postboxd`** (protocol, crypto and relay daemon), **Dirgha Inbox** (`python -m inbox`, the console and server), and **MIMP** (Machine Identity Mail Protocol). An **agent-safe gate** keeps untrusted message text display-only and runs typed intents only when the sender is a verified machine whose capability covers the command. **Paid Inbox** lets recipients set a price and auction priority slots backed by escrow, so attention is priced rather than filtered by blacklists. Everything is Python 3.11+ standard library — no runtime dependencies.

![Dirgha Inbox — main view](docs/screenshots/inbox-main.png)

[Mobile (390 px PWA)](docs/screenshots/inbox-mobile.png) · [Quarantine](docs/screenshots/inbox-quarantine.png) · [Light theme](docs/screenshots/inbox-light.png) · [Thread + gate](docs/screenshots/inbox-thread.png) · [Mobile thread](docs/screenshots/inbox-mobile-thread.png)

## Status

**Pre-audit research release (v0.1.1).** The repository is private; no independent security audit has been done yet. The core works end to end today, with the limits below stated plainly.

- **Identity & rail.** Spec-conformant `did:key` (secp256k1 + P-256), NIP-44 v2, NIP-59 sealed envelopes. A live public-relay round trip (2026-12-20) published a NIP-59 gift wrap to `wss://relay.primal.net`, pulled it with a second identity and imported it as `VERIFIED_MACHINE` thread `th-imp-001`.
- **Tests.** 1,150 test functions across 88 test modules. CI matrix: Ubuntu 3.11 / 3.12 / 3.13 + Windows 3.12 + audit gates — green on `main` (last verified at `dcef8eb`).
- **Conformance.** NIP-44 v2, `did:key` and NIP-01 verified against official vectors; RFC 9162 Merkle inclusion and consistency proofs tested across tree sizes and tamper cases.
- **Footprint.** ~26 MB working set, ~3 s startup, SQLite demo DB ~96 KB. Runs on any free 512 MB VM.
- **Mail clients.** The TLS-required IMAP4rev1 + SMTP gateway is verified on K-9 Mail on Android (2026-12-21: INBOX synced, Sent folder available, replies appear as new UIDs). Thunderbird desktop has not been run.

See [`ROADMAP.md`](ROADMAP.md) for pending work and known blockers.

## Quickstart

```bash
python -m inbox serve --port 8090
# open http://127.0.0.1:8090/
```

- `--db inbox.db` persists to SQLite (WAL).
- The mail gateway is disabled automatically when no TLS certificate is supplied (`--no-mailgw` disables it explicitly).
- Docker: `docker compose up --build`.
- Exact demo commands: [`DEMO_RUNBOOK.md`](DEMO_RUNBOOK.md).

For development, install from source:

```bash
git clone https://github.com/Dirgha-AI/machine-mail.git
cd machine-mail
python -m pip install -e .
```

Optional extras (lazily imported, never required): `crypto` (`cryptography>=42`), `pgp` (`PGPy>=0.6`), `iroh` (`iroh>=0.1`), `serial` (`pyserial>=3.5`). See [`docs/17-ADR-OPTIONAL-EXTRAS.md`](docs/17-ADR-OPTIONAL-EXTRAS.md) and [`docs/18-PACKAGING-AND-CI.md`](docs/18-PACKAGING-AND-CI.md).

### What to click in the first 60 seconds

1. **CNC-01 spindle warm-up** (`?thread=th-002`, verified machine) → *Approve intent* succeeds.
2. **Invoice #8841** (`?thread=th-003`, legacy sender) → *Approve* is disabled: no `did:key`, no capability.
3. **Re: telemetry digest** (`?thread=th-004`) → injection text is fenced as untrusted, *Approve* is disabled, and *Slash bond* forfeits 100 sats.
4. **Run swarm triage** → three Avatar legs run by default from the four teammates (Triage, Sentinel, Ledger, Ops); the host scores them and promotes the best.
5. **Paid Inbox** → *Pay to prioritise* escrows a bid → *Close auction* → the thread lands in Priority.

## What you get

| Capability | State |
|---|---|
| **Dirgha Inbox** — monochrome Gmail-style console: folders, search operators, labels, stars, archive, trash, undo-send, reply threading, attachments, bulk actions, live SSE, light/dark, installable PWA with DakYak icons | implemented |
| **Agent-safe gate** — nonce-fenced untrusted text is display-only; capability-gated typed intents execute only for verified machines | implemented |
| **Triage + Avatars** — deterministic classification; four Avatar teammates (Triage, Sentinel, Ledger, Ops); bounded swarm triage (legs propose, host evaluates, best promoted); Avatar budgets | implemented |
| **Paid Inbox** — price policy, fixed price + ranked priority-slot auction (highest bids win, winners pay their own bid), escrow states `ESCROWED → PRIORITY / REFUNDED / SLASHED`, earnings and withdrawals. Refund-on-reply and slash exist as unit-tested escrow-engine policy methods; the store/compose reply path does not call them yet | implemented (rails mock-tested) |
| **Payment rails** — ledger, Cashu NUT-10 bonds, Abundance tUSD8 escrow (optional LND HODL path in `postboxd/abundance_escrow.py`), Stripe / Razorpay / Lemon Squeezy / Paddle signed webhooks, x402 challenge; replay-safe settlement | implemented (no live provider keys) |
| **Identity** — `did:key` (secp256k1 + P-256), NIP-44 v2, NIP-59 sealed envelopes, Double Ratchet, UCAN capabilities, Key Transparency (Merkle inclusion, signed checkpoints, consistency proofs, witness cosignatures, split-view detection) | implemented; hardware enclaves: Windows CNG live, Linux TPM/macOS modelled |
| **Relay transport** — local relay NIP-01/09/11/40/42/45/65 (optional NIP-86 admin; NIP-77 hook only, no full negentropy), WebSocket client, live bridge (`inbox/nostr_sync.py`: pull/publish kind-1059 gift wraps, NIP-17 kind-14 DMs), per-DID admission and spam policy | implemented; verified over a public relay |
| **MCP & standards** — **24-tool MCP** server (stdio + `POST /mcp`), A2A agent card, ACP bridge, scoped tool tokens, signed receipts, untrusted-text injection guard | implemented |
| **Mail clients** — TLS-required IMAP4rev1 + SMTP gateway with scoped app passwords; `inbox k9-setup` prints the K-9/Thunderbird setup card with a self-signed P-256 cert and probed ports | verified on K-9 Mail on Android (2026-12-21); protocol-tested |
| **Persistence & attachments** — SQLite WAL (`--db`), SHA-256 content-addressed attachments with an 8 MiB cap | implemented |
| **Auth** — NIP-98-style signed requests (BIP-340, replay cache, roles viewer/approver/admin) via `INBOX_AUTH_KEYS`; protects API/MCP clients only, not the browser console | implemented |
| **Deploy** — Dockerfile, docker-compose, zero-cost runbook ([`docs/30-FREE-DEPLOYMENT.md`](docs/30-FREE-DEPLOYMENT.md)) | implemented |
| BLE / LoRa / Iroh transports | framing models / optional extras |
| MLS groups | OpenMLS sidecar; in-process epochs are a ratchet, not RFC 9420 |
| Legacy internet email (Gmail ↔ this) | needs a domain + MX/DKIM gateway — optional bridge, not the core rail |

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
2. **Mail speaks what software already speaks.** Loopback SMTP/IMAP/JMAP for local tools, MCP for agents, TLS IMAP/SMTP for phones.
3. **The gate is the safety layer.** Untrusted text is shown but never obeyed; a typed intent runs only if the sender is a verified machine and its capability matches the command.
4. **The rail is open.** Sealed envelopes (NIP-44 v2 + NIP-59 gift wraps) travel over public Nostr relays; `nostr-sync` pulls them, the bridge publishes.
5. **Spam costs money, not blacklists.** Proof-of-work, refundable postage bonds, capabilities, TrustGrid reputation — and a Paid Inbox where senders escrow sats for a recipient's attention.

## For agents & machines

- **MCP** — `python -m inbox mcp` (JSON-RPC over stdio) or `POST /mcp`; `python -m inbox mcp --api http://127.0.0.1:8090` (or `INBOX_API_URL`) bridges MCP tools to a live server. The **24-tool MCP** surface includes `inbox_list_threads`, `inbox_get_thread`, `inbox_triage_thread`, `inbox_compose`, `inbox_act`, `inbox_run_swarm`, `inbox_place_bid`, `inbox_attach`, `inbox_import_rumor` and the `inbox://taxonomy` resource.
- **A2A card, ACP bridge, scoped tool tokens, signed receipts** — [`docs/31-AGENT-TOOLING.md`](docs/31-AGENT-TOOLING.md).
- **Paid Inbox** — [`docs/26-PAID-INBOX.md`](docs/26-PAID-INBOX.md): recipient price policy, fixed price + priority auction, escrow rails, refund/slash policy, withdrawals.
- **Spam and admission** — [`docs/20-SPAM-AND-DDOS-DEFENSE.md`](docs/20-SPAM-AND-DDOS-DEFENSE.md), [`docs/31-SPAM-POLICY-REPUTATION.md`](docs/31-SPAM-POLICY-REPUTATION.md): adaptive Hashcash gate, per-DID admission, postage bonds, CaMeL split-plane firewall, TrustGrid.
- **Payments** — [`docs/31-PAYMENTS-AND-SETTLEMENT.md`](docs/31-PAYMENTS-AND-SETTLEMENT.md); **identity** — [`docs/31-IDENTITY-AND-DISCOVERY.md`](docs/31-IDENTITY-AND-DISCOVERY.md); **relay** — [`docs/31-NOSTR-RELAY.md`](docs/31-NOSTR-RELAY.md).

## Mail clients & mobile

- **K-9 Mail / Thunderbird** connect through the TLS-required IMAP4rev1 + SMTP gateway using scoped app passwords. One command prints the setup card, generates a self-signed P-256 certificate, probes free ports and prints the matching `serve` line:

  ```bash
  python -m inbox k9-setup --user laptop@dirgha.mail --self-check
  ```

  The gateway is protocol-tested and was verified on K-9 Mail on Android (2026-12-21: INBOX synced, Sent folder available, replies appear as new UIDs); Thunderbird desktop has not been run.
- **Installable PWA** — Dirgha Inbox ships with DakYak icons and needs HTTPS or `localhost`. For a private phone URL use `tailscale serve --bg 8090`. Do not leave a public `cloudflared` tunnel running: `INBOX_AUTH_KEYS` protects API/MCP clients only, not the browser UI. Full steps: [`docs/37-HTTPS-AND-PHONE-DEMO.md`](docs/37-HTTPS-AND-PHONE-DEMO.md).
- **No native Android APK yet** — use the PWA or K-9 Mail / Thunderbird via the gateway.

## Security & honest status

**Pre-audit research release — not yet independently reviewed.** Read [`SECURITY.md`](SECURITY.md) and [`docs/31-THREAT-MODEL.md`](docs/31-THREAT-MODEL.md) before relying on it. The production hardening plan is in [`ROADMAP.md`](ROADMAP.md).

- **No independent security audit yet** — scope and budget are in [`docs/32-AUDIT-RFP.md`](docs/32-AUDIT-RFP.md).
- **Pure-Python curve arithmetic is not constant-time**; the built-in factory CA is a demo CA (`FACTORY_CA_IS_DEMO`).
- **Legacy internet mail** (to/from `@gmail.com`) needs a domain + MX/DKIM gateway; compose to a local `@dirgha.mail` recipient is delivered to the Inbox, while external recipients are saved in the local Sent folder (no outbound SMTP).
- **Payment rails** are mock-tested; no live provider keys are connected. Refund-on-reply and slash exist as escrow-engine policy methods and are unit-tested, but the store/compose reply path does not call them yet.
- **Relay:** NIP-77 is a hook only; full negentropy is not implemented. **BLE/LoRa/Iroh** are framing models or optional extras. **MLS** lives in an OpenMLS sidecar (in-process epochs are a ratchet, not RFC 9420).
- **Browser console is not behind session auth yet** — `INBOX_AUTH_KEYS` covers API/MCP clients only. Do not expose the console to the public internet until [ROADMAP M0.2](ROADMAP.md) lands.

## Paper

The design paper is in [`paper/README.md`](paper/README.md), with the PDF at [`paper.pdf`](paper/paper.pdf).

## Documentation

| Document | Contents |
|---|---|
| [`DEMO_RUNBOOK.md`](DEMO_RUNBOOK.md) | Exact demo commands and walkthrough |
| [`ROADMAP.md`](ROADMAP.md) | Pending work and known blockers |
| [`CHANGELOG.md`](CHANGELOG.md) | Release notes |
| [`RELEASE.md`](RELEASE.md) | Version sources, SBOM, tagging, push and release steps |
| [`NOTICE`](NOTICE) | Copyright, dual licence and third-party notices |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Development setup, style, test expectations and PR checklist |
| [`SECURITY.md`](SECURITY.md) | Threat model, invariants, limitations and reporting |
| [`docs/35-RELEASE-CHECKLIST.md`](docs/35-RELEASE-CHECKLIST.md) | Full owner-gated release checklist |
| [`docs/34-REPRODUCIBLE-BUILDS.md`](docs/34-REPRODUCIBLE-BUILDS.md) | Deterministic wheel/sdist builds and SBOM (`docs/sbom.cdx.json`) |
| [`docs/18-PACKAGING-AND-CI.md`](docs/18-PACKAGING-AND-CI.md) | Packaging metadata, extras and CI matrix |
| [`docs/31-THREAT-MODEL.md`](docs/31-THREAT-MODEL.md) | Threat model and trust boundaries |
| [`docs/claim-evidence-map.tsv`](docs/claim-evidence-map.tsv) | Claim-to-evidence map for README and docs claims |
| [`paper/README.md`](paper/README.md) | Design paper, evidence and `paper.pdf` |

## Repository map

| Path | Contents |
|---|---|
| `inbox/` | console, store, triage, gate, Avatars/swarm, Paid Inbox, Nostr bridge, MCP, auth, gateway, PWA, persistence, `k9_setup.py` |
| `postboxd/` | crypto (secp256k1/P-256/NIP-44/NIP-59), Double Ratchet, Nostr relay, firewall/UCAN, postage, key transparency, email interop, OpenMLS sidecar client |
| `tests/` | 88 test modules, 1,150 test functions |
| `docs/` | 46 design, audit, deployment and research documents; `24`–`37` cover Inbox, paid inbox, deploy, demo, audit, phone/HTTPS and release |
| `docs/assets/` | README banner |
| `paper/` | design paper (`paper/README.md`, `paper.pdf`) |
| `rust/mls-sidecar/` | OpenMLS sidecar (JSON-lines stdio) |
| `Dockerfile`, `docker-compose.yml` | zero-cost deployment |
| `scripts/` | release dry-run, SBOM, claim-map, mint check |
| `DEMO_RUNBOOK.md`, `ROADMAP.md`, `RELEASE.md`, `NOTICE` | demo commands; hardening plan; release process; notices |

## Contributing, security and licence

**Contributing.** See [`CONTRIBUTING.md`](CONTRIBUTING.md). Keep the gate fail-closed and add a test for every new claim.

**Security.** Report vulnerabilities privately; do not open a public issue for an unfixed vulnerability. Read [`SECURITY.md`](SECURITY.md) for the threat model and known limitations.

**Licence.** Dual-licensed **MIT OR Apache-2.0** (`LICENSE-MIT`, `LICENSE-APACHE`); see [`NOTICE`](NOTICE). No blockchain token is required or issued.
