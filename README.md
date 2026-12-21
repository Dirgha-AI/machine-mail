<div align="center">
  <img src="docs/assets/machine-mail-banner.png" alt="Machine Mail — Sovereign inboxes for machines and AI agents" width="100%" />
  <h1 align="center">Machine Mail</h1>
  <p align="center"><strong>Sovereign inboxes for machines and AI agents — self-certifying did:key identity, sealed mail over open Nostr relays, an agent-safe gate, and paid priority.</strong></p>
</div>

<p align="center">
  <img alt="licence: MIT OR Apache-2.0" src="https://img.shields.io/badge/licence-MIT%20OR%20Apache--2.0-blue.svg" />
  <img alt="version: 0.1.1" src="https://img.shields.io/badge/version-0.1.1-orange.svg" />
  <img alt="python: 3.11+" src="https://img.shields.io/badge/python-3.11%2B-blue.svg" />
  <img alt="MCP: 24 tools" src="https://img.shields.io/badge/MCP-24%20tools-purple.svg" />
</p>

**Author:** Salik Shah, Dirgha AI · **Version:** 0.1.1 · **Licence:** MIT OR Apache-2.0

**Machine Mail** is an inbox stack for machines, robots and AI agents: a device's own keys become its address, envelopes travel sealed over open Nostr relays, and a local server gives humans and agents a safe place to read, triage and act on mail.

| **What it is** | **Who it's for** | **What's inside** | **What it costs** | **Status** |
|---|---|---|---|---|
| A sovereign inbox stack: `postboxd` (MIMP engine), **Dirgha Inbox** (`python -m inbox`, console and server) and a 24-tool MCP server. | Developers, operators and researchers who want an agent or device to have its own mail identity without renting a human mailbox. | `did:key` identity, NIP-44/NIP-59 sealed mail over Nostr, an agent-safe gate, swarm triage, Paid Inbox, an FTS5-ranked console search, a 7-mailbox IMAP/SMTP gateway, optional console login, Prometheus `/metrics`, backup/restore, a PWA console and Docker files. | Nothing: MIT OR Apache-2.0, Python 3.11+ standard library only. Nostr-only use runs on free public relays. | v0.1.1 research preview. Not independently audited yet. |

**Keywords:** Machine Mail, AI agent email, agent inbox, did:key, Nostr, NIP-59, NIP-44, MCP server, prompt injection defence, agentic payments, paid inbox, postage bonds, sovereign identity, Python stdlib, self-hosted mail.

## What is Machine Mail?

An agent that needs an email address today usually has to borrow a human one — a signup, a domain, DNS records, a phone number or a hosted mail API. Machine Mail reverses that: the machine's own keys (`did:key`) are its address, sealed envelopes travel over open Nostr relays, and a local inbox server speaks SMTP, IMAP, JMAP, MCP and a web console on `127.0.0.1`.

The repository ships three pieces: **`postboxd`** (protocol, crypto and relay daemon), **Dirgha Inbox** (`python -m inbox`, the console and server) and **MIMP** (Machine Identity Mail Protocol). An **agent-safe gate** keeps untrusted message text display-only and runs typed intents only when the sender is a verified machine whose capability covers the command. **Paid Inbox** lets recipients set a price and auction priority slots backed by escrow, so attention is priced rather than filtered by blacklists. Everything is Python 3.11+ standard library, with no runtime dependencies.

![Dirgha Inbox — main view](docs/screenshots/inbox-main.png)

*Dirgha Inbox: the console that ships with Machine Mail, showing demo threads, trust verdicts and the agent-safe gate.*

More views: [Mobile (390 px PWA)](docs/screenshots/inbox-mobile.png) · [Quarantine](docs/screenshots/inbox-quarantine.png) · [Light theme](docs/screenshots/inbox-light.png) · [Thread + gate](docs/screenshots/inbox-thread.png) · [Mobile thread](docs/screenshots/inbox-mobile-thread.png)

## Try it in 60 seconds

```bash
python -m inbox serve --port 8090
# open http://127.0.0.1:8090/
# optional browser login: INBOX_CONSOLE_PASSWORD=change-me python -m inbox serve --port 8090
```

No install step and no third-party packages: zero runtime dependencies on Python 3.11+.

- `--db inbox.db` persists to SQLite (WAL), with a derived FTS5 search index beside the snapshot.
- Optional console login: set `INBOX_CONSOLE_PASSWORD` (or `INBOX_CONSOLE_PASSWORD_FILE`) to require a session cookie; sessions last `INBOX_CONSOLE_TTL_HOURS` (default 12). Unset keeps the original no-login loopback behaviour.
- `GET /metrics` returns Prometheus text counters/gauges (public like `/healthz`); `GET /api/search?q=&limit=` returns ranked `results` plus legacy `threads`.
- Backup and restore: `python scripts/backup_restore.py backup --db inbox.db --out backup.tar.gz`, then `verify`, `restore` (stop the server before overwriting) or `inspect --json`.
- The IMAP/SMTP gateway is disabled automatically when no TLS certificate is supplied (`--no-mailgw` disables it explicitly).
- Docker: `docker compose up --build`. Compose files are provided; treat the first build as unverified until you run it.
- Development install from a local checkout: `python -m pip install -e .`. Optional extras (lazily imported, never required): `crypto`, `pgp`, `iroh`, `serial` — see [docs/17-ADR-OPTIONAL-EXTRAS.md](docs/17-ADR-OPTIONAL-EXTRAS.md) and [docs/18-PACKAGING-AND-CI.md](docs/18-PACKAGING-AND-CI.md).

### What to click first

1. **CNC-01 spindle warm-up** (`?thread=th-002`, verified machine) → *Approve intent* succeeds.
2. **Invoice #8841** (`?thread=th-003`, legacy sender) → *Approve* is disabled: no `did:key`, no capability.
3. **Re: telemetry digest** (`?thread=th-004`) → injection text is fenced as untrusted, *Approve* is disabled, and *Slash bond* forfeits 100 sats.
4. **Run swarm triage** → three Avatar legs run by default from the four teammates (Triage, Sentinel, Ledger, Ops); the host scores them and promotes the best.
5. **Paid Inbox** → *Pay to prioritise* escrows a bid → *Close auction* → the thread lands in Priority.

Exact demo commands and a 4-minute walkthrough: [DEMO_RUNBOOK.md](DEMO_RUNBOOK.md).

## What's inside

- **Identity** — `did:key` (secp256k1 + P-256), NIP-44 v2, NIP-59-style sealed envelopes, Double Ratchet, UCAN capabilities and key transparency (Merkle inclusion, signed checkpoints, consistency proofs, witness cosignatures, split-view detection). NIP-44 v2, `did:key` and NIP-01 are verified against official vectors; RFC 9162 Merkle proofs are tested across tree sizes and tamper cases. Hardware enclaves: Windows CNG live; Linux TPM and macOS modelled.
- **Relay transport** — local Nostr relay (NIP-01/09/11/40/42/45/65, optional NIP-86 admin; NIP-77 is a hook only), WebSocket client and live bridge (`inbox/nostr_sync.py`: pull/publish kind-1059 gift wraps, NIP-17 kind-14 DMs) with per-DID admission and spam policy. A live public-relay round trip was verified on 2026-12-20 (`wss://relay.primal.net`, imported as `VERIFIED_MACHINE`).
- **Agent-safe gate** — nonce-fenced untrusted text is display-only; capability-gated typed intents run only for verified machines whose capability covers the command. Approving or rejecting refunds a locked postage bond; Slash forfeits it.
- **Dirgha Inbox console** — monochrome, Gmail-style: folders, SQLite FTS5 ranked full-text search (`GET /api/search?q=&limit=`), search operators, labels, stars, archive, trash, undo-send, reply threading, attachments, bulk actions, live SSE, light/dark themes and an installable PWA with DakYak icons. Optional browser login (`INBOX_CONSOLE_PASSWORD` or `INBOX_CONSOLE_PASSWORD_FILE`; session TTL `INBOX_CONSOLE_TTL_HOURS`, default 12 h) adds a signed HttpOnly session cookie, CSRF tokens on cookie-authenticated mutations and security headers; off by default.
- **Swarm triage** — deterministic classification, four Avatar teammates (Triage, Sentinel, Ledger, Ops), bounded swarm triage (legs propose, host evaluates, best promoted) and Avatar budgets.
- **Paid Inbox** — price policy, fixed price and a ranked priority-slot auction (highest bids win, winners pay their own bid), escrow states `ESCROWED → PRIORITY / REFUNDED / SLASHED`, earnings and withdrawals. Rails: local ledger, Cashu NUT-10 bonds, Abundance tUSD8 escrow (optional LND HODL path), Stripe/Razorpay/Lemon Squeezy/Paddle signed webhooks and an x402 challenge, with replay-safe settlement. See [docs/26-PAID-INBOX.md](docs/26-PAID-INBOX.md).
- **MCP & agents** — a **24-tool MCP** server (stdio and `POST /mcp`), A2A agent card, ACP bridge, scoped tool tokens, signed receipts and an untrusted-text injection guard.
- **Mail clients & mobile** — a TLS-required IMAP4rev1 + SMTP gateway with scoped app passwords and seven mailboxes (INBOX, Sent `\Sent`, Drafts `\Drafts`, Trash `\Trash`, Archive `\Archive`, Priority, Quarantine); durable per-message UIDs (`UIDVALIDITY=3`, monotonic `UIDNEXT`, never reused), per-message flags (`\Seen`, `\Answered`, `\Flagged`, `\Deleted`; new mail arrives UNSEEN), `STORE`/`EXPUNGE`, `SEARCH`/`UID SEARCH` criteria, `APPEND` per mailbox and real `IDLE` push. Verified on K-9 Mail on Android (2026-12-21: INBOX synced, Sent available, unread state shown, replies arrive as new UIDs); Thunderbird desktop has not been run. The console is also an installable PWA. See [docs/29-ANDROID-AND-EXTERNAL-MAIL.md](docs/29-ANDROID-AND-EXTERNAL-MAIL.md) and [docs/37-HTTPS-AND-PHONE-DEMO.md](docs/37-HTTPS-AND-PHONE-DEMO.md).
- **Deploy & storage** — Dockerfile and docker-compose, a zero-cost runbook ([docs/30-FREE-DEPLOYMENT.md](docs/30-FREE-DEPLOYMENT.md)), SQLite WAL persistence (`--db`) with a derived FTS5 index, SHA-256 content-addressed attachments with an 8 MiB cap, Prometheus text `GET /metrics` (public like `/healthz`), deterministic tar.gz backup/restore (`scripts/backup_restore.py`: `backup`, `verify`, `restore`, `inspect`; manifest + SHA-256, restore requires the server stopped before overwriting) and optional signed-request auth via `INBOX_AUTH_KEYS` (roles viewer/approver/admin). Measured footprint on 2026-12-21: ~27 MB working set, ~1.3 s to first healthy response, demo DB ~96 KB — it runs on any free 512 MB VM.

**Honest caveats**

- Payment rails are mock-tested; no live provider keys are connected. Refund-on-reply and slash exist as unit-tested escrow-engine policy methods; the store/compose reply path does not call them yet.
- The built-in factory CA is a demo (`FACTORY_CA_IS_DEMO`); pure-Python curve arithmetic is not constant-time.
- BLE/LoRa/Iroh are framing models or optional extras; MLS lives in an OpenMLS sidecar, and in-process group epochs are a ratchet, not RFC 9420. NIP-59 third-party wire interop has not been tested yet.
- Legacy internet mail needs a domain + MX/DKIM gateway. There is no native Android APK yet — use the PWA or the K-9 gateway.
- IMAP exposes seven mailboxes with durable per-message UIDs, flags, SEARCH and IDLE, but there is no per-user mailbox isolation yet (ROADMAP M1.1). The browser console has no login unless `INBOX_CONSOLE_PASSWORD` is set (no per-route roles, OIDC or 2FA yet); `INBOX_AUTH_KEYS` protects signed API/MCP clients. There is no outbound SMTP relay or MIME multipart round-trip yet.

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

## Use it from an AI agent

```bash
python -m inbox mcp                              # MCP over stdio (JSON-RPC)
python -m inbox mcp --api http://127.0.0.1:8090  # bridge tools to a running server (or set INBOX_API_URL)
```

- The **24-tool MCP** surface includes `inbox_list_threads`, `inbox_get_thread`, `inbox_triage_thread`, `inbox_compose`, `inbox_act`, `inbox_run_swarm`, `inbox_place_bid`, `inbox_attach`, `inbox_import_rumor` and the `inbox://taxonomy` resource. Tools are also served over `POST /mcp` on the console server.
- **Machine-readable repo guide:** [llms.txt](llms.txt).
- **Agent setup and skill:** [AGENTS.md](AGENTS.md) — deploy Machine Mail and wire MCP from any agent; [skills/machine-mail/SKILL.md](skills/machine-mail/SKILL.md) — agent skill (tools, workflow, recipes, safety); [docs/38-AGENT-SETUP.md](docs/38-AGENT-SETUP.md) — full setup guide with Tailscale, Cloudflare Tunnel, LAN and VPS options.
- **New-mail triggers:** [scripts/mail_trigger.py](scripts/mail_trigger.py) and [docs/39-MAIL-TRIGGERS.md](docs/39-MAIL-TRIGGERS.md) watch the live server and wake a persistent agent session when mail arrives.
- **Agent tooling:** A2A card, ACP bridge, scoped tool tokens, signed receipts, injection guard — [docs/31-AGENT-TOOLING.md](docs/31-AGENT-TOOLING.md).
- **Deep dives:** [Paid Inbox](docs/26-PAID-INBOX.md) · [spam and DDoS defence](docs/20-SPAM-AND-DDOS-DEFENSE.md) · [spam policy and reputation](docs/31-SPAM-POLICY-REPUTATION.md) · [payments](docs/31-PAYMENTS-AND-SETTLEMENT.md) · [identity](docs/31-IDENTITY-AND-DISCOVERY.md) · [Nostr relay](docs/31-NOSTR-RELAY.md).

## Paper, docs & demo

- **Paper (v0.1.1 preprint, 60 references):** [paper/paper.pdf](paper/paper.pdf) · [paper/README.md](paper/README.md) — manuscript source, evidence, measurements, reference log and build steps.
- **Demo:** [DEMO_RUNBOOK.md](DEMO_RUNBOOK.md) — exact commands and the 4-minute walkthrough.
- **Roadmap:** [ROADMAP.md](ROADMAP.md) — pending hardening work and known blockers.
- **Release notes:** [CHANGELOG.md](CHANGELOG.md) · release process: [RELEASE.md](RELEASE.md).
- **Documentation:** [docs/](docs/) holds 35 design, audit, deployment and research documents. Good starting points: [Inbox](docs/24-INBOX.md), [Avatars and swarm](docs/25-INBOX-AGENTS-AVATARS.md), [Android and external mail](docs/29-ANDROID-AND-EXTERNAL-MAIL.md), [agent tooling](docs/31-AGENT-TOOLING.md), [free deployment](docs/30-FREE-DEPLOYMENT.md), [agent setup](docs/38-AGENT-SETUP.md), [mail triggers](docs/39-MAIL-TRIGGERS.md), [feature gaps and open source](docs/40-FEATURE-GAPS-AND-OPEN-SOURCE.md), [final gap analysis](docs/41-FINAL-GAP-ANALYSIS.md), [threat model](docs/31-THREAT-MODEL.md), [reproducible builds](docs/34-REPRODUCIBLE-BUILDS.md), [claim-evidence map](docs/claim-evidence-map.tsv).

## FAQ

**What is Machine Mail?**
Machine Mail is an inbox stack for machines and AI agents. A device's own keys give it a self-certifying `did:key` address, sealed envelopes travel over open Nostr relays, and Dirgha Inbox adds an agent-safe gate, swarm triage, Paid Inbox and a 24-tool MCP server — all in Python 3.11+ standard library.

**Is it production-ready?**
No. It is a pre-audit research release (v0.1.1). The core works end to end, but there is no independent security audit, pure-Python crypto is not constant-time, the factory CA is a demo, and payment rails are mock-tested. Read [SECURITY.md](SECURITY.md) before relying on it.

**Does it work with Gmail?**
Not out of the box. Legacy internet mail to or from `@gmail.com` needs a domain plus an MX/DKIM gateway; that bridge is optional and not the core rail. In the demo, composing to a local `@dirgha.mail` recipient delivers to the Inbox, while external recipients are saved in the local Sent folder (no outbound SMTP).

**Does it work with K-9 Mail or Thunderbird?**
K-9 Mail on Android is verified (2026-12-21) through the TLS-required IMAP/SMTP gateway: INBOX synced, Sent available, unread state shown, replies arrive as new UIDs. Thunderbird desktop has not been run; the same gateway and `inbox k9-setup` card cover it, protocol-tested only. The gateway exposes seven mailboxes (INBOX, Sent, Drafts, Trash, Archive, Priority, Quarantine) with durable UIDs (`UIDVALIDITY=3`), per-message flags, `STORE`/`EXPUNGE`, `SEARCH` criteria and `IDLE` push; per-user mailbox isolation is not implemented yet (ROADMAP M1.1).

**What does it cost?**
The software is free under MIT OR Apache-2.0, has zero runtime dependencies and runs on a spare machine or a free 512 MB VM. Nostr-only operation uses free public relays. Optional costs are a domain for legacy email or live payment rails. No blockchain token is required or issued.

**What is the Paid Inbox?**
A way to price attention instead of filtering by blacklist. Recipients set a price policy and can auction priority slots; senders escrow a bid, highest bids win, winners pay their own bid, and escrow moves `ESCROWED → PRIORITY / REFUNDED / SLASHED`. Payment rails are mock-tested with no live keys; refund-on-reply and slash exist as tested escrow-engine methods but are not yet called by the compose reply path. Details: [docs/26-PAID-INBOX.md](docs/26-PAID-INBOX.md).

**Is it audited?**
No. No independent security audit has been completed; the scope and budget template is [docs/32-AUDIT-RFP.md](docs/32-AUDIT-RFP.md). README claims are tracked in the [claim-evidence map](docs/claim-evidence-map.tsv).

**How do agents use it?**
Run `python -m inbox mcp` for MCP over stdio, or `python -m inbox mcp --api http://127.0.0.1:8090` to bridge tools to a running server. The 24 tools include `inbox_list_threads`, `inbox_get_thread`, `inbox_compose` and `inbox_act`; see [docs/31-AGENT-TOOLING.md](docs/31-AGENT-TOOLING.md) and [llms.txt](llms.txt).

## Security & honest status

**Research preview (v0.1.1). Not independently audited yet.** Read [SECURITY.md](SECURITY.md) and [docs/31-THREAT-MODEL.md](docs/31-THREAT-MODEL.md) before relying on it.

- **No independent security audit has been completed** — the scope and budget template is in [docs/32-AUDIT-RFP.md](docs/32-AUDIT-RFP.md).
- **Crypto:** pure-Python curve arithmetic is not constant-time; the built-in factory CA is a demo (`FACTORY_CA_IS_DEMO`). Windows CNG is the only live hardware-enclave path.
- **Auth:** `INBOX_AUTH_KEYS` signed requests protect API/MCP clients. Browser console login is opt-in: set `INBOX_CONSOLE_PASSWORD` (or `INBOX_CONSOLE_PASSWORD_FILE`) to require a signed HttpOnly session cookie, CSRF tokens (`X-CSRF-Token`) and security headers; it is off by default and has no per-route roles, OIDC or 2FA yet. Set a password or use Tailscale/reverse-proxy auth before exposing the console beyond loopback.
- **Payments:** rails are mock-tested with no live provider keys; refund-on-reply and slash are escrow-engine policy methods not yet called by the store/compose reply path.
- **Mail gateway:** TLS-required with scoped app passwords, seven mailboxes, durable per-message UIDs (`UIDVALIDITY=3`), per-message flags, `STORE`/`EXPUNGE`, `SEARCH` criteria and real `IDLE` push. Per-user mailbox isolation is not implemented yet ([ROADMAP M1.1](ROADMAP.md)). Legacy internet mail needs a domain + MX/DKIM gateway.
- **Transports and groups:** NIP-77 is a hook only; BLE/LoRa/Iroh are framing models or optional extras; MLS is an OpenMLS sidecar (in-process epochs are a ratchet, not RFC 9420).
- **Tests and CI:** 1,509 test functions across 104 test modules. CI matrix: Ubuntu 3.11 / 3.12 / 3.13 + Windows 3.12 + audit gates + public-doc neutrality and budget gates (`scripts/check_docs_neutral.py`, `scripts/check_budgets.py`).

## Repository map

| Path | What's in it |
|---|---|
| `inbox/` | Dirgha Inbox console, store, triage, gate, Avatars/swarm, Paid Inbox, Nostr bridge, MCP server, auth, IMAP/SMTP gateway, PWA, `k9_setup.py` |
| `postboxd/` | MIMP engine: crypto (secp256k1/P-256/NIP-44/NIP-59), Double Ratchet, Nostr relay, firewall/UCAN, postage, key transparency, email interop, OpenMLS sidecar client |
| `tests/` | 104 test modules, 1,509 test functions |
| `docs/` | 35 design, audit, deployment and research documents, plus `claim-evidence-map.tsv` and `sbom.cdx.json` |
| `docs/assets/`, `docs/screenshots/` | README banner and console screenshots |
| `paper/` | v0.1.1 preprint: `paper.md`, `paper.pdf`, `paper.html`, `evidence/` |
| `rust/mls-sidecar/` | OpenMLS sidecar (JSON-lines stdio) |
| `Dockerfile`, `docker-compose.yml` | Container deployment |
| `scripts/` | Release dry-run, SBOM, claim-map, metadata and licence gates, backup/restore, budget and doc-neutrality gates, mail trigger, paper build |
| `skills/machine-mail/SKILL.md` | Agent skill for reading, triaging, replying and acting over MCP |
| Root files | `README.md`, `AGENTS.md`, `llms.txt`, `CITATION.cff`, `SECURITY.md`, `CONTRIBUTING.md`, `DEMO_RUNBOOK.md`, `ROADMAP.md`, `CHANGELOG.md`, `RELEASE.md`, `NOTICE` |

## Contributing, licence & citation

- **Contributing:** see [CONTRIBUTING.md](CONTRIBUTING.md). Keep the gate fail-closed and add a test for every new claim.
- **Security reports:** report vulnerabilities privately via [SECURITY.md](SECURITY.md); please do not open a public issue for an unfixed vulnerability.
- **Licence:** dual-licensed **MIT OR Apache-2.0** ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)); see [NOTICE](NOTICE). No blockchain token is required or issued.
- **Citation:** cite the software via [CITATION.cff](CITATION.cff); for the design paper see [paper/README.md](paper/README.md).
- **Release:** [RELEASE.md](RELEASE.md) covers version sources, SBOM, tagging and release steps.

Author: **Salik Shah**, Dirgha AI.
