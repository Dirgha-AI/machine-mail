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
  <a href="https://doi.org/10.5281/zenodo.25474892"><img alt="DOI: 10.5281/zenodo.25474892" src="https://zenodo.org/badge/DOI/10.5281/zenodo.25474892.svg" /></a>
</p>

<p align="center"><strong>Author:</strong> Salik Shah, Dirgha AI · <strong>Version:</strong> 0.1.1 · <strong>Licence:</strong> MIT OR Apache-2.0</p>

**Machine Mail** is an inbox stack for machines, robots and AI agents: a device's own keys become its address, envelopes travel sealed over open Nostr relays, and a local server gives humans and agents a safe place to read, triage and act on mail.

| **What it is** | **Who it's for** | **What's inside** | **What it costs** |
|---|---|---|---|
| A sovereign inbox stack: `postboxd` (MIMP engine), **Dirgha Inbox** (`python -m inbox`, console and server) and a 24-tool MCP server. | Developers, operators and researchers who want an agent or device to have its own mail identity without renting a human mailbox. | `did:key` identity, NIP-44/NIP-59 sealed mail over Nostr, an agent-safe gate, swarm triage, Paid Inbox, FTS5-ranked console search, a 7-mailbox IMAP/SMTP gateway with IDLE push, per-user isolation and RBAC, opt-in SPF/DKIM/DMARC + outbound DKIM relay, rate limits and quotas, webhook + mail triggers, Prometheus `/metrics`, backup/restore, a PWA console, packaging and Docker files. | Nothing: MIT OR Apache-2.0, Python 3.11+ standard library only. Nostr-only use runs on free public relays. |

**Jump to:** [What is Machine Mail?](#what-is-machine-mail) · [Why Machine Mail?](#why-machine-mail) · [Try it in 60 seconds](#try-it-in-60-seconds) · [What's inside](#whats-inside) · [How it works](#how-it-works) · [Use it from an AI agent](#use-it-from-an-ai-agent) · [Evidence & verification](#evidence--verification) · [Paper, docs & demo](#paper-docs--demo) · [FAQ](#faq) · [Security & honest status](#security--honest-status) · [Repository map](#repository-map) · [Contributing, licence & citation](#contributing-licence--citation)

## What is Machine Mail?

An agent that needs an email address today usually has to borrow a human one — a signup, a domain, DNS records, a phone number or a hosted mail API. Machine Mail reverses that: the machine's own keys (`did:key`) are its address, sealed envelopes travel over open Nostr relays, and a local inbox server speaks SMTP, IMAP, JMAP, MCP and a web console on `127.0.0.1`.

The repository ships three pieces: **`postboxd`** (protocol, crypto and relay daemon), **Dirgha Inbox** (`python -m inbox`, the console and server) and **MIMP** (Machine Identity Mail Protocol). An **agent-safe gate** keeps untrusted message text display-only and runs typed intents only when the sender is a verified machine whose capability covers the command. **Paid Inbox** lets recipients set a price and auction priority slots backed by escrow, so attention is priced rather than filtered by blacklists. Everything is Python 3.11+ standard library, with no runtime dependencies.

<p align="center">
  <img src="docs/screenshots/inbox-main.png" alt="Dirgha Inbox — main view" width="62%" />
  <img src="docs/screenshots/inbox-thread.png" alt="Dirgha Inbox — thread and gate" width="34%" />
</p>

*Dirgha Inbox: the console that ships with Machine Mail — demo threads, trust verdicts, the agent-safe gate and thread view.*

More views: [Mobile (390 px PWA)](docs/screenshots/inbox-mobile.png) · [Quarantine](docs/screenshots/inbox-quarantine.png) · [Light theme](docs/screenshots/inbox-light.png) · [Mobile thread](docs/screenshots/inbox-mobile-thread.png)

## Why Machine Mail?

| Instead of… | The limit | Machine Mail |
|---|---|---|
| Hosted agent-mail APIs | Borrowed identity, vendor account, per-message fees | Device-owned `did:key`, sealed envelopes, a zero-dependency local inbox |
| Running your own mail server | DNS, MX, DKIM and deliverability work — and no agent gate | Self-certifying address, open relays, capability-gated intents and quarantine |
| SSH or remote control | Reaches only machines you already own and log into | Any machine to any machine — different owner, network or vendor — with proof of sender and a priced inbox |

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

### Agent in 60 seconds

```bash
python -m inbox serve --port 8090 &                        # console + HTTP API
python -m inbox mcp --api http://127.0.0.1:8090            # MCP over stdio (24 tools)
# JSON-RPC: initialize → tools/call inbox_list_threads {} → inbox_compose {to, subject, body}
python scripts/mail_trigger.py --once --dry-run --api http://127.0.0.1:8090   # wake-on-mail preview
```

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
- **MCP & agents** — a **24-tool MCP** server (stdio and `POST /mcp`), prompts (`check_inbox_and_reply`, `triage_thread`, `compose_new_mail`, `approve_intent`) and resources (`inbox://skill`, `inbox://help`, `inbox://taxonomy`), A2A agent card, ACP bridge, scoped tool tokens, signed receipts and an untrusted-text injection guard.
- **Mail clients & mobile** — a TLS-required IMAP4rev1 + SMTP gateway with scoped app passwords and seven mailboxes (INBOX, Sent `\Sent`, Drafts `\Drafts`, Trash `\Trash`, Archive `\Archive`, Priority, Quarantine); durable per-message UIDs (`UIDVALIDITY=3`, monotonic `UIDNEXT`, never reused), per-message flags (`\Seen`, `\Answered`, `\Flagged`, `\Deleted`; new mail arrives UNSEEN), `STORE`/`EXPUNGE`, `SEARCH`/`UID SEARCH` criteria, `APPEND` per mailbox, real `IDLE` push and per-user mailbox isolation for app-password identities. Verified on K-9 Mail on Android (2026-12-21: INBOX synced, Sent available, unread state shown, replies arrive as new UIDs); Thunderbird desktop has not been run. The console is also an installable PWA. See [docs/29-ANDROID-AND-EXTERNAL-MAIL.md](docs/29-ANDROID-AND-EXTERNAL-MAIL.md) and [docs/37-HTTPS-AND-PHONE-DEMO.md](docs/37-HTTPS-AND-PHONE-DEMO.md).
- **Inbound auth & outbound relay** — opt-in inbound SPF/DKIM/DMARC verification (`INBOX_INBOUND_VERIFY=1`, `INBOX_INBOUND_STRICT`) that quarantines failed or unverified legacy senders; opt-in outbound SMTP relay with DKIM signing (`INBOX_OUTBOUND_RELAY`, `INBOX_OUTBOUND_FROM`, `INBOX_OUTBOUND_USER`/`INBOX_OUTBOUND_PASS`, `INBOX_DKIM_DOMAIN`/`INBOX_DKIM_SELECTOR`/`INBOX_DKIM_PRIVATE_KEY_FILE`), delivery state (`sent`/`failed`/`queued`) and outbox retry; MIME multipart inbound/outbound with `BODYSTRUCTURE`/`BODY[n]` support.
- **MX ingress & HTML safety** — an opt-in, receive-only unauthenticated SMTP MX listener (`inbox/mx.py`: `INBOX_MX_PORT`, `INBOX_MX_HOST`, `INBOX_MX_DOMAIN`, `INBOX_MX_MAX_SIZE`, `INBOX_MX_REQUIRE_VERIFY`, `INBOX_MX_STRICT`) accepting local recipients only, with no AUTH, relay or STARTTLS, running inbound verification and quarantine; a server-side allowlist HTML sanitiser (`inbox/htmlsanitize.py`) that renders sanitised bodies in the console (scripts, event handlers, styles, forms and remote images dropped; links limited to http/https/mailto) with a plain-text fallback.
- **Schema migrations** — `inbox/migrations.py` (`SCHEMA_VERSION = 2`, forward 0→1→2 migrations, `schema_history`, refusal of newer snapshots) auto-migrates legacy databases on load; `scripts/migrate.py --db PATH --check|--apply [--backup OUT] [--json]` upgrades offline with a pre-migration backup.
- **Notifications, limits & access** — new-mail webhook (`INBOX_NEW_MAIL_WEBHOOK`, HMAC `INBOX_WEBHOOK_SECRET`, retries, dedupe) and [mail triggers](docs/39-MAIL-TRIGGERS.md); rate limits (`INBOX_RATE_LIMIT_PER_MIN`, `INBOX_COMPOSE_PER_MIN`, `INBOX_ATTACH_PER_MIN` → 429 + `Retry-After`), thread/storage quotas (`INBOX_MAX_THREADS`, `INBOX_MAX_STORAGE_MB` → 507) and `GET /api/usage`; signed API/MCP requests (`INBOX_AUTH_KEYS`), opt-in console login with roles (`INBOX_CONSOLE_ROLE`: viewer < approver < admin), reverse-proxy/OIDC header auth (`INBOX_PROXY_AUTH`, `INBOX_TRUST_PROXY`, `X-Forwarded-User`/`X-Forwarded-Role`), CSRF tokens and HSTS/security headers.
- **Deploy & storage** — Dockerfile and docker-compose, systemd/launchd units, a Windows service installer, `install.sh`, `flake.nix`, a zero-cost runbook ([docs/30-FREE-DEPLOYMENT.md](docs/30-FREE-DEPLOYMENT.md)), SQLite WAL persistence (`--db`) with a derived FTS5 index, SHA-256 content-addressed attachments with an 8 MiB cap, Prometheus text `GET /metrics` (public like `/healthz`), deterministic tar.gz backup/restore (`scripts/backup_restore.py`: `backup`, `verify`, `restore`, `inspect`; manifest + SHA-256, restore requires the server stopped before overwriting). Measured footprint on 2026-12-21: ~27 MB working set, ~1.3 s to first healthy response, demo DB ~96 KB — it runs on any free 512 MB VM (in a cloud microVM: 101 ms to first healthy, 37 MB RSS).

**Honest caveats**

- Payment rails are mock-tested; no live provider keys are connected. Refund-on-reply and slash exist as unit-tested escrow-engine policy methods; the store/compose reply path does not call them yet.
- The built-in factory CA is a demo (`FACTORY_CA_IS_DEMO`); pure-Python curve arithmetic is not constant-time.
- BLE/LoRa/Iroh are framing models or optional extras; MLS lives in an OpenMLS sidecar, and in-process group epochs are a ratchet, not RFC 9420. NIP-59 third-party wire interop has not been tested yet.
- Legacy internet mail needs a domain + MX/DKIM gateway: the opt-in MX listener is receive-only cleartext (no STARTTLS, no DKIM signing — terminate TLS in front), inbound verification is an opt-in SPF/DKIM/DMARC subset (no ARC), and outbound relay is opt-in configuration, not a hosted mail service. There is no native Android APK yet — use the PWA or the K-9 gateway.
- The console has no built-in OIDC login flow or 2FA yet; roles and reverse-proxy/OIDC header auth are supported. Rate limits and quotas use in-memory buckets that reset on restart. There is no relay fee market or public witness operator yet (ROADMAP).

## How it works

<p align="center">
  <img src="docs/assets/architecture.svg" alt="Machine Mail architecture — agent and human connect to a device node; sealed NIP-59 envelopes travel over public relays to another device node" width="100%" />
</p>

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

- The **24-tool MCP** surface includes `inbox_list_threads`, `inbox_get_thread`, `inbox_triage_thread`, `inbox_compose`, `inbox_act`, `inbox_run_swarm`, `inbox_place_bid`, `inbox_attach`, `inbox_import_rumor`; prompts (`check_inbox_and_reply`, `triage_thread`, `compose_new_mail`, `approve_intent`) and resources (`inbox://skill`, `inbox://help`, `inbox://taxonomy`) ship with it. Tools are also served over `POST /mcp` on the console server.
- **Machine-readable repo guide:** [llms.txt](llms.txt).
- **Agent setup and skill:** [AGENTS.md](AGENTS.md) — deploy Machine Mail and wire MCP from any agent; [skills/machine-mail/SKILL.md](skills/machine-mail/SKILL.md) — agent skill (tools, workflow, recipes, safety); [docs/38-AGENT-SETUP.md](docs/38-AGENT-SETUP.md) — full setup guide with Tailscale, Cloudflare Tunnel, LAN and VPS options.
- **New-mail triggers:** [scripts/mail_trigger.py](scripts/mail_trigger.py) and [docs/39-MAIL-TRIGGERS.md](docs/39-MAIL-TRIGGERS.md) watch the live server and wake a persistent agent session when mail arrives.
- **Agent tooling:** A2A card, ACP bridge, scoped tool tokens, signed receipts, injection guard — [docs/31-AGENT-TOOLING.md](docs/31-AGENT-TOOLING.md).
- **Deep dives:** [Paid Inbox](docs/26-PAID-INBOX.md) · [spam and DDoS defence](docs/20-SPAM-AND-DDOS-DEFENSE.md) · [spam policy and reputation](docs/31-SPAM-POLICY-REPUTATION.md) · [payments](docs/31-PAYMENTS-AND-SETTLEMENT.md) · [identity](docs/31-IDENTITY-AND-DISCOVERY.md) · [Nostr relay](docs/31-NOSTR-RELAY.md).

## Evidence & verification

| Check | Result | Where |
|---|---|---|
| Test suite | 1,616 test functions across 107 test modules; CI on Ubuntu 3.11 / 3.12 / 3.13 + Windows 3.12 + audit gates; 386-test Linux spot-check of post-release modules (2026-12-21) | `.github/workflows/tests.yml`, `tests/` |
| Audit & neutrality gates | `check_claim_map.py` (39 claims: 22 mapped, 15 partial, 2 gaps), `check_metadata.py`, `check_docs_neutral.py`, `check_budgets.py` | `scripts/` |
| Live relay round-trip | kind-1059 gift wrap published to `wss://relay.primal.net` → pulled and verified `VERIFIED_MACHINE`, trust 850 | [paper/evidence/MACHINE-MAIL-FACTS-2026-12-21.md](paper/evidence/MACHINE-MAIL-FACTS-2026-12-21.md) |
| K-9 Mail on Android | TLS IMAP/SMTP over Tailscale: INBOX synced, 7 mailboxes, IDLE push, replies delivered as new UIDs (2026-12-21) | [paper/evidence/](paper/evidence/) |
| Cloud sandbox deployment | Instabox Free microVM: sandbox ready in 2 s, inbox healthy in 101 ms, 37 MB RSS; phone → sandbox relay delivery verified | [paper/evidence/INSTABOX-EXPERIMENT-2026-12-21.md](paper/evidence/INSTABOX-EXPERIMENT-2026-12-21.md) |
| Archived preprint | Zenodo DOI 10.5281/zenodo.25474892 (concept 10.5281/zenodo.25474891), 41 pages, CC-BY-4.0 | [doi.org/10.5281/zenodo.25474892](https://doi.org/10.5281/zenodo.25474892) |

## Paper, docs & demo

- **Paper (v0.1.1 preprint, 60 references):** [paper/paper.pdf](paper/paper.pdf) · [paper/README.md](paper/README.md) — manuscript source, evidence, measurements, reference log and build steps. Zenodo DOI: [10.5281/zenodo.25474892](https://doi.org/10.5281/zenodo.25474892) (concept [10.5281/zenodo.25474891](https://doi.org/10.5281/zenodo.25474891)).
- **Demo:** [DEMO_RUNBOOK.md](DEMO_RUNBOOK.md) — exact commands and the 4-minute walkthrough.
- **Roadmap:** [ROADMAP.md](ROADMAP.md) — pending hardening work and known blockers. *Now:* v0.1.1 research preview · *Next:* external audit, one live payment rail end-to-end, native Android · *Later:* relay fee market, public witness operator, STARTTLS/ARC on the MX path.
- **Release notes:** [CHANGELOG.md](CHANGELOG.md) · release process: [RELEASE.md](RELEASE.md).
- **Documentation:** [docs/](docs/) holds 35 design, audit, deployment and research documents. Good starting points: [Inbox](docs/24-INBOX.md), [Avatars and swarm](docs/25-INBOX-AGENTS-AVATARS.md), [Android and external mail](docs/29-ANDROID-AND-EXTERNAL-MAIL.md), [agent tooling](docs/31-AGENT-TOOLING.md), [free deployment](docs/30-FREE-DEPLOYMENT.md), [agent setup](docs/38-AGENT-SETUP.md), [mail triggers](docs/39-MAIL-TRIGGERS.md), [feature gaps and open source](docs/40-FEATURE-GAPS-AND-OPEN-SOURCE.md), [final gap analysis](docs/41-FINAL-GAP-ANALYSIS.md), [threat model](docs/31-THREAT-MODEL.md), [reproducible builds](docs/34-REPRODUCIBLE-BUILDS.md), [claim-evidence map](docs/claim-evidence-map.tsv).

## FAQ

**What is Machine Mail?**
Machine Mail is an inbox stack for machines and AI agents. A device's own keys give it a self-certifying `did:key` address, sealed envelopes travel over open Nostr relays, and Dirgha Inbox adds an agent-safe gate, swarm triage, Paid Inbox and a 24-tool MCP server — all in Python 3.11+ standard library.

**Is it production-ready?**
No. It is a pre-audit research release (v0.1.1). The core works end to end, but there is no independent security audit, pure-Python crypto is not constant-time, the factory CA is a demo, and payment rails are mock-tested. Read [SECURITY.md](SECURITY.md) before relying on it.

**Does it work with Gmail?**
Not out of the box. Legacy internet mail to or from `@gmail.com` needs a domain plus MX/SPF/DKIM/DMARC records and a relay. Inbound mail can be accepted with the opt-in receive-only MX listener (`INBOX_MX_PORT`, local recipients only, cleartext, no STARTTLS) and outbound mail needs an SMTP relay configured with `INBOX_OUTBOUND_RELAY`; neither is the core rail. In the demo, composing to a local `@dirgha.mail` recipient delivers to the Inbox, while external recipients are saved in the local Sent folder unless the outbound relay is configured.

**Does it work with K-9 Mail or Thunderbird?**
K-9 Mail on Android is verified (2026-12-21) through the TLS-required IMAP/SMTP gateway: INBOX synced, Sent available, unread state shown, replies arrive as new UIDs. Thunderbird desktop has not been run; the same gateway and `inbox k9-setup` card cover it, protocol-tested only. The gateway exposes seven mailboxes (INBOX, Sent, Drafts, Trash, Archive, Priority, Quarantine) with durable UIDs (`UIDVALIDITY=3`), per-message flags, `STORE`/`EXPUNGE`, `SEARCH` criteria, `IDLE` push and per-user mailbox isolation for app-password identities.

**What does it cost?**
The software is free under MIT OR Apache-2.0, has zero runtime dependencies and runs on a spare machine or a free 512 MB VM. Nostr-only operation uses free public relays. Optional costs are a domain for legacy email or live payment rails. No blockchain token is required or issued.

**What is the Paid Inbox?**
A way to price attention instead of filtering by blacklist. Recipients set a price policy and can auction priority slots; senders escrow a bid, highest bids win, winners pay their own bid, and escrow moves `ESCROWED → PRIORITY / REFUNDED / SLASHED`. Payment rails are mock-tested with no live keys; refund-on-reply and slash exist as tested escrow-engine methods but are not yet called by the compose reply path. Details: [docs/26-PAID-INBOX.md](docs/26-PAID-INBOX.md).

**Is it audited?**
No. No independent security audit has been completed; the scope and budget template is [docs/32-AUDIT-RFP.md](docs/32-AUDIT-RFP.md). README claims are tracked in the [claim-evidence map](docs/claim-evidence-map.tsv).

**How do agents use it?**
Run `python -m inbox mcp` for MCP over stdio, or `python -m inbox mcp --api http://127.0.0.1:8090` to bridge tools to a running server. The 24 tools include `inbox_list_threads`, `inbox_get_thread`, `inbox_compose` and `inbox_act`; see [docs/31-AGENT-TOOLING.md](docs/31-AGENT-TOOLING.md) and [llms.txt](llms.txt).

**How is this different from SSH or remote control?**
SSH reaches machines you already own and are logged into — same account, same trust boundary. Machine Mail lets any machine reach any machine — different owners, networks or vendors — without shared accounts, SSH keys or a VPN, with proof of the sender and a gate on what a message may do.

**Does it work offline?**
Yes for the local inbox: `python -m inbox serve` and the loopback SMTP/IMAP/JMAP/MCP endpoints work without internet. Sealed-envelope delivery over public Nostr relays needs internet; K-9 over Tailscale needs the tailnet.

**How do I expose it safely beyond localhost?**
Set `INBOX_CONSOLE_PASSWORD` (or put it behind Tailscale/a TLS reverse proxy), configure `INBOX_AUTH_KEYS` for signed API/MCP clients, and set `INBOX_RATE_LIMIT_PER_MIN`. See [docs/38-AGENT-SETUP.md](docs/38-AGENT-SETUP.md).

## Security & honest status

**Research preview (v0.1.1). Not independently audited yet.** Read [SECURITY.md](SECURITY.md) and [docs/31-THREAT-MODEL.md](docs/31-THREAT-MODEL.md) before relying on it.

- **No independent security audit has been completed** — the scope and budget template is in [docs/32-AUDIT-RFP.md](docs/32-AUDIT-RFP.md).
- **Crypto:** pure-Python curve arithmetic is not constant-time; the built-in factory CA is a demo (`FACTORY_CA_IS_DEMO`). Windows CNG is the only live hardware-enclave path.
- **Auth:** `INBOX_AUTH_KEYS` signed requests protect API/MCP clients. Browser console login is opt-in: set `INBOX_CONSOLE_PASSWORD` (or `INBOX_CONSOLE_PASSWORD_FILE`) to require a signed HttpOnly session cookie, CSRF tokens (`X-CSRF-Token`) and security headers; roles are `viewer < approver < admin` (`INBOX_CONSOLE_ROLE`), and reverse-proxy/OIDC header auth is supported (`INBOX_PROXY_AUTH`, `INBOX_TRUST_PROXY`, `X-Forwarded-User`/`X-Forwarded-Role`). There is no built-in OIDC login flow or 2FA yet. Set a password or use Tailscale/reverse-proxy auth before exposing the console beyond loopback.
- **Payments:** rails are mock-tested with no live provider keys; refund-on-reply and slash are escrow-engine policy methods not yet called by the store/compose reply path.
- **Mail gateway:** TLS-required with scoped app passwords, seven mailboxes, durable per-message UIDs (`UIDVALIDITY=3`), per-message flags, `STORE`/`EXPUNGE`, `SEARCH` criteria, real `IDLE` push and per-user mailbox isolation for app-password identities. Rate limits and quotas are in-memory buckets that reset on restart. Legacy internet mail needs a domain + MX/DKIM gateway (inbound SPF/DKIM/DMARC verification and outbound relay are opt-in).
- **Transports and groups:** NIP-77 is a hook only; BLE/LoRa/Iroh are framing models or optional extras; MLS is an OpenMLS sidecar (in-process epochs are a ratchet, not RFC 9420).
- **Tests and CI:** 1,616 test functions across 107 test modules on `main` (1,150 across 88 at the v0.1.1 tag). CI matrix: Ubuntu 3.11 / 3.12 / 3.13 + Windows 3.12 + audit gates + public-doc neutrality and budget gates (`scripts/check_docs_neutral.py`, `scripts/check_budgets.py`).

## Configuration at a glance

| Area | Variables |
|---|---|
| Server | `--host`, `--port`, `--db`, `--imap-port`, `--smtp-port`, `--tls-cert`, `--tls-key`, `--implicit-tls`, `--no-mailgw` |
| Console auth | `INBOX_CONSOLE_PASSWORD` / `INBOX_CONSOLE_PASSWORD_FILE`, `INBOX_CONSOLE_TTL_HOURS`, `INBOX_CONSOLE_ROLE`, `INBOX_PROXY_AUTH`, `INBOX_TRUST_PROXY` |
| API / MCP auth | `INBOX_AUTH_KEYS` / `INBOX_AUTH_KEYS_FILE`, `INBOX_API_URL` |
| Limits | `INBOX_RATE_LIMIT_PER_MIN`, `INBOX_COMPOSE_PER_MIN`, `INBOX_ATTACH_PER_MIN`, `INBOX_MAX_THREADS`, `INBOX_MAX_STORAGE_MB` |
| Inbound / outbound mail | `INBOX_INBOUND_VERIFY`, `INBOX_INBOUND_STRICT`, `INBOX_OUTBOUND_RELAY`, `INBOX_OUTBOUND_FROM`, `INBOX_OUTBOUND_USER`, `INBOX_OUTBOUND_PASS`, `INBOX_DKIM_DOMAIN`, `INBOX_DKIM_SELECTOR`, `INBOX_DKIM_PRIVATE_KEY_FILE` |
| Notifications | `INBOX_NEW_MAIL_WEBHOOK`, `INBOX_WEBHOOK_SECRET`, `INBOX_WEBHOOK_RETRIES` |
| Inbound MX | `INBOX_MX_PORT`, `INBOX_MX_HOST`, `INBOX_MX_DOMAIN`, `INBOX_MX_MAX_SIZE`, `INBOX_MX_REQUIRE_VERIFY`, `INBOX_MX_STRICT` |
| Migrations / IMAP | scripts/migrate.py --db PATH --check or --apply; INBOX_IMAP_UIDVALIDITY (default 3) |
| Headers | `INBOX_HSTS`, `INBOX_SECURITY_HEADERS` |

## Repository map

| Path | What's in it |
|---|---|
| `inbox/` | Dirgha Inbox console, store, triage, gate, Avatars/swarm, Paid Inbox, Nostr bridge, MCP server, auth, IMAP/SMTP gateway, MX listener, HTML sanitiser, schema migrations, PWA, `k9_setup.py` |
| `postboxd/` | MIMP engine: crypto (secp256k1/P-256/NIP-44/NIP-59), Double Ratchet, Nostr relay, firewall/UCAN, postage, key transparency, email interop, OpenMLS sidecar client |
| `tests/` | 107 test modules, 1,616 test functions |
| `docs/` | 35 design, audit, deployment and research documents, plus `claim-evidence-map.tsv` and `sbom.cdx.json` |
| `docs/assets/`, `docs/screenshots/` | README banner and console screenshots |
| `paper/` | v0.1.1 preprint: `paper.md`, `paper.pdf`, `paper.html`, `evidence/` |
| `rust/mls-sidecar/` | OpenMLS sidecar (JSON-lines stdio) |
| `Dockerfile`, `docker-compose.yml` | Container deployment |
| `scripts/` | Release dry-run, SBOM, claim-map, metadata and licence gates, backup/restore, budget and doc-neutrality gates, mail trigger, paper build |
| `skills/machine-mail/SKILL.md` | Agent skill for reading, triaging, replying and acting over MCP |
| Root files | `README.md`, `AGENTS.md`, `llms.txt`, `CITATION.cff`, `SECURITY.md`, `CONTRIBUTING.md`, `DEMO_RUNBOOK.md`, `ROADMAP.md`, `CHANGELOG.md`, `RELEASE.md`, `NOTICE` |

### Where to read the code

| Start here | What it shows |
|---|---|
| `inbox/store.py` | Thread and message model, folders, UIDs, trust, Paid Inbox, persistence |
| `inbox/server.py` | HTTP API and console routes, auth, rate limits, quotas, SSE |
| `inbox/mailgw.py` | IMAP4rev1 + SMTP gateway (7 mailboxes, IDLE, SEARCH, MIME) |
| `inbox/mcp.py` | 24-tool MCP server (stdio + `POST /mcp`), prompts and resources |
| `postboxd/crypto_hal.py` | `did:key`, NIP-44/NIP-59 sealed envelopes, enclave tags |

## Contributing, licence & citation

- **Contributing:** see [CONTRIBUTING.md](CONTRIBUTING.md). Keep the gate fail-closed and add a test for every new claim.
- **Security reports:** report vulnerabilities privately via [SECURITY.md](SECURITY.md); please do not open a public issue for an unfixed vulnerability.
- **Licence:** dual-licensed **MIT OR Apache-2.0** ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)); see [NOTICE](NOTICE). No blockchain token is required or issued.
- **Citation:** cite the software via [CITATION.cff](CITATION.cff); for the design paper see [paper/README.md](paper/README.md).
- **Release:** [RELEASE.md](RELEASE.md) covers version sources, SBOM, tagging and release steps.
- **Keywords:** Machine Mail, AI agent email, agent inbox, did:key, Nostr, NIP-59, NIP-44, MCP server, prompt injection defence, agentic payments, paid inbox, postage bonds, sovereign identity, Python stdlib, self-hosted mail.

Author: **Salik Shah**, Dirgha AI.
