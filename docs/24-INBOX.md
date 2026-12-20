# Inbox — the agent mail console for machines

**Part of this repo** (`inbox/`), built on Machine Mail (`postboxd` / MIMP).

## What it is

A web console where a human (or an operator team) reviews machine and AI-agent
mail safely. Every thread shows:

- the sender's trust verdict (VERIFIED_MACHINE / CLASS_ONLY / UNVERIFIED_LEGACY / QUARANTINED) and TrustGrid score,
- the sender's `did:key`,
- the untrusted display text in a **quarantined plane** (it can never trigger an action),
- the **capability-gated typed intent** with Approve / Reject / Slash controls,
- a deterministic triage verdict with flags and rationale.

## Run it

```powershell
py -m inbox serve --port 8090
# open http://127.0.0.1:8090/
```

Zero dependencies. Demo data lives in `inbox/demo.py` (six realistic threads:
server health, CNC spindle command, fake invoice, prompt injection, drone
telemetry, supplier quote).

## The gate

`approve` is refused (HTTP 403) unless the sender is VERIFIED_MACHINE, the
message is not quarantined, and the capability covers the typed command.
Rejecting or approving refunds a locked postage bond; Slash forfeits it to the
treasury. These rules live in `inbox/store.py` and are covered by
`tests/test_inbox.py`.

## Architecture

```
postboxd (engine)  --MIMP envelopes-->  inbox/bridge.py  -->  inbox/store.py
                                                                  |
                                       inbox/triage.py  <---------+
                                                                  |
                                       inbox/server.py  -->  inbox/ui.py (web)
```

## Wave A features (persistence, attachments, live updates, bulk actions)

- **SQLite persistence** (`inbox/persistence.py`): `python -m inbox serve --db inbox.db` keeps threads, events, paid-inbox policies/bids/ledger and avatar memory across restarts (WAL, one snapshot transaction per mutation). Attachments live in the `blobs` table.
- **Attachments** (`inbox/attachments.py`): content-addressed by SHA-256, 8 MiB cap, filenames sanitised, served with `nosniff` + `Content-Disposition`; `POST /api/attach`, `GET /api/attach/<hash>`, MCP `inbox_attach` / `inbox_get_attachment`, file picker in Compose and links in the reading pane.
- **Live updates**: `GET /api/events` is a Server-Sent Events stream; every mutation notifies subscribers and the UI refreshes via `EventSource` (append `?noevents=1` to disable, e.g. for headless screenshots).
- **Bulk actions**: row checkboxes + select-all + a bulk bar; `POST /api/bulk` and MCP `inbox_bulk_action` support approve / reject / slash / refund / archive / unarchive / trash / restore / star / unstar with per-thread results (the gate still applies per thread).

## Hardening closes (post-v0.4.0)

- **Replay-safe settlement**: fiat/x402 `mark_paid`/`mark_settled` are idempotent (a replayed provider webhook never re-holds or resets a settled bid); ledger-settled rails share one ledger so `earnings`/`withdraw` see every capture; fixed-price fiat/x402 bids auto-capture on settlement (`POST /api/x402/settle`).
- **HTTP rate limit**: per-IP token bucket on every GET/POST (429 on flood; generous defaults 50/s burst 200).
- **Full thread view**: every message in a conversation is rendered (earlier messages read-only, latest keeps the gate actions).
- **Search operators**: `from:`, `label:`, `is:quarantined|priority|starred|archived|unread`, `has:attachment`.
- **Ops surface**: `GET /healthz`, `GET /api/metrics`.
- **MCP over HTTP**: `POST /mcp` (JSON-RPC request/response; 202 for notifications) alongside the stdio server — 23 tools.
- **MIMP import**: `POST /api/import` and MCP `inbox_import_rumor` bring a postboxd NIP-59 rumor into Inbox as a thread.
- **Gateway hardening**: STARTTLS/implicit TLS, app-password auth (scoped, expiring, revocable, hashed at rest) with failure lockout; 60 s idle timeout on IMAP/SMTP handlers; garbage/oversized lines do not break the session.
- **Demo URLs**: `?thread=th-004`, `?folder=quarantined` (any folder name), `?noevents=1`.
- **Fuzz tests**: deterministic random inputs against attachment base64, webhook signatures, triage, bulk/search.

## Demo script (4 minutes)

1. Open the console — six threads, stats row (verified, quarantined, sats refunded/slashed).
2. Click **CNC-01 spindle warm-up** — verified machine, high-risk command; Approve is allowed.
3. Click **Invoice #8841** — legacy sender with a typed intent; Approve is disabled and blocked by the gate.
4. Click **telemetry digest** — prompt-injection prose; quarantined; Slash forfeits the bond.
5. Click **Drone-04 battery telemetry** — programmatic, auto-filed.
6. Mention Fireworks Nexus: how the agent console was built with Nexus Auto routing
   (coding agent), and where an LLM hook fits for summaries (never for the gate).
