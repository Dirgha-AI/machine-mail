# Measurements log — 2026-12-21

Single-host measurements taken for the Machine Mail v0.1.1 preprint on Machine A:

- Windows 10 Pro (build 19045), 8 GB RAM, no GPU
- CPython 3.12.6 (`C:\Users\ABC\AppData\Roaming\uv\python\cpython-3.12.6-windows-x86_64-none\python.exe`)
- Repository `D:\Projects\Public\machine-mail` at HEAD `7f0e2bd` (tag `v0.1.1`)
- `PYTHONDONTWRITEBYTECODE=1`; database, certificates and temporary files written to a
  temporary directory outside the repository; no repository files were modified by the
  measurements.

The owner instructed that no heavy processes be run on this laptop for the paper (no full
test suite, no long-running servers, no heavy renders, no large downloads). The
measurements below are therefore small and bounded: an in-process SMTP probe of 10 sends,
one short console start terminated immediately after sampling, and static AST/import
counts. The full test suite was **not** re-run; test counts come from static counting plus
the recorded CI/local project records, and this is stated in the paper (Section 5.4).

## Raw output

`measurements.json` (copied verbatim from the run) and the script that produced it,
`measure.py`. Re-run from the repository root with:

```powershell
python paper/evidence/measure.py
```

## 1. Static counts

| Quantity | Value |
|---|---|
| Test modules (`tests/test_*.py`) | 88 |
| Test functions (AST: `def test_*` at module or class level) | 1,150 |
| Test modules importing `inbox` | 34 |
| Test functions in those modules | 388 |
| MCP tools (`len(inbox.mcp.TOOLS)`) | 24 |
| `pyproject.toml` version | 0.1.1 |

MCP tool names (24): `inbox_list_threads`, `inbox_get_thread`, `inbox_triage_thread`,
`inbox_act`, `inbox_search`, `inbox_stats`, `inbox_taxonomy`, `inbox_list_avatars`,
`inbox_assign_avatar`, `inbox_run_swarm`, `inbox_get_price_policy`,
`inbox_set_price_policy`, `inbox_place_bid`, `inbox_close_auction`, `inbox_list_bids`,
`inbox_attach`, `inbox_get_attachment`, `inbox_bulk_action`, `inbox_earnings`,
`inbox_withdraw`, `inbox_set_avatar_budget`, `inbox_avatar_spend`, `inbox_import_rumor`,
`inbox_compose`.

## 2. Loopback SMTP latency

Method: `ServerlessOrgMesh(org_domain="dirgha.mail")` with two nodes (`laptop@dirgha.mail`
as sender, `linux@dirgha.mail` as receiver), a real `LoopbackSMTPServer` on `127.0.0.1`
port 0, one warm-up send followed by 10 measured sends of a minimal `EmailMessage`
(`X-MIMP-Intent: server.health.ping`). Each sample times `smtplib.SMTP(...)` open through
completion of `send_message`.

| Statistic | Value (ms) |
|---|---|
| n | 10 |
| median | 216.4 |
| min | 199.5 |
| max | 232.2 |
| mean | 215.9 |
| samples | 211.1, 217.2, 203.6, 202.6, 230.3, 215.6, 199.5, 232.2, 221.1, 226.0 |
| delivered to receiver inbox | 11 of 11 (warm-up + 10) |
| mesh + two-node init/enroll | 212.5 ms |

Comparison with the earlier observation on the same host (v0.5 draft, 2026-12-19, same
shape, n = 20): median 538.9 ms (min 455.8, max 737.8), node init + enroll 81 ms. The two
medians differ by a factor of about 2.5; the paper reports both as dated single-host
observations and does not attribute the difference to a code change.

## 3. Console footprint and startup

Method: one `python -m inbox serve --port <free> --db <temp>\inbox.db --no-mailgw`
subprocess from the repository root; polled `/healthz` every 50 ms until the first HTTP
200; then `GET /`, `GET /api/state`, PWA assets; working set read with
`K32GetProcessMemoryInfo`; process terminated; DB, WAL and SHM file sizes recorded.

| Quantity | Value |
|---|---|
| start to first healthy `/healthz` | 1.274 s |
| `/healthz` body | `{"ok": true, "org": "dirgha.mail", "threads": 6, "uptime_s": 0}` |
| working set | 26.76 MB (peak 26.79 MB) |
| `GET /` | 57,201 bytes, 3.5 ms |
| `/api/state` | 6 threads, org `dirgha.mail` |
| `/manifest.webmanifest` | 716 bytes, HTTP 200 |
| `/sw.js` | 2,099 bytes, HTTP 200 |
| `/icon-192.png` / `/icon-512.png` / `/icon-512-maskable.png` | 10,934 / 32,746 / 29,860 bytes, HTTP 200 |
| SQLite after shutdown | 4,096 B (db) + 61,832 B (wal) + 32,768 B (shm) = 98,696 B (about 96.4 KiB) |

Load sensitivity: the 2026-12-20 rehearsal report recorded 10.054 s from process start to
the first healthy response on the same laptop while other worker processes were running
(and 39.19 s for a second console); the README quotes roughly 3 s. The 1.274 s value is a
single observation on a quiet host and is a lower bound, not a typical value.

## 4. Dated project observations reused in the paper (not re-measured here)

From `D:\Programs\Capy\workspace\DEMO-REHEARSAL-REPORT.md` (2026-12-20 23:48-23:56 local):

- Live relay round trip via `wss://relay.primal.net`: publish 9.72 s (`PUBLISHED 1 0`);
  pull #1 (4 s after publish) 7.35 s, `imported: 0`, `queried: 0`; pull #2 (4 s later)
  4.45 s, `imported: 1`, `thread_ids: ["th-imp-001"]`; about 25.5 s publish to imported.
  Imported thread from `cnc-01@acme.mimp`, `trust: VERIFIED_MACHINE`, `trust_score: 850`,
  subject `mail.compose.v1`, triage `QUARANTINED` / `suggested_action: reject`.
- `k9-setup --self-check`: exit 0 in 12.29 s; IMAP 1143, SMTP 14670 (1025 skipped,
  errno 10013); both TLS handshakes and logins accepted.
- MCP `initialize` + `tools/list`: 2.20 s; 23 tools at that time (before `inbox_compose`).
- Phone was offline at check time; PWA install on the physical phone was not run.

From `D:\Programs\Capy\workspace\AGENT-DEMO-REHEARSAL.md` (2026-12-21):

- opencode (`nexus-fireworks/auto`) with project-level MCP config running
  `python -m inbox mcp --api http://127.0.0.1:8090`: 13 s wall clock, exit 0, first
  attempt. Tools: `inbox_list_threads`, `inbox_get_thread` (`th-c011`), `inbox_compose`
  (reply, appended as `th-c011-r2`), `inbox_compose` (new thread `th-c018`, "Agent
  check-in"), two `inbox_get_thread` verification calls. Server state 23 -> 24 threads.
  IMAP as `phone@dirgha.mail`: before EXISTS 2, UIDs `["1","2"]`; after EXISTS 3, UIDs
  `["1","2","3"]` (UID 3 = "Agent check-in"). A reply to `th-c011` did not appear over
  IMAP because that thread was already trashed (IMAP lists non-deleted threads only).
  Supporting test subset: 53 tests OK.

From the v0.5 draft (2026-12-19, project record): 6 of 22 public Nostr relays answered
(relay.primal.net, relay.ditto.pub, relay.nostrcheck.me, relay.snort.social,
relay.nostr.place, relay.nostr.info).

## 5. Not measured

Full test-suite re-run; WAN or multi-relay latency; radio throughput or energy; soak
tests; memory under sustained load; live payment-rail settlement; external internet mail
delivery; Thunderbird desktop against the gateway; physical-phone PWA install; multi-user
gateway concurrency; head-to-head comparisons with other systems.
