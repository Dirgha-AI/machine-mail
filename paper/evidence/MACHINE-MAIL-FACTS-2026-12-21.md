# Machine Mail — verified fact sheet (v0.1.1, 2026-12-21)

Evidence sheet for the preprint `paper/paper.md`. Every entry was checked against the
repository at `github.com/Dirgha-AI/machine-mail` (HEAD `7f0e2bd`, tag `v0.1.1`) or a named
project record on 2026-12-21. Nothing here is a security claim; see `SECURITY.md`.

## 1. Product, repository and release

| Fact | Value | Source |
|---|---|---|
| Product name | Machine Mail (a Dirgha project); console: Dirgha Inbox; engine: `postboxd`; protocol: MIMP (Machine Identity Mail Protocol) | `README.md`, `CHANGELOG.md` |
| Repository | `Dirgha-AI/machine-mail` (public) | `README.md`; `docs/32-AUDIT-RFP.md` |
| Tags | `v0.1.0` = `292dcc78dd4c474e286642b616487fae9a573751` (2026-12-21 00:23:04 +0530); `v0.1.1` = `7f0e2bd5e53ed3ad67999f04d48fff1bee80176d` (2026-12-21 02:37:45 +0530) | `git rev-parse`, `git log` |
| Package | `postboxd` 0.1.1, Python >= 3.11, zero runtime dependencies | `pyproject.toml` |
| Licence | MIT OR Apache-2.0 | `pyproject.toml`, `LICENSE-MIT`, `LICENSE-APACHE` |
| Demo organisation | `dirgha.mail`; identities `laptop@dirgha.mail`, `phone@dirgha.mail`, `linux@dirgha.mail` | `CHANGELOG.md` v0.1.1, `DEMO_RUNBOOK.md` |
| Demo threads | `th-001` to `th-006` (health audit, CNC-01 spindle warm-up, invoice #8841, telemetry digest / prompt injection, Drone-04 telemetry, supplier quote) | `inbox/demo.py`, 2026-12-20 rehearsal report |
| Status label | Pre-audit research release; no independent audit | `SECURITY.md`, `docs/32-AUDIT-RFP.md` |

## 2. v0.1.1 changes (2026-12-21)

- K-9 Mail on Android (Samsung) verified end-to-end over Tailscale: self-signed P-256
  certificate trusted as Android user CA; INBOX synced; `Sent` advertised via `\Sent`;
  mailbox-scoped `SELECT`/`STATUS`/`FETCH`/`SEARCH`/`STORE`; `APPEND Sent` without an
  INBOX duplicate; replies appear as new UIDs (`docs/29`, `CHANGELOG.md`).
- Per-message IMAP UIDs (chronological); `UIDVALIDITY=2`.
- SMTP `DATA` parsed as RFC 5322: decoded `From`/`To` addr-spec, RFC 2047 subject,
  quoted-printable/base64 UTF-8 body including emoji, HTML stripped.
- Console thread-view redesign; compose to local `@dirgha.mail` -> INBOX, external ->
  Sent; identical resubmits within 10 s deduplicated (`inbox/store.py`, `deduped: true`);
  Send button lock.
- MCP: `inbox_compose` added (24 tools total, verified with `len(TOOLS)`); HTTP bridge
  `python -m inbox mcp --api http://127.0.0.1:8090` (or `INBOX_API_URL`) via
  `RemoteInboxStore`; `--db` local SQLite mode; live opencode rehearsal 13 s.
- QR onboarding encoder extended to versions 1-12, up to 367 bytes (`postboxd/qr_onboarding.py`).
- Phosphor Icons (MIT) inline in `inbox/ui.py`; DakYak PWA icons (192, 512, maskable)
  base64-embedded in `inbox/pwa.py`; service-worker cache `inbox-shell-v3` at the v0.1.1 tag (`inbox-shell-v4` on post-release `main`).
- Tests: at the v0.1.1 tag, 1,150 test functions across 88 test modules; on post-release `main` (waves R1–R6, 2026-12-21), 1,616 test functions across 107 test modules (AST count).

## 3. Counts verified on disk (2026-12-21)

| Item | Value | How |
|---|---|---|
| Test modules | `main`: 107 (`tests/test_*.py`); v0.1.1 tag: 88 | file count |
| Test functions | `main`: 1,616; v0.1.1 tag: 1,150 | Python AST (`def test_*` at module or class level) |
| Modules importing `inbox` | `main`: 50 modules, 807 test functions; tag: 34 modules, 388 functions | import scan + AST |
| MCP tools | 24 (+ 4 prompts, 3 resources on `main`) | `len(inbox.mcp.TOOLS)` |
| `postboxd/` Python files | 54 | directory listing |
| `inbox/` Python files | 30 on `main` (22 at the v0.1.1 tag) | directory listing |
| Post-release Linux spot-check | 22 affected modules, 386 tests, 0 failures (Python 3.12, 2026-12-21) | test harness record for this revision |
| Claim-evidence map | 39 claims: 22 mapped, 15 partial, 2 gap | `docs/claim-evidence-map.tsv` |
| CI matrix | Ubuntu 3.11, 3.12, 3.13; Windows 3.12; audit gates on Ubuntu + Windows 3.12 | `.github/workflows/tests.yml` |
| CI last reported green | `main` at commit `dcef8eb` | `README.md` (project record; not re-run here) |
| Recorded v0.1.1 local run | 1,117 passed, 29 skipped; 2 wheel/package tests passed in build venv | project record (not re-run for the paper; the 4-test difference from 1,150 is unexplained in the record) |

## 4. Fresh measurements (2026-12-21, Machine A)

See `MEASUREMENTS-2026-12-21.md` and `measurements.json` for the full log.

| Quantity | Value |
|---|---|
| Loopback SMTP send-to-inbox round trip (n = 10) | median 216.4 ms; min 199.5; max 232.2; mean 215.9; 11/11 delivered |
| Mesh + two nodes init/enroll | 212.5 ms |
| Console start to first healthy `/healthz` | 1.274 s |
| Working set | 26.76 MB (peak 26.79 MB) |
| `GET /` | 57,201 bytes in 3.5 ms; 6 demo threads |
| PWA assets | manifest 716 B; `sw.js` 2,099 B; icons 10,934 / 32,746 / 29,860 B |
| Demo DB after shutdown | 98,696 B (4,096 DB + 61,832 WAL + 32,768 SHM), about 96.4 KiB |

## 5. Dated project observations (not re-measured for the paper)

| Date | Observation | Source |
|---|---|---|
| 2026-12-19 | 6 of 22 public Nostr relays answered from Machine A's network (27%): relay.primal.net, relay.ditto.pub, relay.nostrcheck.me, relay.snort.social, relay.nostr.place, relay.nostr.info | v0.5 draft / project record |
| 2026-12-19 | Earlier loopback SMTP median 538.9 ms (n = 20, min 455.8, max 737.8), node init + enroll 81 ms, Inbox working set ~25 MB, 460 tests (133 Inbox) | v0.5 draft / project record |
| 2026-12-20 | Live public-relay round trip via `wss://relay.primal.net`: publish 9.72 s (`PUBLISHED 1 0`); pull #1 (4 s later) 7.35 s `imported: 0`; pull #2 (4 s later) 4.45 s `imported: 1`, `th-imp-001`; about 25.5 s publish to imported; `trust: VERIFIED_MACHINE`, `trust_score: 850`; subject `mail.compose.v1`, triage `QUARANTINED` / reject by design | 2026-12-20 rehearsal report (project record) |
| 2026-12-20 | Rehearsal: server start to first `/healthz` 10.054 s under parallel load; second console 39.19 s; `k9-setup --self-check` 12.29 s (IMAP 1143, SMTP 14670; 1025 skipped errno 10013); MCP `tools/list` 2.20 s (23 tools before `inbox_compose`); phone offline | same |
| 2026-12-21 | K-9 Mail on Android verified over Tailscale (INBOX, `Sent` via `\Sent`, replies as new UIDs) | `docs/29` |
| 2026-12-21 | Live agent rehearsal (opencode, auto-selecting model router): 13 s, exit 0, first attempt; 5 tool calls; `/api/state` 23 -> 24 threads; reply `th-c011-r2`; new thread `th-c018` "Agent check-in"; IMAP as `phone@dirgha.mail` EXISTS 2 -> 3, UIDs `["1","2"]` -> `["1","2","3"]`; 53-test subset OK | 2026-12-21 agent rehearsal report (project record) |

## 6. Limits carried into the paper (all stated in Section 6.3)

Pre-audit (no independent audit, RFP template not sent, no quotes as of 2026-12-19);
`FACTORY_CA_IS_DEMO` (CLI refuses demo CA unless `--dev` or `MIMP_DEV_DEMO_CA=1`);
pure-Python curve math not constant-time; group ratchet is not RFC 9420 MLS (OpenMLS is a
manual sidecar); gateway is a LAN/tailnet surface with TLS + scoped app passwords but only
INBOX and Sent, positional UIDs, no persisted flags, no real push IDLE, no per-user
mailbox isolation; Thunderbird desktop not run; no native Android APK; PWA needs a secure
context and has no background push; `INBOX_AUTH_KEYS` protects API/MCP clients only, not
the browser console, and SSE + webhook paths are exempt; payment rails mock-tested
(ledger, Cashu, Abundance tUSD8 escrow + optional LND HODL path, Stripe/Razorpay/Lemon
Squeezy/Paddle webhooks, x402); `refund_on_reply` and slash are escrow-engine policy
methods not called by the store/compose reply path; legacy internet mail needs a domain +
MX/SPF/DKIM/DMARC gateway; BLE/LoRa/Iroh are framing models or injectable adapters;
NIP-59 third-party interop not tested; NIP-77 hook only; key transparency is local with no
public witness; SQLite not encrypted as a whole (`MIMP_STATE_KEY` seals node secrets only);
sdist not byte-identical; artifacts unsigned; no automated secret scanner in CI.
