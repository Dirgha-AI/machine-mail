# DEMO RUNBOOK — Machine Mail / Dirgha Inbox

One page, exact commands, for a 4-minute walkthrough and for checking the phone.
Run everything from the repository root. The examples use `py` (the Python
launcher on Windows); substitute `python3` on Linux or macOS (Python 3.11+).

---

## 1. Reset to a clean demo state

```powershell
Remove-Item inbox.db, inbox.db-wal, inbox.db-shm -ErrorAction SilentlyContinue
Remove-Item nostr-demo.db, nostr-demo.db-wal, nostr-demo.db-shm -ErrorAction SilentlyContinue
```

The six demo threads (`th-001` … `th-006`) seed automatically when the database is
empty.

---

## 2. Run the server (Terminal 1 — the main walkthrough)

```powershell
py -m inbox serve --port 8090 --db inbox.db --no-mailgw
# console: http://127.0.0.1:8090/
# health:  http://127.0.0.1:8090/healthz
# optional login: set INBOX_CONSOLE_PASSWORD=change-me before `serve`
#   (or INBOX_CONSOLE_PASSWORD_FILE=<path>); INBOX_CONSOLE_TTL_HOURS defaults to 12
```

Demo URLs: `?thread=th-002` (CNC approve), `?thread=th-003` (blocked legacy invoice),
`?thread=th-004` (prompt injection + Slash bond), `?folder=quarantined`.
`GET /metrics` exposes Prometheus text (public like `/healthz`);
`GET /api/search?q=spindle&limit=20` returns ranked `results` plus legacy `threads`.

---

## 3. K-9 Mail / Thunderbird over the TLS gateway

```powershell
py -m inbox k9-setup --user laptop@dirgha.mail --self-check
```

It creates a scoped app password for the demo mailbox `laptop@dirgha.mail` (the
same identity the demo threads are addressed to; the tool default is
`phone@dirgha.mail`), a throwaway self-signed TLS certificate, probes
IMAP/SMTP ports (falls back if a port is blocked — e.g. Windows port 1025 in a
Hyper-V excluded range), prints the **K-9 Mail manual setup card**, and prints the
matching `serve` command. Copy the printed `serve` line into a terminal (it uses
`--tls-cert`, `--tls-key`, `--host 0.0.0.0`, `--db inbox-k9-demo.db` and the probed
ports).

Manual settings for the phone (what the card prints):

| Field | Value |
|---|---|
| IMAP server | `<host LAN or tailnet IP>` · port from the card (e.g. `1143`) |
| IMAP security | TLS/SSL — accept the self-signed certificate warning on first connect |
| SMTP server | `<host LAN or tailnet IP>` · port from the card (e.g. `14670`; candidates 1025, 14670, 15870) |
| SMTP security | TLS/SSL — accept the self-signed certificate warning |
| Username | `laptop@dirgha.mail` (the `--user` value) |
| Password | the app password printed by `k9-setup` (printed on the card; reused on re-runs via the throwaway secret sidecar) |

Always start the server with the exact `serve` line `k9-setup` prints — it
includes `--implicit-tls` and the probed ports (on Windows, SMTP 1025 can be
blocked and falls back to 14670). Note the printed line starts with `python`;
replace that with `py` on Windows.

The gateway exposes **seven mailboxes** in `LIST`: `INBOX`, `Sent` (`\Sent`),
`Drafts` (`\Drafts`), `Trash` (`\Trash`), `Archive` (`\Archive`), `Priority` and
`Quarantine`. Every message is its own durable UID (`UIDVALIDITY=3`, monotonic
`UIDNEXT`, UIDs never reused); new mail arrives UNSEEN and non-PEEK reads set
`\Seen`. `STORE` persists `\Seen`/`\Answered`/`\Flagged`/`\Deleted`, `EXPUNGE`
removes `\Deleted`, `SEARCH`/`UID SEARCH` evaluate criteria, and `IDLE` pushes
`* n EXISTS` when mail arrives. Replies submitted over SMTP to the local
mailbox appear in INBOX as new UIDs; K-9 shows the Sent folder and unread
state. Bind `--host 0.0.0.0` only on a trusted home LAN or tailnet, and set
`INBOX_CONSOLE_PASSWORD` if the console on that interface should require login.

---

## 4. Live Nostr round-trip (Terminal 2)

Set throwaway keys once so hex never appears on screen:

```powershell
$env:SEND_PRIV = py -c "import secrets; print(secrets.token_hex(32))"
$env:RECV_PRIV = py -c "import secrets; print(secrets.token_hex(32))"
```

**Publish** (thread `th-002` from sender `cnc-01@dirgha.mail` to `wss://relay.primal.net`):

```powershell
py -c "import os; from inbox.store import InboxStore; from inbox.nostr_sync import NostrInboxBridge; from postboxd.crypto_hal import HardwareEnclaveHAL; s=HardwareEnclaveHAL(handle='cnc-01', org_domain='dirgha.mail', _nostr_priv=os.environ['SEND_PRIV']); r=HardwareEnclaveHAL(handle='inbox', org_domain='dirgha.mail', _nostr_priv=os.environ['RECV_PRIV']); out=NostrInboxBridge(InboxStore(), s, ['wss://relay.primal.net']).publish_thread('th-002', r.nostr_pub_hex, r.address); print(out['status'], out['published'], out['failed'], out['wrap_id'])"
```

Expected: `PUBLISHED 1 0 <wrap_id>`. Wait **8–10 s** (public relay propagation varies;
if the first pull returns `imported: 0`, run the pull again after a few seconds), then
**pull** with the receiver identity into a separate DB (the running server does not
reload another process's SQLite writes):

```powershell
py -m inbox nostr-sync --relays wss://relay.primal.net --priv-hex $env:RECV_PRIV --once --db nostr-demo.db
```

Expected JSON: `"status": "PULL_COMPLETE"`, `"imported": 1`, relay entry lists
`"thread_ids": ["th-imp-001"]`. The imported thread's subject shows the intent id
(`mail.compose.v1`) and its triage may read quarantine/reject by design — the
point is the `VERIFIED_MACHINE` badge and trust 850.

**Show it in a second console** (Terminal 3):

```powershell
py -m inbox serve --port 8091 --db nostr-demo.db --no-mailgw
# open http://127.0.0.1:8091/?thread=th-imp-001
```

Fallback relay if `relay.primal.net` is slow: `wss://relay.ditto.pub`.

---

## 5. MCP (agents use the same inbox)

```powershell
# Bridge the MCP tools to the live console/API on :8090 (same inbox the UI shows)
py -m inbox mcp --api http://127.0.0.1:8090
# (env INBOX_API_URL works too when --api is omitted)

# Standalone in-memory demo store (no server needed, changes are NOT visible in the console)
py -m inbox mcp
```

With `--api`, reads and writes (`inbox_list_threads`, `inbox_get_thread`,
`inbox_compose` new mail/reply, `inbox_act`, etc.) go through the running
server's `/api/*` endpoints, so an agent's reply appears in the live console and
on the phone. Without `--api` the MCP server keeps its own in-memory demo store.

The server speaks JSON-RPC over stdio: send `initialize`, then
`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}` — expect **24**
`inbox_*` tools.

---

## 6. Phone setup (HTTPS for the PWA)

**Recommended — Tailscale (private tailnet):**

```powershell
tailscale serve --bg 8090
tailscale serve status
```

Open `https://<machine-name>.<tailnet-name>.ts.net` on the phone → Chrome menu →
**Add to Home Screen**. Stop with `tailscale serve reset`. Full steps:
`docs/37-HTTPS-AND-PHONE-DEMO.md`.

**Not recommended for real data — Cloudflare quick tunnel:**

`cloudflared` is not installed by default. If you install it,
`cloudflared tunnel --url http://localhost:8090` gives a public HTTPS URL with no
account, but while it runs anyone with the URL can open the console unless you
started `serve` with `INBOX_CONSOLE_PASSWORD` (or `INBOX_CONSOLE_PASSWORD_FILE`)
set. `INBOX_AUTH_KEYS` protects signed API/MCP clients, not the browser UI
unless console login is enabled. SSE live updates do not stream over quick
tunnels (use `?noevents=1`). Use a throwaway DB and stop the tunnel immediately
after the phone check.

---

## 7. Smoke check (30 seconds)

```powershell
py -m unittest tests.test_ui_icons tests.test_pwa_icons tests.test_k9_setup -v
```

With the server on `:8090`:

- `/healthz` returns `{"ok": true, ...}`
- all six demo threads render
- `/icon-192.png`, `/icon-512.png`, `/icon-512-maskable.png` return 200 PNGs
- `py -m inbox mcp` lists 24 tools
