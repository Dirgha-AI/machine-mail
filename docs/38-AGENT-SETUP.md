# 38 — Agent setup guide: deploy Machine Mail and use it over MCP

**Date:** 2026-12-21 · **Scope:** step-by-step instructions for an AI agent (or the
human supervising it) to deploy Machine Mail on its own machine, reach it from a
phone or second device, wire the MCP server, and start working the inbox.

Related: [`AGENTS.md`](../AGENTS.md) (short agent guide) ·
[`skills/machine-mail/SKILL.md`](../skills/machine-mail/SKILL.md) (agent skill) ·
[`docs/29-ANDROID-AND-EXTERNAL-MAIL.md`](29-ANDROID-AND-EXTERNAL-MAIL.md) ·
[`docs/37-HTTPS-AND-PHONE-DEMO.md`](37-HTTPS-AND-PHONE-DEMO.md) ·
[`docs/30-FREE-DEPLOYMENT.md`](30-FREE-DEPLOYMENT.md) ·
[`docs/31-AGENT-TOOLING.md`](31-AGENT-TOOLING.md).

---

## 0. What you are deploying

| Piece | Command | What it does |
|---|---|---|
| Dirgha Inbox server | `python -m inbox serve` | Web console, JSON API, SSE, IMAP4rev1 + SMTP gateway on one SQLite store |
| MCP server | `python -m inbox mcp` | 24 `inbox_*` tools over JSON-RPC 2.0 on stdio (also `POST /mcp`) |
| K-9 setup helper | `python -m inbox k9-setup` | App password + self-signed P-256 cert + free port probe + copy-paste card |
| Nostr bridge | `python -m inbox nostr-sync` | Pull/publish sealed envelopes over Nostr relays |

Runtime: Python 3.11+ standard library only. No `pip install` and no third-party
packages. Run all commands from the repository root, or set `PYTHONPATH` to the
repository root. On Windows use `python`, `py`, or the full interpreter path.

Quick health check used throughout this guide:

```bash
curl http://127.0.0.1:8090/healthz
# {"ok": true, "org": "dirgha.mail", "threads": 6, ...}
```

---

## 1. Localhost only (agent + console on one machine)

The simplest and safest setup. Nothing leaves the machine.

```bash
python -m inbox serve --port 8090 --db inbox.db
# console: http://127.0.0.1:8090/
```

- `--db inbox.db` persists to SQLite (WAL). Omit it for the in-memory demo.
- The IMAP/SMTP gateway is disabled automatically without `--tls-cert/--tls-key`;
  pass `--no-mailgw` to disable it explicitly.
- Flags: `--host` (default `127.0.0.1`), `--port` (8090), `--db`, `--imap-port`
  (1143, `0` disables), `--smtp-port` (1025, `0` disables), `--no-mailgw`,
  `--tls-cert`, `--tls-key`, `--implicit-tls`, `--allow-cleartext-mailgw`
  (dev only), `--mailgw-dev-login` (dev only).
- Optional browser login: set `INBOX_CONSOLE_PASSWORD` (or
  `INBOX_CONSOLE_PASSWORD_FILE=<path>`) before `serve` to require a session for
  the console and `/api/events`; session lifetime is `INBOX_CONSOLE_TTL_HOURS`
  (default 12 h). `GET /` without a session shows a 401 login page; `POST /login`
  sets a signed HttpOnly SameSite=Strict cookie (Secure behind TLS or
  `X-Forwarded-Proto`); cookie-authenticated mutations need `X-CSRF-Token`
  (signed-request API/MCP clients and provider webhooks stay exempt); failed
  logins are throttled (10 per 60 s); `POST /logout` clears the session;
  security headers include CSP. Unset keeps the previous no-login behaviour.
  `/healthz`, `/metrics`, the manifest, service worker and icons stay public.
- Endpoints: `GET /metrics` returns Prometheus text counters/gauges;
  `GET /api/search?q=&limit=` returns ranked FTS5 `results` plus legacy `threads`.

### Wire MCP to the live server

```bash
python -m inbox mcp --api http://127.0.0.1:8090
```

`--api` bridges the tools to the running server through `/api/*`, so agent
actions change the same inbox the console shows. Without `--api` the MCP server
uses its own store (`--db inbox.db`, or in-memory demo); `INBOX_API_URL` is used
when `--api` is absent.

Generic stdio MCP config (`command`, `args`, `env`):

```json
{
  "mcpServers": {
    "machine-mail": {
      "command": "<python>",
      "args": ["-m", "inbox", "mcp", "--api", "http://127.0.0.1:8090"],
      "env": {"PYTHONPATH": "<path-to-machine-mail>"}
    }
  }
}
```

opencode project `.opencode/opencode.json` (shape verified in the repo demo):

```json
{
  "mcp": {
    "servers": {
      "machine-mail": {
        "type": "local",
        "command": ["<python>", "-m", "inbox", "mcp", "--api", "http://127.0.0.1:8090"],
        "cwd": "<path-to-machine-mail>",
        "environment": {"PYTHONPATH": "<path-to-machine-mail>"},
        "enabled": true
      }
    }
  }
}
```

If your opencode build expects entries directly under `"mcp"` (flat
`mcp.<name>`), move the `machine-mail` object up one level. Cursor uses
`.cursor/mcp.json` with the generic shape. Claude Code:
`claude mcp add machine-mail -- <python> -m inbox mcp --api http://127.0.0.1:8090`
(run from the repo root). Codex: `[mcp_servers.machine-mail]` in `config.toml`
with `command`, `args`, `env`.

### Verify

1. `python -m inbox mcp --api http://127.0.0.1:8090` starts and waits on stdin.
   Send one JSON-RPC line and expect 24 tools:

   ```bash
   echo '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | python -m inbox mcp --api http://127.0.0.1:8090
   ```

2. In the agent, call `inbox_list_threads` with `{"filter": "all"}` and
   `inbox_get_thread` for `th-002` (CNC-01 spindle warm-up, verified machine).
3. Call `inbox_stats` and compare the thread count with `/healthz`.

---

## 2. Tailscale (recommended private path)

A private WireGuard tailnet between the host and the phone or second machine.
No public URL. Tailscale terminates HTTPS with a publicly trusted certificate,
which gives the phone a secure context for PWA install. Free personal plan.

### 2.1 Host and phone

1. Install Tailscale on the host machine and on the Android phone, sign in with
   the same account (same tailnet). On the host:

   ```bash
   tailscale status
   tailscale ip -4          # e.g. 100.x.y.z — the address the phone will use
   ```

2. On the phone, confirm Tailscale is connected (VPN key icon) before testing.

### 2.2 K-9 Mail over the tailnet (TLS IMAP/SMTP gateway)

Run the setup helper, advertising the Tailscale IP:

```bash
python -m inbox k9-setup --user phone@dirgha.mail --host 0.0.0.0 \
  --advertise-host <tailscale-ip> --self-check
```

What it does:

- creates or reuses a scoped `imap,smtp` app password in `inbox-k9-demo.db`
  (the secret is kept in `inbox-k9-demo.db.k9-secret.json` for re-runs; delete
  the sidecar after testing, `--rotate` makes a fresh password);
- generates a throwaway self-signed P-256 certificate (`inbox-k9-cert.pem`,
  `inbox-k9-key.pem`) with the standard library — no `openssl` needed;
- probes ports by binding and skips reserved or in-use ones: IMAP
  `1143 → 11430 → 14660`, SMTP `1025 → 14670 → 15870` (Windows Hyper-V
  excluded ranges often swallow `1025`);
- prints the **K-9 Mail manual setup** card: IMAPS server `host:port`, SMTP
  server `host:port`, username, password, security (implicit TLS / SSL/TLS by
  default; `--starttls` switches), and the exact `serve` command;
- with `--self-check`, briefly starts both TLS gateways and verifies a TLS
  handshake plus app-password login on each, then stops them so the ports are
  free.

Start the server with the printed `serve` command. With defaults it looks like:

```bash
python -m inbox serve --host 0.0.0.0 --port 8090 --db inbox-k9-demo.db \
  --imap-port 1143 --smtp-port 1025 \
  --tls-cert inbox-k9-cert.pem --tls-key inbox-k9-key.pem --implicit-tls
```

Use the exact ports from the card if a fallback was chosen. `--host 0.0.0.0`
exposes the console on all interfaces: set `INBOX_CONSOLE_PASSWORD` (or
`INBOX_CONSOLE_PASSWORD_FILE`) if you want the browser login, or rely on the
tailnet being private to your devices. Do not use it on untrusted networks. If
you only need the phone on the gateway, bind to the Tailscale IP or keep the
firewall closed to everything except the tailnet.

In K-9 Mail on Android: **Add account → Manual setup → IMAP** (do not use
auto-detect), fill in the card's server, port, security (SSL/TLS), username and
app password, and accept the self-signed certificate warning on first connect.
Trusting the cert as an Android user CA (Settings → Security → Encryption &
credentials → Install a certificate → CA certificate, picking `inbox-k9-cert.pem`)
also works and avoids the warning; Android requires you to select the file
explicitly and shows a security notice. "Accept risk" is fine for a throwaway
demo cert.

K-9 Mail on Android is verified against this gateway (2026-12-21: INBOX synced
over Tailscale with the self-signed cert trusted, Sent available, replies arrive
as new UIDs). Thunderbird has not been run.

### 2.3 PWA over HTTPS on the tailnet

The console stays on loopback; Tailscale Serve proxies HTTPS inside the tailnet.

1. Once per tailnet: open `https://console.tailscale.com/admin/dns`, enable
   **MagicDNS**, then under **HTTPS Certificates** select **Enable HTTPS**.
   Certificates are logged in public Certificate Transparency logs, which
   publishes the machine name and tailnet DNS name — rename the host first if
   that matters. Do not use `tailscale funnel`; Funnel publishes to the public
   internet.
2. Start the console on loopback: `python -m inbox serve --port 8090 --db inbox.db --no-mailgw`.
3. Expose it to the tailnet only:

   ```bash
   tailscale serve --bg 8090
   tailscale serve status
   ```

   If your client differs, confirm the syntax with `tailscale serve --help`
   (the pre-1.52 `tailscale serve https / http://localhost:8090` form is
   outdated).
4. On the phone (Tailscale connected), open the printed
   `https://<machine-name>.<tailnet-name>.ts.net` URL in Chrome, then menu →
   **Add to Home Screen / Install app**. The icon opens standalone as
   "Machine Mail".
5. Stop sharing when done: `tailscale serve reset`.

### 2.4 Verify

- Phone browser: the tailnet URL loads the console; `/healthz` on the host
  returns `ok`.
- K-9: sync the account; INBOX shows the demo threads; send a reply and confirm
  it arrives as a new message/UID.
- Agent: the MCP server still points at `http://127.0.0.1:8090` on the host.

---

## 3. Cloudflare Tunnel (public while running)

Fastest way to reach the console from a phone on any network, with no account.
Use throwaway data only.

```bash
# Server stays on loopback:
python -m inbox serve --port 8090 --db demo.db --no-mailgw
# Second terminal (cloudflared is NOT bundled; install it from Cloudflare first):
cloudflared tunnel --url http://localhost:8090
# prints a random URL like https://<words>.trycloudflare.com
```

Install `cloudflared` with your platform's package manager or the official
download (for example `winget install Cloudflare.cloudflared` on Windows, or
the `.deb`/tarball from Cloudflare's downloads page). On current Cloudflare CLI
builds `cf tunnels quick-start http://localhost:8090` is an alternative. These
commands were not run on the validation machine (`cloudflared` was not
installed on 2026-12-20); verify at setup time.

> **SECURITY WARNING — the console is PUBLIC while the tunnel runs unless you
> set a console password.** Anyone with the `https://*.trycloudflare.com` URL
> can open the console and click actions for as long as the tunnel process is
> alive. The tunnel adds no login. `INBOX_AUTH_KEYS` signed-request auth
> protects API/MCP clients only, **not the browser UI or SSE stream**. Start
> `serve` with `INBOX_CONSOLE_PASSWORD` (or `INBOX_CONSOLE_PASSWORD_FILE`) set
> to require a console session for `/` and `/api/events` (CSRF tokens on browser
> mutations, security headers, `INBOX_CONSOLE_TTL_HOURS` default 12); without it
> the console is a public door. Treat the URL with care.
>
> - Keep the tunnel up only for the minutes needed; set the console password first.
> - Never paste the URL into chat, screenshots or public posts.
> - Stop it immediately with Ctrl+C and confirm the URL no longer responds.
> - Use a throwaway DB, never real mail; back up SQLite before and after.
> - If your `cloudflared` supports it (2026.9.2+; verify), add
>   `--allowed-mail you@example.com` so visitors need an email one-time PIN.
> - If you have a Cloudflare account, Cloudflare Access in front of a named
>   tunnel is the stronger option.

Notes:

- **No SSE over quick tunnels.** Cloudflare documents that Quick Tunnels do not
  support Server-Sent Events. Open the tunnel URL with `?noevents=1` to skip
  the `/api/events` stream; actions still refresh after each click. SSE works
  normally over Tailscale Serve.
- The hostname changes on every run and has no uptime guarantee. A PWA
  installed from a tunnel URL points at a dead origin once the tunnel stops;
  reinstall from the tailnet URL for a lasting install.
- The HTTP tunnel does not carry IMAP/SMTP. For K-9 use Tailscale or LAN.

---

## 4. Same LAN

For a phone on the same trusted Wi-Fi as the host.

1. Find the host's LAN IP (`ipconfig` on Windows, `ip addr` on Linux,
   `ipconfig getifaddr en0` on macOS), or let `k9-setup` detect it.
2. Run `python -m inbox k9-setup --self-check` (defaults: `--host 0.0.0.0`,
   advertise the detected LAN IP, implicit TLS). Copy the printed `serve`
   command and run it.
3. Allow inbound TCP through the host firewall for the chosen IMAP and SMTP
   ports and for 8090 if you want the console on the phone. On Windows:
   `New-NetFirewallRule -DisplayName "Machine Mail" -Direction Inbound -Protocol TCP -LocalPort 1143,1025,8090 -Action Allow -Profile Private`.
   On Linux with ufw: `sudo ufw allow from 192.168.1.0/24 to any port 1143 proto tcp` (and 1025, 8090).
4. In K-9 use the LAN IP and the card's ports. For the console, open
   `http://<lan-ip>:8090/` — it loads, but Chrome will not offer PWA install
   on plain HTTP (secure-context rule); use Tailscale or a tunnel for that.

Local network only. Never port-forward 8090 on your router, and never combine
`--allow-cleartext-mailgw` or `--mailgw-dev-login` with `--host 0.0.0.0`.

---

## 5. Public VPS with real TLS (production-style)

For an always-on host you control. This is a production-style layout, not a
claim that the app is production-hardened.

1. **DNS:** create an `A`/`AAAA` record (for example `mail.example.com`) for
   the VPS. For the web console put Caddy or nginx in front; for legacy internet
   mail you would additionally need MX/SPF/DKIM (not covered here — see
   `docs/29` §8).
2. **Certificate:** use Let's Encrypt via certbot or let Caddy obtain it
   automatically. The mail gateway needs PEM files on disk:
   `--tls-cert /etc/letsencrypt/live/mail.example.com/fullchain.pem --tls-key /etc/letsencrypt/live/mail.example.com/privkey.pem`.
   `--implicit-tls` switches the gateway from STARTTLS to implicit TLS; leave it
   off for STARTTLS clients (default).
3. **Run the server** bound to loopback behind the proxy:
   `python -m inbox serve --host 127.0.0.1 --port 8090 --db /var/lib/machine-mail/inbox.db --tls-cert ... --tls-key ...`.
   For IMAP/SMTP, bind the gateway to the interface the proxy/clients reach (the
   gateway shares `--host` with the console; set
   `INBOX_CONSOLE_PASSWORD` / `INBOX_CONSOLE_PASSWORD_FILE` if you want the
   built-in browser login).
4. **Console auth:** set `INBOX_CONSOLE_PASSWORD` (or `INBOX_CONSOLE_PASSWORD_FILE`)
   for the built-in password session (signed HttpOnly cookie, CSRF tokens on
   browser mutations, security headers, 12 h default TTL), or put the console
   behind Caddy `basic_auth` / nginx `auth_basic` / an SSO proxy. Per-route
   roles, OIDC header mode and TOTP 2FA are still pending (ROADMAP E2).
   `INBOX_AUTH_KEYS` protects signed `/api/*` and `/mcp` clients only.
   `GET /metrics` stays public like `/healthz`; firewall it at the proxy if it
   should not be public.
5. **Firewall:** allow 80/443 for the proxy, 993/143/465/587 only if you expose
   the mail gateway to real clients (the gateway's default ports are 1143/1025;
   map them with the proxy or firewall), and keep 8090 closed externally.

---

## 6. Run it as a service

Examples assume the repo is at `/opt/machine-mail` and `python3` is Python 3.11+.
Adjust paths. Keep secrets out of unit files.

### systemd (Linux)

```ini
# /etc/systemd/system/machine-mail.service
[Unit]
Description=Machine Mail (Dirgha Inbox)
After=network-online.target
Wants=network-online.target

[Service]
WorkingDirectory=/opt/machine-mail
ExecStart=/usr/bin/python3 -m inbox serve --host 127.0.0.1 --port 8090 --db /var/lib/machine-mail/inbox.db --no-mailgw
Restart=on-failure
StateDirectory=machine-mail
User=machine-mail
Group=machine-mail
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now machine-mail
curl http://127.0.0.1:8090/healthz
```

Add `--tls-cert`, `--tls-key`, `--host 0.0.0.0` and the port flags if the
gateway is needed; consider a second unit for `python3 -m inbox nostr-sync --db ...`.

### launchd (macOS)

```xml
<!-- ~/Library/LaunchAgents/machine-mail.plist -->
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>machine-mail</string>
  <key>ProgramArguments</key><array>
    <string>/usr/bin/python3</string><string>-m</string><string>inbox</string>
    <string>serve</string><string>--port</string><string>8090</string>
    <string>--db</string><string>/Users/you/machine-mail/inbox.db</string><string>--no-mailgw</string>
  </array>
  <key>WorkingDirectory</key><string>/Users/you/machine-mail</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>/tmp/machine-mail.log</string>
  <key>StandardErrorPath</key><string>/tmp/machine-mail.err</string>
</dict></plist>
```

```bash
launchctl load ~/Library/LaunchAgents/machine-mail.plist
curl http://127.0.0.1:8090/healthz
```

### Windows (Task Scheduler or NSSM)

```powershell
$py = "C:\Path\To\Python312\python.exe"
$repo = "C:\machine-mail"
$action = New-ScheduledTaskAction -Execute $py -Argument "-m inbox serve --port 8090 --db $repo\inbox.db --no-mailgw" -WorkingDirectory $repo
$trigger = New-ScheduledTaskTrigger -AtLogOn
Register-ScheduledTask -TaskName "Machine Mail" -Action $action -Trigger $trigger -Description "Dirgha Inbox"
Start-ScheduledTask -TaskName "Machine Mail"
Invoke-WebRequest http://127.0.0.1:8090/healthz
```

For a true Windows service independent of logon, wrap the same command with NSSM
(`nssm install MachineMail <python> "-m inbox serve ..."`). Docker users can run
`docker compose up -d --build` instead (compose binds `127.0.0.1:8090`, volume
`inbox-data`; the image and compose stack were reviewed but not built on the
validation machine — verify on yours).

---

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `address already in use` on 8090 | Another process (or an earlier `serve`) holds the port | `--port 8091`, or stop the other process. On Windows `Get-NetTCPConnection -LocalPort 8090`. |
| Startup log says `SMTP gateway : disabled (...)` | Port 1025 is in a Windows Hyper-V excluded range or blocked | Pass `--smtp-port 2525` (or use `k9-setup`, which probes 1025 → 14670 → 15870) and use that port in the client. |
| Gateway does not start at all | No TLS cert supplied | The gateway requires TLS by default. Pass `--tls-cert cert.pem --tls-key key.pem`, or use `--no-mailgw` / `k9-setup`. Never use `--allow-cleartext-mailgw` outside a dev loopback. |
| Phone cannot connect to IMAP/SMTP | Host firewall or wrong network path | Allow inbound TCP on the chosen ports (Private profile on Windows); confirm the phone is on the same tailnet (Tailscale connected) or LAN, and that `--host 0.0.0.0` or the Tailscale IP was used. Test with `Test-NetConnection <host-ip> -Port <port>`. |
| K-9 rejects the certificate | Self-signed cert not trusted | Accept the warning on first connect, or import `inbox-k9-cert.pem` as an Android user CA. `--self-check` proves the gateway and app password work independent of the phone. |
| K-9 login fails with the right password | Wrong scope, expired TTL, or lockout | Re-run `k9-setup --rotate` (default TTL 7 days), or `python -m inbox app-password list --db <db>`. Five failed logins lock the account for five minutes. |
| K-9 mailbox looks stale / wrong messages after a DB change | IMAP now has durable UIDs (`UIDVALIDITY=3`, monotonic `UIDNEXT`, never reused) and seven mailboxes, but there is still no per-user mailbox isolation (ROADMAP M1.1) | Confirm the server and K-9 point at the same `--db`. If a client cached an older UIDVALIDITY, remove and re-add the account (or clear its app data) to resync. Do not run two servers against the same DB expecting separate mailboxes. |
| Console loads but PWA install is unavailable | Plain HTTP on a LAN IP is not a secure context | Use Tailscale Serve (`https://<machine>.<tailnet>.ts.net`) or a Cloudflare tunnel; `localhost` also works. |
| Tunnel URL loads but the console never live-refreshes | Quick tunnels do not stream SSE | Open the URL with `?noevents=1`; actions still refresh after each click. Use Tailscale for live SSE. |
| `tailscale serve` fails or shows no cert | MagicDNS / HTTPS certificates not enabled on the tailnet | Enable both in the Tailscale admin DNS page, then re-run `tailscale serve --bg 8090`. |
| `tailscale serve` serves nothing | Tailscale version syntax differs | Run `tailscale serve --help`; use `tailscale serve --bg 8090` (target is a port, partial URL or full URL, backend must be `http://127.0.0.1`). |
| Agent sees demo threads but not the live inbox | MCP started without `--api` (own in-memory store) | Use `python -m inbox mcp --api http://127.0.0.1:8090`, or set `INBOX_API_URL`. |
| `inbox_act` approve returns 403 | Gate refuses: unverified sender, quarantined thread, or capability mismatch | Expected. Report the reason; never try to bypass the gate. Only `VERIFIED_MACHINE`, non-quarantined threads with a matching capability can be approved. |
| API returns 401 after setting `INBOX_AUTH_KEYS` | Signed requests now required for `/api/*` and `/mcp` | Sign requests (NIP-98-style `Authorization: Nostr <base64 event>`) or unset the env var for local demo use. Browser console login is separate and opt-in via `INBOX_CONSOLE_PASSWORD`. |
| Domain/HTTPS setup | Reverse proxy or DNS not pointed at the host | Point the `A`/`AAAA` record first, wait for propagation, then obtain the cert (Caddy does both automatically). Set `INBOX_CONSOLE_PASSWORD` or put console auth in the proxy; roles/OIDC/2FA remain roadmap work. |
| `python -m inbox` says module not found | Not in the repo root and `PYTHONPATH` unset | `cd` to the repo root or set `PYTHONPATH=<path-to-machine-mail>`. |

---

## 8. New-mail triggers

To let an agent react to incoming mail, run a trigger that watches the live
server (SSE or polling) and resumes a dedicated persistent session (for example
`opencode run --session <id>`) with the skill file
[`skills/machine-mail/SKILL.md`](../skills/machine-mail/SKILL.md). See
[`scripts/mail_trigger.py`](../scripts/mail_trigger.py) and
[`docs/39-MAIL-TRIGGERS.md`](39-MAIL-TRIGGERS.md).

---

## 9. Verification status

- Commands and flags in this guide were checked against `inbox/__main__.py` and
  `inbox/k9_setup.py` on 2026-12-21: `serve` (`--host --port --db --imap-port
  --smtp-port --no-mailgw --tls-cert --tls-key --implicit-tls
  --allow-cleartext-mailgw --mailgw-dev-login`), `k9-setup` (all flags above),
  `mcp` (`--api --db`), `nostr-sync`, `app-password create|list|revoke`.
- Console auth env vars (`INBOX_CONSOLE_PASSWORD`, `INBOX_CONSOLE_PASSWORD_FILE`,
  `INBOX_CONSOLE_TTL_HOURS`), `/login`, `/logout`, `/metrics` and
  `/api/search?q=` were checked against `inbox/auth.py` and `inbox/server.py`
  (covered by `tests/test_console_auth.py`, `tests/test_fts_metrics.py`). The
  gateway's seven mailboxes, durable UIDs, flags, SEARCH and IDLE were checked
  against `inbox/mailgw.py` and covered by `tests/test_mailgw_folders_uids.py`
  and `tests/test_mailgw_search_idle.py`.
- Tailscale Serve syntax follows `docs/37` (validated against Tailscale docs and
  client 1.104.7 `--help`); K-9 Mail on Android was verified on 2026-12-21.
- Cloudflare quick-tunnel commands and flags come from Cloudflare docs and were
  not run on the validation machine.
- Service files above are templates; adjust user, paths and Python interpreter,
  and verify on your host.
