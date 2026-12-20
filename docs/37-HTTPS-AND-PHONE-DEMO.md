# 37 — HTTPS and phone setup (zero-cost, PWA + K-9 Mail)

**Date:** 2026-12-20 · **Scope:** put the Dirgha Inbox console on an Android
phone over HTTPS at $0, so Chrome offers *Add to Home Screen* (PWA) and
K-9 Mail can read the machine inbox over the TLS gateway.

Related: `docs/29-ANDROID-AND-EXTERNAL-MAIL.md`
(K-9 and gateway setup) · `docs/30-FREE-DEPLOYMENT.md` (zero-cost deployment runbook).

---

## 1. Why HTTPS matters (the secure-context rule)

- **PWA install needs a secure context: `https://` or `localhost`.** On a plain-HTTP
  LAN address (for example `http://192.168.1.20:8090`) the console still loads, but
  Chrome will **not** offer installation and the service worker will not register
  (`inbox/pwa.py` docstring; `docs/29` §6). The manifest is still served; only
  installability and the worker are blocked.
- **K-9 Mail does not need HTTPS.** It needs the TLS IMAP/SMTP gateway
  (`--tls-cert` / `--tls-key`, STARTTLS by default) plus a per-device app password,
  and the phone must be able to reach the host machine on the IMAP/SMTP ports (LAN or
  tailnet, not the HTTP tunnel).
- **The HTTP console has no TLS; browser login is off by default.** Set
  `INBOX_CONSOLE_PASSWORD` (or `INBOX_CONSOLE_PASSWORD_FILE`) before starting
  `serve` to require login for the browser console (`/` and `/api/events`),
  with CSRF tokens and security headers; session lifetime is
  `INBOX_CONSOLE_TTL_HOURS` (default 12). Keep the server on loopback
  (`--host 127.0.0.1`) and put Tailscale Serve (private) or a quick tunnel
  (public while running) in front. Never port-forward 8090.

---

## 2. Start the console locally (loopback)

```powershell
cd machine-mail
py -m inbox serve --port 8090 --db demo.db --no-mailgw
# console: http://127.0.0.1:8090/
# health:  http://127.0.0.1:8090/healthz  -> {"ok": true, ...}
```

- `--no-mailgw` disables the IMAP/SMTP gateway. It is the right choice for a
  PWA-only demo.
- For the K-9 beat, start with the TLS gateway and the same `--db` you will use for
  the app password:

  ```powershell
  py -m inbox serve --db inbox.db --port 8090 --tls-cert cert.pem --tls-key key.pem
  ```

  The gateway binds the same `--host` as the console. To let the phone reach it,
  pass `--host 0.0.0.0` (trusted home LAN / tailnet only: set
  `INBOX_CONSOLE_PASSWORD` if you want the browser console protected on that
  interface) and open port 1143 / 1025 to the phone's network only.
  On some Windows machines port 1025 can fall inside the Hyper-V excluded range
  (`docs/30` §1); if the startup log says `SMTP gateway : disabled (...)`, pass
  `--smtp-port 2525` (or any free port) and use that port in K-9.
- If `openssl` is not on `PATH` on Windows, Git's copy usually lives under its
  `usr\bin` directory; the certificate and app-password
  commands are in `docs/29-ANDROID-AND-EXTERNAL-MAIL.md`.

---

## 3. Option 1 (recommended, private): Tailscale free tailnet

A private WireGuard network between the host machine and the phone. No public URL.
Tailscale terminates TLS with a publicly trusted certificate (Let's Encrypt),
which gives the browser a secure context for PWA install. Free personal plan.

1. **Install and sign in** on both the host machine and the Android phone with the same
   account (same tailnet). On the host:

   ```powershell
   tailscale status
   ```

   The phone must show Tailscale connected (VPN key icon) during the session.
2. **Enable HTTPS certificates** once per tailnet: open
   `https://console.tailscale.com/admin/dns`, enable **MagicDNS**, then under
   **HTTPS Certificates** select **Enable HTTPS**. The first `tailscale serve`
   also prompts interactively if this is missing. Note: certificates are logged
   in public Certificate Transparency logs, which publishes the machine name and
   tailnet DNS name — rename the host to something non-sensitive first if
   needed (Tailscale docs, "Enabling HTTPS").
3. **Start the console on loopback** (section 2).
4. **Expose it inside the tailnet only.** Current Tailscale CLI syntax (Tailscale
   Serve docs last validated 2026-01-26; installed client 1.104.7
   `tailscale serve --help` confirms it):

   ```powershell
   tailscale serve --bg 8090
   # foreground alternative: tailscale serve 8090
   tailscale serve status
   ```

   The target can be a port number (`8090`), a partial URL (`localhost:8090`) or
   a full URL; the proxied backend must be `http://127.0.0.1` (Tailscale docs).
   The older pre-1.52 style `tailscale serve https / http://localhost:8090` is
   not the current syntax — use `tailscale serve 8090` or
   `tailscale serve --bg 8090`. If your client differs, verify at setup time
   with `tailscale serve --help`.
5. **Open the printed URL on the phone** (with the phone's Tailscale app on):

   ```text
   https://<machine-name>.<tailnet-name>.ts.net
   ```

   Only devices signed in to your tailnet can reach it.
6. **Install the PWA:** in Chrome on the phone, menu (three dots) ->
   *Add to Home Screen* / *Install app* -> confirm. The icon opens standalone as
   "Machine Mail" in dark mode.
7. **Stop sharing when done:**

   ```powershell
   tailscale serve reset
   ```

Do **not** use `tailscale funnel`: Funnel publishes to the public internet
(`docs/30` §4).

---

## 4. Option 2 (fast, public while running): Cloudflare quick tunnel

No account, a random `https://` URL, works from a phone on any network (Wi-Fi or
mobile data). `cloudflared` was not installed on the validation machine on 2026-12-20
(`cloudflared` not on `PATH`); the commands below come from Cloudflare's Quick
Tunnels docs (page dated 2026-12-03) and were **not run here** — verify at setup
time.

```powershell
# Keep the Inbox server running on 127.0.0.1:8090 (section 2), then in a second terminal:
cloudflared tunnel --url http://localhost:8090
# prints a random URL like https://<words>.trycloudflare.com

# Current Cloudflare CLI alternative:
cf tunnels quick-start http://localhost:8090
```

> **SECURITY WARNING — the console is PUBLIC while the tunnel runs unless you
> set a console password.** Anyone who has the `https://*.trycloudflare.com`
> URL can open the Dirgha Inbox console and click actions for as long as the
> tunnel process is running. The tunnel adds no login of its own.
> `INBOX_AUTH_KEYS` signed-request auth protects API/MCP clients only, **not
> the browser UI**. The app has an optional browser login: start `serve` with
> `INBOX_CONSOLE_PASSWORD` (or `INBOX_CONSOLE_PASSWORD_FILE`) set and the
> console shell (`/`) and `/api/events` (SSE) require a login session, browser
> mutations carry a CSRF token, and security headers are sent; `INBOX_CONSOLE_TTL_HOURS`
> defaults to 12. Without it the console is a public door.
>
> - Start the tunnel only for the minutes needed to test the phone, and set
>   `INBOX_CONSOLE_PASSWORD` first.
> - Never paste the URL into chat, screenshots or public posts.
> - **Stop the tunnel immediately after testing:** press Ctrl+C in the
>   `cloudflared` terminal. The URL stops working when the process exits. Confirm
>   the URL no longer responds before you move on.
> - Use a throwaway demo DB, never real mail. Take a SQLite backup before and
>   after (`docs/30` §8).
> - Optional extra lock (Cloudflare docs; requires `cloudflared` 2026.9.2 or
>   later, verify at setup time): add `--allowed-mail you@example.com` so visitors
>   must enter an email one-time PIN before the console loads.

Notes:

- **No SSE over quick tunnels.** Cloudflare's docs list "Quick Tunnels do not
  support Server-Sent Events (SSE)". The console's live refresh (`/api/events`)
  will not stream over the tunnel; open the tunnel URL with `?noevents=1` to skip
  the stream (actions still refresh after each click). SSE works normally over
  Tailscale Serve.
- The hostname changes on every run and has no uptime guarantee.
- PWA install from the tunnel works the same way (Chrome menu -> Add to Home
  Screen). After the tunnel stops, that installed icon points at a dead origin;
  for a lasting install, reinstall from the tailnet URL.

---

## 5. PWA vs K-9 Mail on the phone

| | PWA (Add to Home Screen) | K-9 Mail |
|---|---|---|
| What it is | The Dirgha Inbox console installed as an app; same UI as the desktop console | A stock Android mail client reading the machine inbox over IMAP/SMTP |
| Network path | HTTPS URL from Tailscale Serve (private) or a quick tunnel (public while running) | Direct to the host's TLS gateway on the LAN or tailnet IP; the HTTP tunnel does not carry IMAP/SMTP |
| Server flags | `--host 127.0.0.1` + `tailscale serve --bg 8090` (or loopback + quick tunnel) | `--host 0.0.0.0` on a trusted network, `--db`, `--tls-cert`, `--tls-key`; `--smtp-port 2525` if 1025 is excluded |
| Auth | Optional browser login: set `INBOX_CONSOLE_PASSWORD` (or `INBOX_CONSOLE_PASSWORD_FILE`) on `serve`, or rely on the private tailnet; off by default | Per-device app password: `py -m inbox app-password create --db inbox.db --user laptop@dirgha.mail --label "K-9 on Pixel" --scope imap,smtp --ttl-days 90` |
| Client setup | Open the `https://` URL in Chrome -> menu -> Add to Home Screen / Install app | Add account -> Manual setup: IMAP 1143 STARTTLS, SMTP 1025 (or your `--smtp-port`) STARTTLS, username `laptop@dirgha.mail`, normal password = app password, accept the self-signed certificate warning |
| Full steps | This document, section 3 or 4 | **see docs/29-ANDROID-AND-EXTERNAL-MAIL.md** for the K-9 setup steps and the `k9-setup` command |
| Live updates | SSE over Tailscale Serve; no SSE over a quick tunnel (`?noevents=1`) | Real IMAP `IDLE` push per `docs/29` (seven mailboxes, durable UIDs, flags) |
| Offline | App shell only; mail content is never cached (`inbox/pwa.py` service worker) | Standard mail-client behaviour; treat the phone as holding a local copy of demo mail |

Honest limits: there is no native Android APK and no background push
(FCM/APNs is not implemented — the PWA only updates while open; `docs/29` §6).
The IMAP/SMTP gateway is a LAN/tailnet development surface with its own TLS and
app passwords (`SECURITY.md` limitation 10); never combine
`--allow-cleartext-mailgw` / `--mailgw-dev-login` with `--host 0.0.0.0`.

---

## 6. Walkthrough tips (phone and desktop)

Phone:

- Before testing: Do Not Disturb on; close personal apps and tabs; pick portrait
  orientation and keep it fixed.
- K-9: sync the account first. Walkthrough: inbox list showing the machine
  threads -> open the CNC-01 warm-up message -> back. Never type or show the app
  password.
- PWA: install first. Walkthrough: home screen -> tap the Machine Mail icon ->
  standalone console loads -> open a thread and show the gate. If you are on a
  quick tunnel, open the URL with `?noevents=1` and keep the tunnel running only
  for this check; stop it immediately afterwards.

Desktop:

- Use one clean browser window, zoom 110-125%, bookmarks bar hidden, no personal
  tabs, fresh demo DB. Handy URLs: `/?thread=th-002`, `/?thread=th-003`,
  `/?thread=th-004`, `/?folder=priority`, `http://127.0.0.1:8091/?thread=th-imp-001`.
- Terminal: readable font size; set throwaway Nostr keys in environment
  variables beforehand so hex keys are not typed on screen; clear scrollback
  of secrets before sharing your screen.

---

## 7. Verification status (2026-12-20)

- **Tailscale:** the validation machine has Tailscale 1.104.7 installed and logged in;
  `tailscale serve --help` confirms `tailscale serve <target>` and
  `tailscale serve --bg <target>` with a port-number target; `tailscale serve
  status` currently reports "No serve config". Tailscale Serve docs (last
  validated 2026-01-26) confirm the syntax and the HTTPS-certificate requirement.
  The phone node exists in the tailnet but was offline at check time — open the
  Tailscale app on the phone before testing.
- **Cloudflare quick tunnel:** `cloudflared` was not installed on the validation machine;
  commands, the SSE limitation and the optional `--allowed-mail` flag come from
  Cloudflare's Quick Tunnels docs (page dated 2026-12-03) and are unverified on
  this machine. Verify at setup time.
- **PWA secure-context rule:** `inbox/pwa.py` docstring; routes
  `/manifest.webmanifest`, `/sw.js`, `/icon-192.png`, `/icon-512.png`,
  `/icon-512-maskable.png` are served in `inbox/server.py`; `docs/29` §6.
- **Inbox commands and flags cited here** exist in `inbox/__main__.py`:
  `serve --host --port --db --no-mailgw --imap-port --smtp-port --tls-cert
  --tls-key`, `app-password create --db --user --label --scope --ttl-days`;
  `/healthz` exists in `inbox/server.py`.
- **Optional console login:** `INBOX_CONSOLE_PASSWORD` / `INBOX_CONSOLE_PASSWORD_FILE`
  and `INBOX_CONSOLE_TTL_HOURS` are read by `inbox/auth.py` (`ConsoleAuth.from_env`)
  and enforced in `inbox/server.py` (login/logout, session cookie, CSRF, security
  headers). Covered by `tests/test_console_auth.py`.
- **Phone run:** K-9 Mail on Android was verified on 2026-12-21 over Tailscale
  (INBOX synced after trusting the self-signed cert, Sent listed, unread state
  shown, replies arrive as new UIDs). The PWA phone install steps remain manual.
