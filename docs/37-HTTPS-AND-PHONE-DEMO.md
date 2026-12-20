# 37 — HTTPS and phone demo (zero-cost, PWA + K-9 Mail)

**Date:** 2026-12-20 · **Scope:** put the Dirgha Inbox console on the owner's Android
phone over HTTPS for the demo, at $0, so Chrome offers *Add to Home Screen* (PWA) and
K-9 Mail can read the machine inbox over the TLS gateway.

Related: `docs/28-DEMO-SCRIPT.md` (shoot plan) · `docs/29-ANDROID-AND-EXTERNAL-MAIL.md`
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
  and the phone must be able to reach the laptop on the IMAP/SMTP ports (LAN or
  tailnet, not the HTTP tunnel).
- **The HTTP console has no TLS and no browser login.** Keep it on loopback
  (`--host 127.0.0.1`) and put Tailscale Serve (private) or a quick tunnel (public
  while running) in front. Never port-forward 8090.

---

## 2. Start the console on the laptop (loopback)

```powershell
cd D:\Projects\Public\machine-mail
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
  pass `--host 0.0.0.0` (trusted home LAN / tailnet only: the HTTP console has no
  login on that interface) and open port 1143 / 1025 to the phone's network only.
  On this Windows laptop port 1025 can fall inside the Hyper-V excluded range
  (`docs/30` §1); if the startup log says `SMTP gateway : disabled (...)`, pass
  `--smtp-port 2525` (or any free port) and use that port in K-9.
- `openssl` is not on `PATH` on this laptop. Git's copy exists at
  `C:\Program Files\Git\usr\bin\openssl.exe`; the certificate and app-password
  commands are in `docs/29-ANDROID-AND-EXTERNAL-MAIL.md`.

---

## 3. Option 1 (recommended, private): Tailscale free tailnet

A private WireGuard network between the laptop and the phone. No public URL.
Tailscale terminates TLS with a publicly trusted certificate (Let's Encrypt),
which gives the browser a secure context for PWA install. Free personal plan.

1. **Install and sign in** on both the laptop and the Android phone with the same
   account (same tailnet). On the laptop:

   ```powershell
   tailscale status
   ```

   The phone must show Tailscale connected (VPN key icon) during the demo.
2. **Enable HTTPS certificates** once per tailnet: open
   `https://console.tailscale.com/admin/dns`, enable **MagicDNS**, then under
   **HTTPS Certificates** select **Enable HTTPS**. The first `tailscale serve`
   also prompts interactively if this is missing. Note: certificates are logged
   in public Certificate Transparency logs, which publishes the machine name and
   tailnet DNS name — rename the laptop to something non-sensitive first if
   needed (Tailscale docs, "Enabling HTTPS").
3. **Start the console on loopback** (section 2).
4. **Expose it inside the tailnet only.** Current Tailscale CLI syntax (Tailscale
   Serve docs last validated 2026-01-26; installed laptop client 1.104.7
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
mobile data). `cloudflared` is not installed on this laptop on 2026-12-20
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

> **SECURITY WARNING — the console is PUBLIC while the tunnel runs.**
> Anyone who has the `https://*.trycloudflare.com` URL can open the Dirgha Inbox
> console and click actions for as long as the tunnel process is running. The
> tunnel adds no login of its own. `INBOX_AUTH_KEYS` signed-request auth protects
> API/MCP clients only, **NOT the browser UI or the web console**: the console
> shell (`/`), the PWA assets and `/api/events` (SSE) stay open, and a browser
> cannot sign requests. Treat the URL as a public door.
>
> - Start the tunnel only for the minutes needed to record the phone beat.
> - Never paste the URL into chat, screenshots, the video, or the video description.
> - **Stop the tunnel immediately after the demo:** press Ctrl+C in the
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
| What it is | The Dirgha Inbox console installed as an app; same UI as the laptop | A stock Android mail client reading the machine inbox over IMAP/SMTP |
| Network path | HTTPS URL from Tailscale Serve (private) or a quick tunnel (public while running) | Direct to the laptop's TLS gateway on the LAN or tailnet IP; the HTTP tunnel does not carry IMAP/SMTP |
| Server flags | `--host 127.0.0.1` + `tailscale serve --bg 8090` (or loopback + quick tunnel) | `--host 0.0.0.0` on a trusted network, `--db`, `--tls-cert`, `--tls-key`; `--smtp-port 2525` if 1025 is excluded |
| Auth | None in the console UI (private tailnet, or public while the tunnel runs) | Per-device app password: `py -m inbox app-password create --db inbox.db --user laptop@dirgha.mail --label "K-9 on Pixel" --scope imap,smtp --ttl-days 90` |
| Client setup | Open the `https://` URL in Chrome -> menu -> Add to Home Screen / Install app | Add account -> Manual setup: IMAP 1143 STARTTLS, SMTP 1025 (or your `--smtp-port`) STARTTLS, username `laptop@dirgha.mail`, normal password = app password, accept the self-signed certificate warning |
| Full steps | This document, section 3 or 4 | **see docs/29-ANDROID-AND-EXTERNAL-MAIL.md** for the K-9 setup steps and the `k9-setup` command |
| Live updates | SSE over Tailscale Serve; no SSE over a quick tunnel (`?noevents=1`) | IMAP IDLE-ish per `docs/29`; the client polls |
| Offline | App shell only; mail content is never cached (`inbox/pwa.py` service worker) | Standard mail-client behaviour; treat the phone as holding a local copy of demo mail |
| Demo role (3:20-3:50) | Last 15 s: the installable console in hand | First 15 s: credibility that existing mail clients speak to the machine inbox |

Honest limits: there is no native Android APK and no background push
(FCM/APNs is not implemented — the PWA only updates while open; `docs/29` §6).
The IMAP/SMTP gateway is a LAN/tailnet development surface with its own TLS and
app passwords (`SECURITY.md` limitation 10); never combine
`--allow-cleartext-mailgw` / `--mailgw-dev-login` with `--host 0.0.0.0`.

---

## 6. Recording tips (phone + laptop)

Phone beats (K-9 15 s, PWA 15 s):

- Use the Android built-in screen recorder (Quick Settings tile). Record each
  beat as its own clip so the editor can trim to the exact timecodes in
  `docs/28`.
- Before recording: Do Not Disturb on; notifications hidden; close personal apps
  and tabs; brightness around 70%; battery above 50%; keep the charging cable
  out of frame; pick portrait orientation and keep it fixed.
- K-9: sync the account before recording. On camera: inbox list showing the
  machine threads -> open the CNC-01 warm-up message -> back. Never type or show
  the app password.
- PWA: install before recording. On camera: home screen -> tap the Machine Mail
  icon -> standalone console loads -> open a thread and show the gate. If you
  are on a quick tunnel, open the URL with `?noevents=1` and keep the tunnel
  running only for this clip; stop it immediately afterwards.
- Phone clips usually need no phone audio; mute them in the edit and use the
  separately recorded human voice.

Laptop beats:

- Windows: Xbox Game Bar (`Win+Alt+R`) or OBS Studio, 1080p 30 fps, record the
  browser window or terminal window only. Record terminal beats separately so
  cuts are clean.
- Browser: one clean window, zoom 110-125%, bookmarks bar hidden, no personal
  tabs, fresh demo DB. Pre-open the tab URLs (`/?thread=th-002`,
  `/?thread=th-003`, `/?thread=th-004`, `/?folder=priority`,
  `http://127.0.0.1:8091/?thread=th-imp-001`).
- Terminal: readable font size; set throwaway Nostr keys in environment
  variables before recording so hex keys are not typed on camera; clear
  scrollback of secrets.
- Voice: human voice only, recorded separately in a quiet room (phone recorder
  or laptop mic). No AI/TTS voiceover. Read the required Nexus line exactly as
  written in `docs/28`.

---

## 7. Verification status (2026-12-20)

- **Tailscale:** laptop has Tailscale 1.104.7 installed and logged in;
  `tailscale serve --help` confirms `tailscale serve <target>` and
  `tailscale serve --bg <target>` with a port-number target; `tailscale serve
  status` currently reports "No serve config". Tailscale Serve docs (last
  validated 2026-01-26) confirm the syntax and the HTTPS-certificate requirement.
  The phone node exists in the tailnet but was offline at check time — open the
  Tailscale app on the phone before the demo.
- **Cloudflare quick tunnel:** `cloudflared` is not installed on this laptop;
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
- **Phone run:** K-9 Mail on Android was verified on 2026-12-21 over Tailscale
  (INBOX synced after trusting the self-signed cert). The PWA phone install
  steps are still for the owner to run.
