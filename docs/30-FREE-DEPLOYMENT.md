# 30 — Free deployment runbook (zero-cost / local-first)

**Date:** 2026-12-19 · **Scope:** run Dirgha Inbox (`python -m inbox serve`) for $0,
on a local machine, on a spare machine, or on a free-tier host, with free remote access,
free relays, free payment rails and free backups.

> **Read this first — auth status (updated).** Signed-request auth now exists:
> `inbox/auth.py` (NIP-98-style `Authorization: Nostr <base64 event>`, BIP-340,
> replay protection) with roles `viewer` / `approver` / `admin`. It turns on
> automatically when `INBOX_AUTH_KEYS` (JSON `{"<pubkey_hex>": "admin"}`) or
> `INBOX_AUTH_KEYS_FILE` is set; with no keys the console behaves as before
> (local demo). When enabled, `/api/*` and `/mcp` require a signed request;
> `/`, `/healthz` and the PWA assets stay open; `/api/events` (SSE) and
> `/api/webhooks/*` (provider HMAC) are exempt. The HTTP console itself has no
> TLS - put a TLS proxy (Caddy/Tailscale/Cloudflare Access) in front before
> exposing 8090. The IMAP/SMTP gateway has its own TLS and app-password auth
> (docs/29); it refuses cleartext credentials unless explicitly opted in.

---

## 1. Run locally, no Docker

Requirements: Python **>= 3.11** (`pyproject.toml`; tested on 3.12.6). No `pip install`.

```powershell
# Windows (PowerShell). If `python` is not on PATH, use `py` or the full path.
python -m inbox serve --port 8090 --db .\inbox.db --no-mailgw
# open http://127.0.0.1:8090/   (health: http://127.0.0.1:8090/healthz)
```

```bash
# Linux / macOS
python3 -m inbox serve --port 8090 --db ./inbox.db --no-mailgw
```

- `--no-mailgw` disables the IMAP (1143) and SMTP (1025) gateway. Use it when those
  ports are blocked or unwanted. **On some Windows machines port 1025 falls inside the
  Hyper-V excluded port range**, so the SMTP gateway fails to bind; the server catches
  the `OSError`, prints "SMTP gateway : disabled (...)" and keeps serving HTTP. If you
  do not want that warning, pass `--no-mailgw` (or `--imap-port 0 --smtp-port 0`).
- Default bind is `127.0.0.1`. `--host 0.0.0.0` exposes the console on the LAN with
  **no authentication** — trusted networks only (README, docs/24, docs/29).
- The gateway requires TLS and an app password by default (docs/29). Without
  `--tls-cert/--tls-key` it stays disabled unless you explicitly pass
  `--allow-cleartext-mailgw` (dev only). Create a per-device password with
  `python -m inbox app-password create --db <db> --user <addr>`.
- Without `--db`, state is in-memory demo data (six demo threads). With `--db`, state
  persists in SQLite (WAL mode).

**Verified on this machine (2026-12-19):** `python -m inbox serve --port 18090 --db
<temp> --no-mailgw` → `GET /healthz` returned `200 {"ok": true, "org": "dirgha.mail",
"threads": 6, ...}` and `GET /` returned `200` (HTML console). Port 18090 was used
only because another process already listened on 8090 during the check.

---

## 2. Docker / Compose (free, any machine)

Files: `Dockerfile` (base `python:3.12-slim`, `WORKDIR /app`, `COPY . /app`,
`PYTHONDONTWRITEBYTECODE=1`, non-root user `inbox` uid 10001, `VOLUME /data`,
`EXPOSE 8090`, stdlib-`urllib` `HEALTHCHECK` on `/healthz`, no `pip install`,
CMD `python -m inbox serve --host 0.0.0.0 --port 8090 --db /data/inbox.db --no-mailgw`)
and `docker-compose.yml` (service `inbox`, port `127.0.0.1:8090:8090`, named volume
`inbox-data:/data`, `restart: unless-stopped`, healthcheck).

```bash
docker build -t dirgha-inbox:local .
docker run --rm -p 127.0.0.1:8090:8090 -v inbox-data:/data dirgha-inbox:local
# or
docker compose up -d --build
docker compose ps          # STATUS should become "healthy"
curl http://127.0.0.1:8090/healthz
```

Notes:

- **Docker was not installed on the validation machine on 2026-12-19**, so the image and compose
  stack were **not built or run here**. What was checked: `docker-compose.yml` parses
  cleanly with PyYAML 6.0.3, and the Dockerfile was reviewed line by line against the
  app's real CLI flags (`inbox/__main__.py`). Treat the first `docker build` as
  unverified until you run it on a machine with Docker.
- No `.dockerignore` exists yet, so `COPY . /app` copies `.git`, tests and docs into
  the image (larger image, no functional problem; `.gitignore` keeps `*.db` out).
- The container runs as uid 10001. With the named volume `inbox-data` Docker copies
  ownership correctly. With a **bind mount** instead, `chown 10001:10001 ./data`
  first or SQLite cannot write `/data/inbox.db`.
- The container deliberately passes `--no-mailgw`: publishing IMAP/SMTP from
  a container needs explicit TLS certificate material and app passwords
  (docs/29), so it is opt-in rather than a default.
- Compose does not pass any `INBOX_*` secrets; add them only via an untracked env
  file if you ever need fiat webhook verification (see §8).

---

## 3. Free public hosting options (no paid VPS needed)

| Option | Cost | Caveats |
|---|---|---|
| **Spare machine / Raspberry Pi on your LAN** | $0 | Most private option. Pi OS with Python ≥ 3.11 runs the app as-is (stdlib only). Reach it from outside via Tailscale (§4), not a public port. |
| **Oracle Cloud Always Free (ARM Ampere A1 VM)** | $0 on Always Free resources | Signup usually requires a payment card for identity verification (Always Free resources are not charged, but do not upgrade to Pay As You Go). ARM capacity varies by region; pick a home region with capacity. Bind to loopback and use Tailscale Serve or keep it private. |
| **GitHub Codespaces** | Free monthly core-hours + storage quota for personal accounts (see GitHub docs for current amounts) | A dev sandbox, not a server: it stops when idle and the forwarded port URL dies with the session. Forwarded ports are private by default (GitHub account login); do **not** set a port to Public — that bypasses all auth. Good for demos, not 24/7 mail. |
| **Fly.io free allowance** | May be $0 within the allowance | **May ask for a card** even to use the free allowance, and free allowances change — check current pricing first. Do not rely on it being free. |

Nothing here needs a paid VPS. For anything internet-facing, remember §0: the app
itself has no login, so "public hosting" should mean "private to my tailnet".

---

## 4. Free remote access without paying

1. **LAN only (default, safest).** Keep `--host 127.0.0.1` for the local machine, or
   `--host 0.0.0.0` on a trusted LAN. No internet exposure. Windows Firewall / router
   should not forward 8090.
2. **Tailscale free personal plan (recommended for remote access).** A private
   WireGuard tailnet between your devices; no public URL. Run Inbox bound to
   `127.0.0.1:8090`, install Tailscale on the host and your computer/phone, then use
   `tailscale serve` to proxy HTTPS inside the tailnet to the local port, e.g.
   `tailscale serve --bg 8090` (stop with `tailscale serve reset`).
   Only devices signed in to your tailnet can reach it, and Tailscale terminates TLS.
   Do not use `tailscale funnel` — Funnel publishes to the public internet.
3. **Cloudflare quick tunnel (free, no account) — NOT safe yet.** On a host with
   `cloudflared` installed: `cloudflared tunnel --url http://localhost:8090`. It needs
   no Cloudflare account and prints a random `https://<words>.trycloudflare.com` URL.
   **The tunnel adds no authentication itself**, the URL is public to anyone who has
   it, and quick tunnels are ephemeral. With the current code that means anyone with
   the URL can read the UI shell and — unless `INBOX_AUTH_KEYS` is set — call
   `/api/*` and `/mcp`. Enable signed-request auth first (export `INBOX_AUTH_KEYS`
   before starting the server) so `/api/*` and `/mcp` require a signed request;
   `/` (the HTML shell) and `/api/events` remain reachable without auth, so for a
   fully gated public deployment put Cloudflare Access or an authenticating proxy
   in front. The commented `inbox-tunnel` service in `docker-compose.yml` mirrors
   this command with the same warning.

**Phone setup (PWA install, K-9 Mail, zero-cost HTTPS):** the step-by-step Tailscale
Serve and Cloudflare quick-tunnel commands, the secure-context rule for PWA install,
the PWA-vs-K-9 comparison and the phone setup notes are in
[`docs/37-HTTPS-AND-PHONE-DEMO.md`](37-HTTPS-AND-PHONE-DEMO.md).

---

## 5. Free Nostr relays (verified reachable 2026-12-19)

Tested from this machine with the repo's client — use 2–3 at once for redundancy:

- `wss://relay.primal.net`
- `wss://relay.ditto.pub`
- `wss://relay.nostrcheck.me`
- `wss://relay.snort.social`
- `wss://relay.nostr.place`
- `wss://relay.nostr.info`

A raw TLS check on the same date also completed handshakes for all six. Others
commonly listed failed from this network and are **not** in the verified list:
`relay.damus.io` (TLS handshake failed), `nostr.band` / `relay.nostr.band` (timed
out), and `nos.lol` (failed with the repo's client from this network, even though a
bare TLS connect succeeded). Relays are free to use; treat any single relay as
unreliable and publish to several.

---

## 6. Free mail: what is and is not possible

- **There is no free way to get a real-domain inbox (legacy email: `you@yourdomain`)
  without owning a domain and a mail provider/relay.** SMTP to the public internet
  needs a domain with MX, SPF, DKIM and DMARC records plus a reachable relay.
- The **legacy email edge is the only piece that may cost money**: a domain is
  roughly ~$10/year (varies by TLD/registrar), and running chatmail/relay or a
  Stalwart sidecar (docs/29) needs a host — which can be the free VM from §3.
- **Nostr-only operation costs $0**: sealed MIMP envelopes over the free relays in
  §5, with the Inbox console reading what arrives. No domain, no mailbox rent.
- The IMAP/SMTP gateway is a LAN surface (TLS + app passwords, docs/29) - it is
  not internet mail.

---

## 7. Free payment rails for Paid Inbox

From `inbox/paid.py` / `docs/26-PAID-INBOX.md` (rails: `ledger`, `cashu`,
`abundance`, `fiat`, `x402`):

- **`ledger` (`LocalLedgerRail`)** — local escrow ledger, $0, no real money. The
  default rail for demos and tests; bid with `"rail": "ledger"`.
- **`cashu` (`CashuBondRail` over `postboxd.postage.RefundableBondEngine`)** — NUT-10
  bond semantics, verified against Nutshell 0.20.2 (docs/19). Free path: **self-host
  Nutshell** (MIT) locally and use its test/fake wallet or a test mint; test sats
  carry no monetary value and cost nothing.
- **`x402` (`X402Rail`)** — creates an x402-style HTTP 402 challenge (USDC on Base by
  default). The challenge/demo flow is free, but **real USDC settlement needs a
  facilitator and funds**, so it is not a zero-cost real-money rail.
- **`abundance` / `fiat`** — `AbundanceRail` settles on a local ledger with
  `pending_settlement` until an Abundance daemon (`ABUNDANCE_URL`) is configured;
  `fiat` (Stripe/Razorpay/Lemon Squeezy/Paddle) requires provider accounts and fees.
  Skip both for zero-cost operation.

---

## 8. Free backups

State lives in one SQLite file (plus `-wal` / `-shm` while running).

```bash
# Online-safe backup (works while the server is running) — Python stdlib only:
python -c "import sqlite3; s=sqlite3.connect('inbox.db'); d=sqlite3.connect('inbox-backup.db'); s.backup(d); d.close(); s.close()"

# If you have the sqlite3 CLI:
sqlite3 inbox.db ".backup 'inbox-backup.db'"

# Docker named volume:
docker run --rm -v machine-mail_inbox-data:/data -v "$PWD:/backup" python:3.12-slim \
  python -c "import sqlite3; s=sqlite3.connect('/data/inbox.db'); d=sqlite3.connect('/backup/inbox-backup.db'); s.backup(d); d.close(); s.close()"
```

(Check the volume name with `docker volume ls`; Compose prefixes it with the project
folder name.) A plain file copy of `inbox.db` is only consistent when the server is
stopped — otherwise copy `inbox.db`, `inbox.db-wal` and `inbox.db-shm` together or
use `.backup`. Backups are just files: keep copies on another disk, a USB stick, or
any free private storage. `*.db` is git-ignored, so backups never land in git by
accident.

---

## 9. Security checklist before exposing anything

- [ ] **Authentication:** export `INBOX_AUTH_KEYS` (signed-request auth in
      `inbox/auth.py`, roles viewer/approver/admin) before any public exposure, and
      put an authenticating TLS proxy in front for the HTML shell and
      `/api/events`, which are not covered by signed-request auth. The
      IMAP/SMTP gateway has its own TLS + app-password auth (docs/29).
- [ ] **Loopback bind:** keep the compose mapping `127.0.0.1:8090:8090` and the app
      default `--host 127.0.0.1`. Only change to `0.0.0.0` for a trusted LAN, and
      never alongside a router port-forward.
- [ ] **No public `/api` without auth:** without `INBOX_AUTH_KEYS`, `/api/*`,
      `/mcp`, `/api/webhooks/fiat`, `/api/x402/settle`, `/api/import` and
      `/api/reset` are all unauthenticated. Even with signed-request auth on,
      `/api/webhooks/*` stay exempt (provider HMAC), and `/` and `/api/events`
      remain open. `GET /healthz` is harmless; the rest are not.
- [ ] **Remote access:** prefer Tailscale Serve (private tailnet). Never Tailscale
      Funnel; a public quick tunnel is documented in
      `docs/37-HTTPS-AND-PHONE-DEMO.md` with its security warning.
- [ ] **Mail gateway:** pass `--no-mailgw` unless you need LAN IMAP/SMTP. When
      you do, run it with `--tls-cert/--tls-key` and per-device app passwords
      (docs/29); it refuses cleartext credentials by default. The Docker image
      disables it.
- [ ] **Secrets:** never commit `INBOX_*` env vars (today:
      `INBOX_STRIPE_WEBHOOK_SECRET`, `INBOX_RAZORPAY_WEBHOOK_SECRET`,
      `INBOX_FIAT_WEBHOOK_SECRET`, and provider keys used by `paid.py`). Keep them in
      an untracked env file or your shell; `.gitignore` does not ignore `.env` files,
      so do not create them inside the repo.
- [ ] **Rate limiting:** the built-in token bucket (50/s, burst 200, per IP) only
      slows floods; it is not authentication.
- [ ] **Backups:** take one before and after any exposure test (§8).

---

## 10. Validation log (2026-12-19)

- `python -c "import yaml; yaml.safe_load(open('docker-compose.yml'))"` → OK
  (PyYAML 6.0.3).
- `Dockerfile` read and checked against `inbox/__main__.py` flags — OK by
  inspection; **not built** because Docker was not installed on the validation machine.
- Native smoke test: `inbox serve --port 18090 --db <temp> --no-mailgw` →
  `/healthz` 200, `/` 200.
- Relays: TLS handshakes OK for all six listed in §5; `relay.damus.io`,
  `nostr.band`, `relay.nostr.band` failed; `nos.lol` handshook at TLS level but is
  reported failing with the repo's client.
