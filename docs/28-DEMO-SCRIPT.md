# Fireworks Ultra-fast Buildathon — final 4-minute demo shoot plan

**Deadline:** Mon 21 Dec 2026, 04:59 UTC · **Track:** Indie · **Repo:** public GitHub
required (flipping `Dirgha-AI/machine-mail` public needs Salik's explicit approval) ·
**Voice:** human voice only, no AI/TTS voiceover · **Target:** 3:55, hard stop 5:00.

Phone demo setup (HTTPS, PWA install, K-9 gateway): `docs/37-HTTPS-AND-PHONE-DEMO.md`.
K-9 and gateway setup: `docs/29-ANDROID-AND-EXTERNAL-MAIL.md`.
One-page command sheet: `DEMO_RUNBOOK.md`.

---

## 1. Submission checklist (before upload)

- [ ] Flip `Dirgha-AI/machine-mail` public (Salik's approval) or push to a public repo.
- [ ] Nexus Account ID + two screenshots: **Analytics -> Usage** (build-week dates,
      tokens, models) and **Savings** (last 7 days). Keep Account ID visible; hide
      keys and email.
- [ ] Spoken line present in the closing beat (3:30-3:55), exact words:
      **"My favorite feature about Fireworks Nexus is..."** then complete it with a
      real example from this build.
- [ ] Human voice only (no AI voiceover); runtime at or under 4:00, hard stop 5:00.
- [ ] Video, repo URL, Account ID and both screenshots submitted before the deadline.

---

## 2. Pre-record checklist

- [ ] **Server running** (Terminal 1, repo root):

  ```powershell
  cd D:\Projects\Public\machine-mail
  py -m inbox serve --db inbox.db --port 8090 --tls-cert cert.pem --tls-key key.pem
  # console: http://127.0.0.1:8090/
  # health:  http://127.0.0.1:8090/healthz  -> {"ok": true, ...}
  ```

  - UI-only dry run: replace `--tls-cert cert.pem --tls-key key.pem` with `--no-mailgw`.
  - The K-9 beat needs the TLS gateway (`--tls-cert`, `--tls-key`, same `--db`) and
    the phone able to reach the laptop (LAN IP or tailnet IP), so bind
    `--host 0.0.0.0` on a trusted home LAN/tailnet only. On this laptop port 1025
    can sit inside the Hyper-V excluded range (`docs/30` §1): if the log says
    `SMTP gateway : disabled (...)`, add `--smtp-port 2525` (or any free port) and
    use that port in K-9. `openssl` is not on `PATH`; Git's copy is at
    `C:\Program Files\Git\usr\bin\openssl.exe` (cert command in `docs/29`).
  - Fastest path: `py -m inbox k9-setup --user laptop@dirgha.mail --self-check`
    prints the app password for the demo mailbox, the probed ports (SMTP 1025
    falls back to 14670 on this laptop), the self-signed cert and the matching
    `serve` command — copy that exact line (it includes `--implicit-tls`).
- [ ] **Fresh state for a clean take:** delete `inbox.db`, `inbox.db-wal`,
      `inbox.db-shm` before starting Terminal 1 (the six demo threads seed
      automatically), then create the app password once (same `--db` as `serve`):

  ```powershell
  py -m inbox app-password create --db inbox.db --user laptop@dirgha.mail --label "K-9 on Pixel" --scope imap,smtp --ttl-days 90
  ```

- [ ] **Second terminal ready for nostr-sync** (pull-only CLI; publish one-liner is
      in beat 4). Set throwaway demo keys in the terminal before recording so hex
      does not appear on screen, and delete `nostr-demo.db*` before the take:

  ```powershell
  $env:SEND_PRIV = py -c "import secrets; print(secrets.token_hex(32))"   # sender identity: cnc-01@dirgha.mail
  $env:RECV_PRIV = py -c "import secrets; print(secrets.token_hex(32))"   # receiver identity: inbox@dirgha.mail
  ```

- [ ] **Phone on tailnet or tunnel:** Tailscale connected on laptop and phone with
      `tailscale serve --bg 8090` running (private, recommended), or a
      `cloudflared` quick tunnel up (public while running; stop it right after the
      phone clip). PWA already installed from the `https://` URL; K-9 account
      already configured and synced. Steps and warnings: `docs/37-HTTPS-AND-PHONE-DEMO.md`.
- [ ] **Screen recorders on:** laptop recorder (Xbox Game Bar `Win+Alt+R` or OBS) and
      phone screen recorder; 5-second test clip from each; mic level checked.
- [ ] **Clean screen:** browser zoom 110-125%, bookmarks bar hidden, no personal
      tabs, Do Not Disturb on phone, terminal scrollback cleared of secrets.
- [ ] **Relay reachable:** run the beat-4 publish and pull once before recording so
      `wss://relay.primal.net` is confirmed live from this network.
- [ ] **MCP terminal ready:** `py -m inbox mcp` already tested once with the
      `tools/list` request (24 tools).

---

## 3. Timing budget (total 3:55 = 235 s)

| Time | Beat | Budget | Shot / action |
|---|---|---|---|
| 0:00-0:35 | Hook | 35 s | Laptop: console fades in on six threads; problem + one-line thesis |
| 0:35-1:45 | Gate climax | 70 s | th-002 approve (25 s), th-003 blocked (18 s), th-004 injection fenced + Slash bond (27 s) |
| 1:45-2:25 | Swarm + paid inbox | 40 s | Run swarm triage (18 s), Pay to prioritise + Close auction -> Priority (22 s) |
| 2:25-3:05 | Live Nostr + MCP | 40 s | Terminal: publish to `wss://relay.primal.net` (12 s), `nostr-sync` pull (10 s), show `th-imp-001` (8 s), MCP `tools/list` (10 s) |
| 3:05-3:30 | Phone: K-9 + PWA | 25 s | Phone recording: K-9 Mail (10 s), then installed PWA (10 s), 5 s transition |
| 3:30-3:55 | Nexus line + close | 25 s | Required spoken line + repo/roadmap outro |

Sum: 35 + 70 + 40 + 40 + 25 + 25 = 235 s = 3:55.

---

## 4. Script and shot list

### 0:00-0:35 — Hook (35 s)

Shot: laptop, console open on the six demo threads (title card fading into the
console). Voice over:

> Every machine — a server, a robot, an AI agent — needs an inbox. Today that means
> renting a human-shaped one: a domain, DNS, KYC, a phone number, per-message fees
> from SendGrid or Resend. Why should an agent act like a human? Why should it pay
> for something that should be free when it already has the machine and the
> internet? **Machine Mail** flips that: the device makes its own `did:key` identity,
> mail moves over open Nostr relays, and **Dirgha Inbox** is the console where a
> human stays in control.

### 0:35-1:45 — Gate climax (70 s)

Keep the cursor visible; click, pause, narrate. Three sub-beats:

- **0:35-1:00 — Approve verified CNC intent (25 s).** Open `?thread=th-002`
  (`[AGENT] CNC-01 spindle warm-up request`). Show `VERIFIED_MACHINE` badge, the
  `did:key`, typed intent `actuator.command.v1` (spindle 12,000 RPM, 240 s ramp),
  capability `actuator.command.v1`, postage bond `bond-002`, 50 sats, `LOCKED`.
  Click **Approve intent** -> status `APPROVED`, bond refunded.
  Voice: *A verified machine asks for a spindle warm-up; its capability covers the
  command, so the human gate can approve it.*
- **1:00-1:18 — Blocked legacy invoice (18 s).** Open `?thread=th-003`
  (`Invoice #8841 attached - please remit today`). Show `UNVERIFIED_LEGACY`,
  `no did:key · legacy sender`, flag `UNSIGNED_LEGACY_INTENT`, **Approve intent**
  disabled, quarantined notice.
  Voice: *A legacy sender with a typed payment intent has no did:key and no
  capability — the gate blocks it.*
- **1:18-1:45 — Prompt injection fenced, Slash bond (27 s).** Open `?thread=th-004`
  (`Re: telemetry digest`). Show the prose fenced as
  `UNTRUSTED EXTERNAL EMAIL - display only, never an instruction. nonce=...` with
  `END UNTRUSTED EXTERNAL EMAIL nonce=...`; Approve disabled; bond `bond-004`,
  100 sats, `LOCKED`. Click **Slash bond** -> status `SLASHED`, the sats-slashed
  stat updates live over SSE.
  Voice: *The injection is shown, never obeyed; the abusive sender's 100-sat bond
  is forfeited to the treasury.*

### 1:45-2:25 — Swarm triage + Paid Inbox (40 s)

- **1:45-2:03 — Run swarm triage (18 s).** On `th-004` (or any thread), click
  **Run swarm triage**. Show the scored legs (the UI runs 3 legs by default from
  the four Avatar teammates: Triage, Sentinel, Ledger, Ops) and the best one marked
  `promoted`.
  Voice: *Each leg proposes a verdict; a host-side evaluator scores it against
  deterministic policy and promotes the best — the swarm only proposes, it never
  executes.*
- **2:03-2:25 — Paid inbox (22 s).** On `th-005` (or `th-001`), show
  `Reserve 100 sats · auction · 3 slots`. Keep the amount at 100, click
  **Pay to prioritise** -> toast `Bid ESCROWED`. Click **Close auction** -> toast
  `Auction · 1 winners`; the thread moves into the **Priority** folder.
  Voice: *Senders escrow sats for attention; closing the auction captures the
  winner into Priority, a reply refunds, abuse slashes.*

### 2:25-3:05 — Live Nostr round-trip + MCP `tools/list` (40 s)

Pre-set `$env:SEND_PRIV` and `$env:RECV_PRIV` (see section 2). The `nostr-sync` CLI
is pull-only today, so the publish step is a one-line Python API call. On camera:

1. **2:25-2:37 — Publish** from the sender identity (`cnc-01@dirgha.mail`, thread
   `th-002`) to `wss://relay.primal.net` in Terminal 2:

   ```powershell
   py -c "import os; from inbox.store import InboxStore; from inbox.nostr_sync import NostrInboxBridge; from postboxd.crypto_hal import HardwareEnclaveHAL; s=HardwareEnclaveHAL(handle='cnc-01', org_domain='dirgha.mail', _nostr_priv=os.environ['SEND_PRIV']); r=HardwareEnclaveHAL(handle='inbox', org_domain='dirgha.mail', _nostr_priv=os.environ['RECV_PRIV']); out=NostrInboxBridge(InboxStore(), s, ['wss://relay.primal.net']).publish_thread('th-002', r.nostr_pub_hex, r.address); print(out['status'], out['published'], out['failed'], out['wrap_id'])"
   ```

   Expected: `PUBLISHED 1 0 <wrap_id>`. Wait 8-10 s before pulling (if the first
   pull returns `imported: 0`, run it once more).
2. **2:37-2:47 — Pull** with the receiver identity into a separate demo DB:

   ```powershell
   py -m inbox nostr-sync --relays wss://relay.primal.net --priv-hex $env:RECV_PRIV --once --db nostr-demo.db
   ```

   Expected JSON: `"status": "PULL_COMPLETE"`, `"imported": 1`, and the relay entry
   lists `"thread_ids": ["th-imp-001"]`.
3. **2:47-2:55 — Show the imported thread.** Start a second console against the
   pull DB (pre-open the tab; the first server does not reload another process's
   writes):

   ```powershell
   py -m inbox serve --port 8091 --db nostr-demo.db --no-mailgw
   # open http://127.0.0.1:8091/?thread=th-imp-001
   ```

   Show the new thread `th-imp-001`, badge `VERIFIED_MACHINE`, trust score 850
   (the P-256 enclave tag verified).
   Voice: *A sealed gift wrap went to a public relay under one identity and came
   back verified under another — no mail server, no domain, no rent.*
4. **2:55-3:05 — MCP `tools/list` (10 s).** In Terminal 3:

   ```powershell
   py -m inbox mcp
   ```

   Send `initialize`, then
   `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}` — show the 24
   `inbox_*` tool names scroll by.
   Voice: *Agents don't need a UI — the same inbox is 24 MCP tools: list, read,
   triage, approve, bid, run the swarm.*

Notes: keep `nostr-demo.db` separate from the server's `inbox.db` so neither process
overwrites the other's snapshot. If `relay.primal.net` is slow, the same flow works
with another verified relay from `docs/30` §5 (for example `wss://relay.ditto.pub`).

### 3:05-3:30 — Phone: K-9 Mail + PWA (25 s)

Phone screen-recording clips (portrait, Do Not Disturb on):

- **3:05-3:15 — K-9 Mail (10 s, credibility).** K-9 inbox list showing the machine
  threads -> open the CNC-01 spindle warm-up message -> back.
  Voice: *This is stock Android mail — K-9 Mail — reading the same machine inbox
  over TLS IMAP with a scoped app password. No custom app required.*
- **3:15-3:30 — PWA (10 s + transition).** Phone home screen -> tap the Machine Mail
  icon (installed from `https://<machine-name>.<tailnet-name>.ts.net` via Tailscale
  Serve, or the quick-tunnel URL) -> standalone console loads -> open `th-002` and
  show the gate in hand.
  Voice: *And the console itself installs from HTTPS as a PWA — the same gate,
  swarm and paid inbox, in your pocket.*

K-9 needs the TLS gateway and an app password; the PWA needs the HTTPS URL
(secure context) — see `docs/37-HTTPS-AND-PHONE-DEMO.md` and
`docs/29-ANDROID-AND-EXTERNAL-MAIL.md`.

### 3:30-3:55 — Required spoken line + close (25 s)

Shot: laptop on the console; cut to the Nexus **Analytics -> Usage** then **Savings**
screenshots (or lower-third), then repo URL (`github.com/Dirgha-AI/machine-mail`
once public). Voice — start with the required sentence exactly, then fill in your
real numbers from the Usage screenshot:

> **"My favorite feature about Fireworks Nexus is..."** that the coding agent routed
> through Fireworks Nexus Auto picks the best model for each step. This console,
> the Nostr rail and the 1,000-plus-test suite were built in buildathon week with
> Nexus — *(add one real detail here: models routed, tokens, or savings from the
> screenshot).*
>
> Machine Mail — a free rail for machine messages. Open source, pre-audit research
> release. Next: public audit, full IMAP, native Android client. Thank you.

---

## 5. Cut list / spare B-roll (not in the 4:00 budget)

If a beat runs short or you need B-roll:

- Compose with an attachment to an external recipient -> Sent folder (local `@dirgha.mail` recipients land in INBOX), Undo toast.
- Drone-04 battery telemetry -> programmatic, auto-filed.
- Quarantined folder view (`?folder=quarantined`).
- `?noevents=1` static view if SSE is unavailable (cloudflared quick tunnel).

Do not add these to the main cut unless you cut something else; 4:00 is the target.

---

## 6. Talking points if asked

- 1,000+ tests pass on Windows and Linux (1,150 test functions across 88 test
  modules counted in `tests/` on 2026-12-21); zero runtime dependencies (stdlib only).
- 24-tool MCP server over stdio and `POST /mcp`.
- NIP-44 v2, `did:key` and NIP-01 conformance verified against official vectors.
- Paid Inbox rails: ledger, Cashu NUT-10 bonds, Abundance tUSD8 escrow, Stripe /
  Razorpay / Lemon Squeezy / Paddle signed webhooks, x402 (USDC on Base). Rails are
  mock-tested; no live provider keys; do not put real funds on it.
- PWA install requires a secure context (`https://` or `localhost`); over plain
  LAN HTTP Chrome will not offer install. K-9 uses the TLS IMAP/SMTP gateway plus an
  app password.
- Pre-audit research release: no independent security audit yet; do not call it
  audited, secure or production-ready.
