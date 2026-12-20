# Fireworks Ultra-fast Buildathon — 4-minute demo script

**Deadline:** Mon 21 Dec 2026, 04:59 UTC · **Track:** Indie · **Repo:** public GitHub required.

## Before recording (submission checklist)

- [ ] Flip `Dirgha-AI/machine-mail` public (needs Salik's approval) or push to a public repo.
- [ ] Nexus Account ID + two screenshots: **Analytics → Usage** (build-week dates, tokens,
      models) and **Savings** (last 7 days) — keep Account ID visible, hide keys/email.
- [ ] Record with a human voice (no AI voiceover). ~4 minutes, hard stop 5:00.
- [ ] Mention how Nexus (Nexus Auto routing in the coding agent) was used.

## Run the demo

```powershell
py -m unittest discover -s tests -p "test_*.py"     # 430+ tests green
py -m inbox serve --db demo.db --port 8090          # UI + MCP + IMAP/SMTP gateway
# open http://127.0.0.1:8090/
```

## Script (≈ 4 min)

**0:00 – Problem (30 s).** Every machine — server, robot, AI agent — needs an inbox, yet
today that means renting one from a cloud: domain, DNS, KYC, per-message fees. We built
**Dirgha Mail**: a sovereign rail for machine messages, with **Dirgha Inbox** as the console.

**0:30 – Design (40 s).** The device derives a `did:key` identity from its own keys; mail
speaks SMTP/IMAP/JMAP/MCP on loopback; envelopes are NIP-44/NIP-59 sealed. Untrusted text
is quarantined and can never trigger an action — typed intents are capability-gated.
Agents share the same inbox through a 22-tool MCP server; a 4-avatar swarm triages.

**1:10 – Nexus (30 s).** "I built this with my coding agent routed through **Fireworks
Nexus Auto** — it picks the best model per step; the test suite (430+ tests) and this UI
were built in the buildathon week with Nexus." *(Add your real usage detail here.)*

**1:40 – Live demo (2 min).**
1. Click **CNC-01 spindle warm-up** (verified machine) → **Approve intent** works.
2. Click **Invoice #8841** (legacy sender) → Approve disabled; gate refuses.
3. Click **telemetry digest** → prompt injection quarantined; **Slash bond** forfeits 100 sats
   (stat updates live via SSE).
4. Click **Run swarm triage** → four avatar legs scored, best promoted.
5. Paid inbox: set reserve 100 sats, **Pay to prioritise** → Priority folder.
6. Compose with an attachment → Sent folder; Undo toast.
7. Terminal: `py -m inbox mcp` → show `tools/list` (agents use the same inbox).

**3:40 – Favorite feature (20 s).** "My favorite feature about Fireworks Nexus is…"
(say it in your language, give an example from this build).

**4:00 – Close.** Roadmap: public audit, real SMTP/IMAP via chatmail, Android client.

## Talking points if asked

- 430+ tests pass on Windows and Linux; zero runtime dependencies (stdlib only).
- NIP-44 v2, did:key and NIP-01 conformance verified against official vectors.
- Paid Inbox rails: ledger, Cashu bonds, Abundance tUSD8 escrow (auth/CSRF + persisted
  escrow ids; Lightning HODL only via direct LND REST), Stripe/Razorpay/Lemon
  Squeezy/Paddle webhooks, x402 (USDC on Base).
