# Paid Inbox — gated priority access (Earn.com-style)

**Date:** 2026-12-19 · Code: `inbox/paid.py` · Tests: `tests/test_inbox_paid.py`

## 1. Research: how paid inboxes have been built

| Model | What it was | What we take |
|---|---|---|
| **Earn.com** (21.co → Earn.com, acquired by Coinbase 2018) | Recipients set a BTC price per message; unknown senders paid to reach the inbox; users also earned BTC for replying and for micro-tasks. "Turn your email address into dollars." | Recipient-set price per message; paid message lands in the inbox; paid replies |
| **BitBounce** (2017, crypto) | Email paywall: unknown senders pay a crypto fee; recipients get paid; known senders exempt. | Free-sender allowlist; fee paid to recipient |
| **Attention bonds** (Fahlman; "An Economic Answer to Unsolicited Communication"; "Markets for attention: will postage for email help?") | Unknown sender escrows a bond; recipient can claim it or refund it; an ignored bond is returned after a timeout. | Escrow → capture (read/reply) | refund on reply | release on timeout | slash on abuse |
| **CentMail** (charity stamps) | Sender attaches a small stamp whose value goes to charity if the mail is read. | Optional donation/slash destination (treasury) |
| **Priority-slot auctions** (generalized second-price, reserve = recipient price) | When more paying senders than priority slots arrive, the top bids win the slots; losers are refunded. | Auction mode with `slots`, `window_seconds`, reserve price |

## 2. Design (implemented in `inbox/paid.py`)

```
recipient policy: base_price_sats (reserve), auction on/off, slots, window_seconds,
                  free_senders, refund_on_reply
sender bid:       hold(amount) on a rail  ->  ESCROWED
fixed price:      amount >= reserve  ->  capture  ->  PRIORITY (recipient paid)
auction:          bids in window ranked by amount desc (ties: earliest);
                  top `slots` captured -> PRIORITY; rest released -> REFUNDED
outcomes:         acknowledge -> capture (paid for attention)
                  refund_on_reply -> release (sender refunded)
                  slash -> forfeited to treasury
```

Threads in `PRIORITY` appear in the **Priority** folder; stats expose
`priority` and `paid_sats`. Agents reach it through MCP:
`inbox_get_price_policy`, `inbox_set_price_policy`, `inbox_place_bid`,
`inbox_close_auction`, `inbox_list_bids`.

## 3. Payment rails (crypto and fiat)

| Rail | Implementation | Notes |
|---|---|---|
| `ledger` | `LocalLedgerRail` | In-memory escrow; tests/demo |
| `cashu` | `CashuBondRail` over `postboxd.postage.RefundableBondEngine` | NUT-10 bond semantics; verified against Nutshell 0.20.2 (docs/19) |
| `abundance` | `AbundanceRail` → `AbundanceBackend` / legacy `AbundanceHodlClient` name | Live when `ABUNDANCE_URL` is set: `hold` = `POST /api/bank/escrows` (tUSD8 70/20/10 escrow, **not** a Lightning HODL invoice), `capture` = `advance settle`, `release` = `advance refund`. Sends auth/CSRF headers, persists the escrow-id mapping in SQLite, and is idempotent per `bid_id` via `Idempotency-Key`. Without a daemon it settles on a local ledger with `pending_settlement` |
| `fiat` | `FiatInvoiceRail(provider)` | Card/bank invoice via **Stripe**, **Razorpay**, **Lemon Squeezy** or **Paddle**. Stripe (`Stripe-Signature`, `t=…,v1=…`, 300 s tolerance) and Razorpay (`X-Razorpay-Signature`) webhooks are verified with HMAC-SHA256 and mark the invoice paid; fiat bids stay `ESCROWED` until the webhook arrives |

Webhook endpoint: `POST /api/webhooks/fiat?provider=stripe|razorpay` reads the raw body,
verifies the signature with `INBOX_STRIPE_WEBHOOK_SECRET` / `INBOX_RAZORPAY_WEBHOOK_SECRET`
(or `INBOX_FIAT_WEBHOOK_SECRET`), and marks the referenced invoice paid
(401 on bad signature, 400 on unknown invoice, 500 when no secret is configured).

### Abundance rail (crypto)

Abundance (Apache-2.0, `D:\Projects\Public\abundance`) is the agent payment-policy
daemon: budgeted wallets, spending caps, dual-signature approval, x402 V2 on Base,
AP2 mandates, MPP, LND HODL. The daemon's HTTP escrow surface
(`POST /api/bank/escrows`) is a **tUSD8 70/20/10 escrow**, not a Lightning HODL
invoice; the Lightning HODL module in Abundance is library-only (direct LND REST
is the separate optional path in `postboxd/abundance_escrow.py`).

`postboxd/abundance_backend.py` (`AbundanceBackend`) is the hardened HTTP
adapter used by the legacy `AbundanceHodlClient` name and by `AbundanceRail`:

- **Auth / CSRF:** sends `x-api-key` or `Authorization: Bearer <token>`, plus
  `X-CSRF-Token` and the `XSRF-TOKEN` double-submit cookie on state-changing
  requests. Credentials come from constructor args or `ABUNDANCE_API_KEY` /
  `ABUNDANCE_BEARER_TOKEN` / `ABUNDANCE_CSRF_TOKEN`.
- **Health / readiness:** `health()` probes `GET /api/health`; `readiness()`
  returns a structured ready/unavailable result without raising.
- **Retry-safe authorize:** `authorize_spend()` maps to the policy-gated tUSD8
  escrow lock, requires an `idempotencyKey`, sends `Idempotency-Key`, and caches
  the decision locally so replay returns the original escrow id while a reused
  key with a different action is refused (`IDEMPOTENCY_CONFLICT`). Transport
  retries reuse the same key.
- **Fail-closed errors:** 401/403/400 responses and timeouts are mapped to
  machine-readable reason codes (`AUTH_REQUIRED`, `CSRF_TOKEN_INVALID`,
  `INSUFFICIENT_BALANCE`, `POLICY_DENIED`, `PAYEE_NOT_ALLOWED`, `CAP_EXCEEDED`,
  `KILL_SWITCH_ACTIVE`, `TIMEOUT`, `DAEMON_ERROR`, ...). Denied/timeout results
  carry `debit: false`, `escrowId: null` and a human `reason`; no local balance
  moves and no escrow is created.
- **AP2 mandates (`ap2/0.2` shape):** `issue_mandate()` / `verify_mandate()`
  plus `FixtureAp2MandateProvider` / `FixtureAp2MandateSigner` for mock tests
  (`tests/fixtures/ap2_mandate_v02.json`). The fixture signature is HMAC-SHA256
  and is **not** EIP-712 wire verification; production callers inject a real
  verifier or let the daemon verify `X-AP2-Mandate`. Coverage checks mirror the
  daemon's refusal codes (expired, payee/asset/chain/escrow mismatch, amount
  ceiling, one-time nonce reuse).

Wiring: a bid creates an Abundance tUSD8 escrow for the recipient; the
`escrow_id` mapping is persisted in the SQLite snapshot and restored on reopen;
close captures via `advance`; refund releases; slash settles to the treasury.
Terminal rail operations are once-only per bid. For HTTP-style priority the
x402 exact/upto scheme is the natural rail (USDC on Base).

### Fiat rail (cards / banks)

- **Stripe** (global cards), **Razorpay** (India UPI/cards), **Lemon Squeezy** /
  **Paddle** (merchant of record for global SaaS) create an invoice for the bid;
  the provider webhook marks it paid; the recipient is settled in sats via a
  provider payout or a Lightning on-ramp (**Strike**, **OpenNode**, **BTCPay
  Server** self-hosted, **MoonPay/Transak/Ramp** on-ramps).
- The rail is deliberately an interface: no provider keys live in the repo, and
  the invoice object carries `provider`, `amount_sats`, `invoice_id`.

## 4. How to use (API / MCP)

```http
POST /api/price   {"recipient":"laptop@dirgha.mail","base_price_sats":100,"auction":true,"slots":3}
POST /api/bid     {"thread_id":"th-002","sender":"cnc-01@dirgha.mail","amount_sats":250,"rail":"ledger"}
POST /api/auction/close {"recipient":"laptop@dirgha.mail"}
GET  /api/price?recipient=laptop@dirgha.mail
GET  /api/bids
```

## 5. Status and pending

Done (2026-12-19): engine + auctions + four rails (`ledger`, `cashu`, `abundance`,
`fiat`), live Abundance escrow wiring with a mock-daemon test, Stripe/Razorpay
webhook signature verification and `/api/webhooks/fiat`, store/HTTP/MCP/UI
integration, UI policy form.

Done (Wave C): x402 rail (`X402Rail`, 402 challenge + `mark_settled`), Lemon Squeezy
(`X-Signature`) and Paddle (`Paddle-Signature: ts=…;h1=…`) webhook verification,
earnings summary + `withdraw` with receipts (`/api/earnings`, `/api/withdraw`),
Avatar budgets with over-budget refusal (409).

Done (PAY3, 2026-12-19): `AbundanceBackend` auth/CSRF headers, readiness probe,
timeout + idempotent authorize with fail-closed reason mapping, AP2 fixture
issue/verify, legacy `AbundanceHodlClient` fixed to send headers and persist
escrow ids, idempotent bids, tUSD8-escrow vs Lightning-HODL labels corrected,
and no synthetic bolt11 invoice is fabricated when no LND backend is configured.
Mock daemon tests enforce 401 without headers and 403 without CSRF
(`tests/test_abundance_backend.py`, `tests/test_abundance_wiring.py`).

Pending:
- Real provider credentials to run against live Stripe/Razorpay/Abundance/x402
  endpoints (interfaces and mock tests are in place).
- Real EIP-712 AP2 signature verification (fixture signer is test-only) and a
  real facilitator for x402 settlement on Base.
