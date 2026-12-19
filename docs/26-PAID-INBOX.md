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
| `abundance` | `AbundanceRail` | HODL escrow / x402 via the Abundance daemon (`abundance serve`, `/api/bank/escrows`, `:id/advance`); pending settlement when no daemon is configured |
| `fiat` | `FiatInvoiceRail(provider)` | Card/bank invoice via **Stripe**, **Razorpay**, **Lemon Squeezy** or **Paddle**; webhook `mark_paid(invoice_id)` moves the bid into escrow; payout/on-ramp converts to sats |

### Abundance rail (crypto)

Abundance (Apache-2.0, `D:\Projects\Public\abundance`) is the agent payment-policy
daemon: budgeted wallets, spending caps, dual-signature approval, x402 V2 on Base,
AP2 mandates, MPP, LND HODL. `postboxd/abundance_escrow.py` already has
`AbundanceHodlClient` (health, create escrow, state, advance) and a HODL
fallback. Wiring: a bid creates an Abundance escrow for the recipient; close
captures via `advance`; refund releases; slash cancels. For HTTP-style priority
the x402 exact/upto scheme is the natural rail (USDC on Base).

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
POST /api/price   {"recipient":"operator@acme.mimp","base_price_sats":100,"auction":true,"slots":3}
POST /api/bid     {"thread_id":"th-002","sender":"cnc-01@acme.mimp","amount_sats":250,"rail":"ledger"}
POST /api/auction/close {"recipient":"operator@acme.mimp"}
GET  /api/price?recipient=operator@acme.mimp
GET  /api/bids
```

## 5. Pending

- Live wiring of `AbundanceRail` and `FiatInvoiceRail` webhooks against real
  provider credentials (the interfaces and tests are in place).
- Recipient withdrawal/settlement bookkeeping and receipts.
- UI for setting a recipient policy (currently default policy + bid controls).
