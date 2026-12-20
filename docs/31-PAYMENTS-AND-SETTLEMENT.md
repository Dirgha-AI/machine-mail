# Payments and Settlement (MM12)

Date: 2026-12-19 · Code: `postboxd/payments/` · Tests: `test_cashu_wallet.py`,
`test_payment_receipts.py`, `test_payment_settlement.py`,
`test_payment_dry_run.py`, `test_postage_live.py` (skipped by default).

This document covers the Cashu (Nutshell) wallet-shaped client, the Abundance
HODL settlement adapter, signed settlement receipts, idempotent settlement and
the offline dry run. It complements `docs/19-CASHU-INTEROP.md`, which covers the
refundable-bond NUT-10/11 condition tree against a real mint.

## What is implemented

| Piece | Where | Behaviour |
|---|---|---|
| Cashu client | `payments/cashu_wallet.py` `CashuMintClient` | `GET /v1/info`, `/v1/keysets`, `/v1/keys[/id]`; `POST /v1/mint/quote/bolt11`, `GET /v1/mint/quote/bolt11/{id}`, `POST /v1/mint/bolt11`, `POST /v1/swap`, `POST /v1/checkstate` - every call goes through an injectable transport |
| Cashu wallet | `CashuWallet` | mint quote → mint → send → receive → swap; real BDHKE blind/unblind (`B_ = Y + rG`, `C = C_ - rK`) using the repo's secp256k1; `input_fee_ppk` honoured on swap/receive |
| Token verification | `CashuWallet.verify_token` | Offline. Structure, amounts, known keysets and curve points always; NUT-12 DLEQ when the mint supplied it (cryptographic `C == kY` check); otherwise an explicit `keyset-only` level saying it is limited |
| Double spend | `CashuWallet.receive` | Local spent-secret replay check, then the mint's `SPENT` (raises `CashuDoubleSpendError`) or `PENDING` (`CashuPendingError`) states before any swap |
| Settlement adapter | `payments/settlement.py` `AbundanceHodlBackend` | Maps create/settle orders onto the existing `AbundanceHodlClient` daemon surface (`POST /api/bank/escrows`, `POST /api/bank/escrows/:id/advance`); amount in sats for the receipt, `amount_tusd8` for the daemon escrow |
| Network guard | `AbundanceSettlement`, `AbundanceHodlBackend` | Testnet by default. `mainnet` raises `MainnetRefused` unless explicitly allowed; when allowed it emits the loud `MAINNET_WARNING` (and `python -m postboxd.payments --mainnet` prints it in a banner) |
| Idempotency | `AbundanceSettlement.settle` | One settlement per idempotency key: replays return the *same* signed receipt without calling the backend; an order settled under a different key (or a key reused for another order) raises `SettlementConflict` |
| Receipts | `SettlementReceipt`, `SignedSettlementReceipt` | Canonical JSON (sorted keys, no whitespace) signed with Ed25519; includes order id, amount, unit, mint/venue, method, network, settled time, payment hash, preimage *hash* (never the preimage), payer/payee and a `dry_run` flag; `verify_receipt` also accepts a trusted public key |
| Ed25519 | `payments/ed25519.py` | From-spec RFC 8032 implementation, stdlib only, checked against the RFC test vectors. Not constant-time - receipt keys only |
| Dry run | `python -m postboxd.payments` / `run_dry_run` | Full Cashu + settlement flow against the in-memory `DryRunMintTransport` and `DryRunBackend`; prints the plan, a verified receipt, and the replay/double-spend outcomes; no sockets |

## Honest limits

- Token format support is V3 `cashuA` (JSON). V4 `cashuB` (CBOR) is rejected
  with an explicit `CashuUnsupportedTokenError` rather than mis-parsed.
- Without DLEQ there is no offline way to check a proof against the mint key;
  `verify_token` says so (`level == "keyset-only"`) and `receive` always
  confirms with the mint. DLEQ verification follows NUT-12
  (`e = SHA-256(R1 || R2)`); it has been exercised against the in-repo fixture,
  not yet against a live Nutshell mint.
- The pure-Python secp256k1/Ed25519 maths is not constant-time.
- The Abundance daemon escrows tUSD8 and settles by escrow id; the Lightning
  HODL module in Abundance is a library without an HTTP route (see
  `abundance_escrow.py` docstrings). The receipt records both the sats amount
  and the daemon-side order id, plus the preimage hash.
- Idempotency state is in-process. A restart forgets it; a production
  deployment must persist `idempotency key -> receipt` (e.g. in SQLite) to keep
  replay protection across restarts.
- Dry-run receipts are signed with a fixed demo key and carry
  `"dry_run": true`; they prove the tooling works, not that anything settled.

## Commands

```bash
# Offline dry run (default: testnet settings, no network, no funds)
python -m postboxd.payments
python -m postboxd.payments --amount-sats 64 --json

# Mainnet is opt-in and loud (still a dry run - no funds move here)
python -m postboxd.payments --mainnet

# Targeted tests (no network)
python -m unittest discover -s tests -p "test_cashu_wallet.py" -v
python -m unittest discover -s tests -p "test_payment_*.py" -v
```

## Live testnet checklist (manual, never in CI)

Prerequisites: a **testnet** Cashu mint (a local Nutshell with the FakeWallet
backend auto-pays quotes) and, for the settlement leg, an Abundance daemon in
sandbox/settlement mode. Do not use mainnet for this checklist.

1. Start a throwaway Nutshell mint (see `docs/19-CASHU-INTEROP.md` for the
   exact env: `MINT_BACKEND_BOLT11_SAT=FakeWallet`, random
   `MINT_PRIVATE_KEY`, temp `MINT_DATABASE`, `MINT_INPUT_FEE_PPK=0`):
   `python -m cashu.mint --host 127.0.0.1 --port 3338`.
2. Run the live Cashu test:
   `MIMP_CASHU_LIVE_MINT=http://127.0.0.1:3338 python3 -m unittest discover -s tests -p "test_postage_live.py" -v`
   Expected: info/keys pass; the quote auto-pays; 8 sats minted; send and
   receive succeed; replaying the token raises a double-spend error.
3. Start the Abundance daemon (`abundance serve`, sandbox mode) and export the
   entity/payer ids. Then settle a small order from a REPL:

   ```python
   from postboxd.abundance_escrow import AbundanceHodlClient
   from postboxd.payments import AbundanceHodlBackend, AbundanceSettlement, verify_receipt

   backend = AbundanceHodlBackend(
       AbundanceHodlClient("http://127.0.0.1:3000"),
       network="testnet",
       entity_id="<entity>",
       payer_agent_id="<agent>",
       settlement_mode="sandbox",
   )
   settlement = AbundanceSettlement(backend, network="testnet")
   order = settlement.create_order(
       amount=1000, unit="sat", mint="lightning",
       order_id="ord_live_1", amount_tusd8=1.0,
   )
   receipt = settlement.settle(order.order_id, "idem-live-1")
   assert verify_receipt(receipt, settlement.signer_public_key)
   assert settlement.settle(order.order_id, "idem-live-1") is receipt
   print(receipt.to_json())
   ```

4. Confirm the receipt fields (order id, amount, unit, mint, network,
   payment hash, preimage hash) and that a second `settle` made no daemon call
   (check the daemon log).
5. Only after a green testnet run, mainnet may be considered - it requires the
   explicit opt-in (`--mainnet` / `allow_mainnet=True`) and prints the warning.
   Keep spending caps enabled.

## Receipt format

Canonical JSON payload (`mimp.settlement.receipt.v1`), signed as-is:

```json
{"amount":64,"dry_run":false,"method":"abundance_hodl","mint":"https://mint.example/Bitcoin",
 "network":"testnet","order_id":"ord_1","payee":"0xworker","payer":"0xpayer",
 "payment_hash":"02d4…","preimage_hash":"02d4…","schema":"mimp.settlement.receipt.v1",
 "settled_at":1700000000,"unit":"sat"}
```

The envelope adds `{"alg":"Ed25519","public_key":"<32-byte hex>","signature":"<64-byte hex>","receipt":{…}}`.
Verification recomputes the canonical JSON and checks the signature; any field
change (amount, order id, mint, unit, network, timestamps, hashes, dry-run flag)
invalidates it. Pass the expected signer key to `verify_receipt` to bind it to
an identity.
