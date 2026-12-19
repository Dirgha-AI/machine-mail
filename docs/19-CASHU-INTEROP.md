# Cashu Interoperability Check — Refundable Bonds

**Date:** 2026-12-19 · **Script:** `scripts/cashu_mint_check.py` ·
**Sandbox:** mlai cloud Linux (Python 3.11), project `machine-mail-linux-ci`

What was tested: that the refundable-bond condition tree from
`postboxd/postage.py` (`build_spending_conditions` /
`parse_spending_conditions`) maps onto the real Cashu secret format and is
*enforced* by the reference Python mint, not just parsed by our own code.

## Result summary

| Check | Tool | Result |
|---|---|---|
| Secret parses with the real library | cashu 0.20.2 `cashu.core.secret.Secret` | **PASS** — kind/data/nonce/tags roundtrip |
| Mint advertises conditions | Nutshell 0.20.2 `/v1/info` | **PASS** — NUT-10 `True`, NUT-11 `True` |
| Locked proof reports unspent | `/v1/checkstate` | **PASS** — `UNSPENT` |
| Sender signature before locktime | `/v1/swap` | **PASS** — rejected HTTP 400 |
| Recipient signature | `/v1/swap` | **PASS** — HTTP 200, then `SPENT` |
| Sender refund after locktime | `/v1/swap` | **PASS** — HTTP 200, then `SPENT` |

Raw mint output (`mintcheck.log` in the sandbox):

```
mint up: http://127.0.0.1:3338 version=Nutshell/0.20.2 NUT-10=True NUT-11=True
keyset: 014d584ec80c2b38a6661f5fa339fc0d0eea023c957fec008b61266a3130e647b5
locked proof 0292fe3e7528442b… checkstate=UNSPENT
pre-locktime sender spend: HTTP 400 (must be rejected)
recipient spend: HTTP 200
locked proof after spend checkstate=SPENT
post-locktime sender refund: HTTP 200
refunded proof checkstate=SPENT
mint roundtrip OK
```

## The encoding

Our tree is two `P2PK` leaves:

```json
{"kind": "P2PK", "data": "<recipient>",
 "next": {"kind": "P2PK", "data": "<sender>", "locktime": <unix>}}
```

NUT-10 has no nested `next` field: the library's `Secret` is
`[kind, {"nonce", "data", "tags"}]` where `tags` is a list of `[key, value]`
pairs (`cashu.core.secret.Tags`). The tree therefore flattens onto NUT-11 tags:

```json
["P2PK", {"nonce": "...", "data": "<recipient>",
          "tags": [["locktime", "<unix>"], ["sigflag", "SIG_INPUTS"]]}]
```

This is the canonical minimal form and it is what `--self-check` prints.
`sigflag=SIG_INPUTS` means every input signs its own secret string (the mint
hashes it with SHA-256 and verifies Schnorr against the `data` pubkey).

**Add `["refund", "<sender>"]` for a real bond.** Reading Nutshell's
`cashu/mint/conditions.py` shows that after `locktime` the mint checks the
`refund` pubkeys; with *no* refund tag it returns `True` and **anyone can
spend**. The two-tag form is valid but leaky; `serialize_bond_secret(...,
refund_tag=True)` emits the safe form and is what the mint roundtrip uses.
This is exactly the "condition leaves are per-mint" caveat in
`postage.py`'s docstring.

## What remains mint-dependent

- NUT-10/11 support and which tags a mint enforces (`/v1/info` `nuts`).
- Post-locktime semantics: Nutshell's refund path is a mint policy; another
  mint may implement locktime differently (or ignore it).
- The locktime clock is the **mint's** clock, not the sender's.
- A mint without NUT-11 treats the token as bearer ecash: the bond ledger in
  `postage.py` still applies, but no cryptography enforces the tree.
- Fees: the test mint ran with `MINT_INPUT_FEE_PPK=0`; real mints charge
  input fees, so swap outputs must be `inputs - fee`, not `inputs`.

## Reproducing

Laptop (stdlib only, always works):

```
python scripts/cashu_mint_check.py --self-check
```

Prints, and exits 0:

```
bond: bond_selfcheck 64 sat LOCKED
secret: ["P2PK",{"nonce":"00112233445566778899aabbccddeeff","data":"021111…","tags":[["locktime","1700003600"],["sigflag","SIG_INPUTS"]]}]
self-check OK
```

Sandbox (Linux, cashu installed):

```
python3 -m venv .venv
.venv/bin/pip install cashu 'marshmallow<4' 'limits<4'
.venv/bin/python scripts/cashu_mint_check.py --library
.venv/bin/python scripts/cashu_mint_check.py --mint-roundtrip
```

`--mint-roundtrip` starts its own Nutshell mint (`python -m cashu.mint`) on
127.0.0.1:3338 in a temp dir with `MINT_BACKEND_BOLT11_SAT=FakeWallet`,
`MINT_PRIVATE_KEY` (random), `MINT_DATABASE=<tmp>/mintdb`,
`MINT_INPUT_FEE_PPK=0`, and terminates it afterwards. Run it under
`nohup ... > log 2>&1 &` if the sandbox command limit is short.

### Environment gotchas found (pin these)

| Problem | Cause | Fix |
|---|---|---|
| `cashu` CLI crashes with `AttributeError: module 'marshmallow' has no attribute '__version_info__'` | `environs 9.5.0` vs `marshmallow 4.x` | `pip install 'marshmallow<4'` (3.26.2 verified) |
| Mint import fails: `limits.errors.ConfigurationError: Invalid rate limiting strategy fixed-window-elastic-expiry` | Nutshell hardcodes that strategy; `limits 5.x` removed it | `pip install 'limits<4'` (3.14.1 verified) |
| No `mint` subcommand | The `cashu` CLI in 0.20.2 is wallet-only | Run the mint as `python -m cashu.mint --host 127.0.0.1 --port 3338` |

## Versions (pip freeze in the sandbox)

```
cashu==0.20.2        slowapi==0.1.10      limits==3.14.1
marshmallow==3.26.2  environs==9.5.0      coincurve==20.0.0
cryptography==43.0.3 fastapi==0.115.14    uvicorn==0.31.1
SQLAlchemy==2.1.10
```
