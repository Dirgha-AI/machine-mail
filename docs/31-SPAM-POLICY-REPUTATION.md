# Spam, Reputation and Quota Policy for the Relay

**Status:** implemented in `postboxd/relay_policy.py` + `postboxd/ratelimit.py`
(MM9) · zero new runtime dependencies (stdlib only; rspamd/CrowdSec are
external integration points, never bundled or imported).

## 1. Ingest pipeline

`LocalNostrRelayServer.ingest_event_ex()` evaluates, in order:

1. **Shape** (`validate_event_shape`) - cheap type/length checks.
2. **Per-IP admission** (`AdmissionController`) - two-phase admission: the IP
   token bucket runs first because it is cheap and protects the steps below;
   denials answer `429` (with a `Retry-After` estimate) or `421` for a ban.
3. **Integrity** - NIP-01 canonical id recomputation and BIP-340 signature
   verification (unchanged from v0.5.0).
4. **Per-DID admission** - after the signature proves the sender owns the DID,
   its own token bucket/blocklist is charged; forged events cannot drain a
   victim's bucket.
5. **Pre-store policy** (`RelayPolicy`) - PoW, Cashu postage, reputation,
   quota, optional external signals (see §2). Nothing is stored until every
   check passes.
6. **Store + commit** - the event enters the relay table and quota accounting
   is updated; replacing a replaceable event releases the old one's quota.

Rejections keep the NIP-01 `OK` frame shape (`["OK", id, false, reason]`) and
use machine-readable prefixes: `blocked:` (421), `rate-limited:` (429),
`blocked by policy:` (other policy rejections). The WebSocket upgrade path
answers with a literal HTTP `429 Too Many Requests` + `Retry-After` or
`421 Misdirected Request` status line.

## 2. Policy checks

| Check | Accepts | Rejects | Unavailable |
|---|---|---|---|
| `PoWCheck(min_bits)` | event id has ≥ `min_bits` leading zero bits; a NIP-13 `nonce` target is honoured only when ≥ `min_bits` and actually met | insufficient work, committed target below the minimum, malformed 64-hex id | never |
| `CashuPostageCheck(postage, min_sats)` | a `cashu`/`postage` tag token verified by an existing `CashuPostageEngine.verify_note()` | missing tag, invalid/underfunded token | no engine configured, engine raised, engine has no verifier |
| `ReputationCheck(provider, min_score)` | provider score ≥ minimum (`callable(did)` or `score_for(did)`, mapping results read via `score`) | score below minimum | no provider, no record for the sender |
| `QuotaCheck(RelayQuota)` | event fits the per-DID event and byte caps | cap exceeded, non-serialisable event | never |
| `RspamdCheck(RspamdAdapter)` | rspamd HTTP score below threshold and no reject action | score ≥ threshold or action `reject`/`soft reject` | non-200, unparsable/invalid JSON, transport error (rejects instead with `fail_closed=True`) |
| `CrowdSecCheck(CrowdSecAdapter)` | no active CrowdSec decision for the client IP | active decision (`421`) | no client IP, LAPI error (rejects instead with `fail_closed=True`) |

A **required** check that is unavailable fails closed (event rejected with the
honest `unavailable:` reason); an optional one is skipped and its note kept in
`PolicyDecision.results`. A check that raises is converted to `unavailable`,
so malformed input can never crash the relay.

## 3. Admission control (`postboxd/ratelimit.py`)

`AdmissionController` composes two independent `TokenBucketLimiter`s:

- **per-DID** and **per-IP** buckets: sustained rate + burst, refill on each
  access, injectable monotonic clock;
- **isolation**: exhausting one DID or one address never affects another key;
- **429**: `AdmissionDecision(status_code=429, retry_after=...)`, with
  `headers()` returning `Retry-After` (whole seconds, minimum 1);
- **421**: banned DIDs/addresses from a blocklist;
- **bounded memory**: both bucket tables and the blocklist are LRU-bounded
  (`max_keys` / `max_blocked`), so attacker-chosen keys cannot grow memory.

## 4. Per-DID quotas

`RelayQuota(max_events_per_did, max_bytes_per_did, max_tracked_dids)` keeps
LRU-bounded per-DID `[events, bytes]` accounting. `QuotaCheck.commit()` records
an accepted event; `release()` is called on replaceable-event replacement (and
is available for deletes). Quotas are in-process accounting for the running
relay, not a persistent disk quota.

## 5. External integration points

`RspamdAdapter` (`POST /checkv2`) and `CrowdSecAdapter`
(`GET /v1/decisions?ip=`) take an injectable `HttpClient`
(`HttpRequest -> HttpResponse`). The default client is stdlib `urllib`; tests
inject mock clients and never open a socket. Neither daemon is started,
vendored, linked or imported. CrowdSec decisions are an input signal only -
the relay's own blocklist and policy remain the authority.

## 6. Fuzz

`tests/test_spam_policy_fuzz.py`: seeded corpus (`MM9_FUZZ_SEED`, default
`20261219`) plus structured mutations (wrong types, malformed kinds/tags,
oversized/unicode content, non-serialisable values) through the policy,
adapter parsers and admission controller. Defaults and the count actually
executed on the 2-core host:

```
MM9_FUZZ_ITERS=100000 MM9_FUZZ_ADAPTER_ITERS=20000 \
  python3 -m unittest discover -s tests -p "test_spam_policy_fuzz.py" -v
# 100,000 policy mutations + 20,000 adapter payloads + 20,000 admission ops,
# 3 tests, ~3.6 s, OK (no crash, bounded tables)
```

The contract asserted per iteration: no exception, a well-formed
`PolicyDecision`, `status_code` in `{None, 421, 429}`, finite non-negative
`retry_after`, and every bounded table at or below its cap.

## 7. Honest limits

- Quotas, buckets and blocklists are in-memory per process; restart resets
  them (a persistent quota store is future work).
- `CashuPostageCheck` verifies a token but does not spend it; the mint's
  checkstate remains authoritative for double-spend defence (see docs/19).
- Adapters are tested against mocks, not live rspamd/CrowdSec daemons.
- PoW is checked over the event id only; the relay still verifies the id and
  signature, so a miner cannot fake the id.
- Reputation is only as good as the injected provider; the local TrustGrid
  ledger is one such provider, and there is no central blacklist.
