# Spam, Abuse and DDoS Defense Design

**Date:** 2026-12-19 · Companion to `13-LANDSCAPE-AUDIT.md` · Repo survey verified via GitHub API on this date.

## 1. The problem

Machine Mail is a free rail: "if you have internet, why should anyone pay for the messaging?" A free rail attracts two adversaries:

1. **Spam / prompt injection** - bulk or poisoned mail aimed at an agent or a human inbox.
2. **DDoS / resource exhaustion** - floods that cost the receiver CPU, memory, disk or radio airtime.

The design goal is *sovereign* defense: the receiving machine decides, using cryptographic
identity and local economics, with no central blacklist as a single point of failure.

## 2. What the code already enforces (v0.2.0)

| Layer | In code | Where |
|---|---|---|
| Transport caps | loopback-only binds; HTTP body caps (1 MiB JSON / 64 MiB blob); SMTP 10 MiB, 100 recipients, 60 s timeout; relay frame caps (1 MiB WS/TCP, 8 KiB headers) | `bridges.py`, `nostr_relay.py`, `cli.py` |
| Event integrity | NIP-01 id recomputed from content; BIP-340 signature verified; inner MIMP rumours refused bare | `nostr_relay.py` |
| Identity | hardware-attested `did:key` (secp256k1 + P-256), demo CA labelled; real did:key multicodec encoding | `crypto_hal.py`, `win_tpm_enclave.py` |
| Capabilities | UCAN with real BIP-340 verification, proof chains, attenuation, expiry | `firewall.py` |
| Agent safety | CaMeL split-plane: untrusted prose is display-only, typed intents are capability-gated | `firewall.py` |
| Economic gate | NIP-13 Hashcash stamp; Cashu postage (refund on reply, slash on abuse); refundable bonds with NUT-10 secrets including the mandatory `refund` tag | `firewall.py`, `postage.py` |
| Reputation | TrustGrid 0..1000 plus a Merkle key-transparency directory | `reputation_ledger.py` |
| Escrow | optional Lightning HODL via Abundance or LND REST | `abundance_escrow.py` |
| Admission control | per-DID + per-IP token buckets, bounded LRU blocklist, 429 + `Retry-After`, 421 for bans | `ratelimit.py`, `nostr_relay.py` |
| Pre-store policy | pluggable PoW / Cashu postage / reputation / quota checks with explicit rejection reasons | `relay_policy.py`, `nostr_relay.py` |
| Quotas | per-DID event and byte quotas, LRU-bounded DID table | `relay_policy.py` |
| External signals | rspamd scoring + CrowdSec decisions via injectable HTTP clients (sidecars, never bundled) | `relay_policy.py` |

**Still not present:** content classification inside the core (external scorers only),
persistent quotas across restarts, and live-daemon integration tests for rspamd/CrowdSec.
See `31-SPAM-POLICY-REPUTATION.md` for the implemented policy pipeline, fuzz evidence and
honest limits.

## 3. Five-layer defense

```
L0 transport/rate limits   ->  stop floods cheaply, before parsing
L1 identity & auth         ->  who is this, really?
L2 economic gate           ->  what does a message cost the sender?
L3 reputation              ->  what has this sender done before?
L4 content classification  ->  is this mail malicious/poisoned?
L5 agent firewall          ->  can it ever affect an action?
```

### L0 - Transport and rate limits (build)
- Per-IP and per-DID **token buckets** on SMTP, IMAP, HTTP and relay connections
  (sustained + burst), plus a global concurrency cap and short-connection GC.
- Backpressure: slow down, then `421`/`429`/close; never unbounded queueing.
- Ops-side: `nftables`/`ipset` for packet floods, **CrowdSec** (MIT) for behaviour
  decisions and community blocklists, **fail2ban** (GPL - ops only, never imported) for
  log-driven bans, **HAProxy** (GPL, separate process) for front-line rate limiting on
  any WAN deployment.
- Every loopback server stays loopback by default; WAN exposure is explicit
  (`--host`) and documented as needing L0 in front.

### L1 - Identity and authentication (build on standards)
- did:key is the root; bind each envelope to the sender DID and reject mismatches.
- Relay `AUTH` (NIP-42) for subscription/write scopes, modelled on
  `scsibug/nostr-rs-relay` (MIT).
- UCAN attenuation/revocation (already real) as the per-machine capability layer.
- Interop: `OpenDMARC` (sidecar) for legacy-DNS mail arriving through a bridge.

### L2 - Economic gate (build; the differentiator)
- PoW stamp (NIP-13, difficulty committed) as the zero-cost floor; port the
  challenge/verify design from `BaseSecrete/active_hashcash` (MIT, 290★).
- Cashu postage + refundable bonds (`postage.py`, `firewall.py`) - verified against
  Nutshell 0.20.2 (`docs/19`): refund on reply, slash on abuse, refund after locktime.
- x402 (Apache-2.0) only for HTTP task endpoints, not email.
- Double-spend defense: bonds are one-shot and the mint checkstate is authoritative
  (`docs/19`).

### L3 - Reputation (build; local-first)
- TrustGrid stays ours: a signed, append-only Merkle directory of key history and
  behaviour. CrowdSec decisions can be an *input signal*, never the authority.
- Slash attestations (`kind: 1984`) are signed and auditable.

### L4 - Content classification (interoperate, don't embed)
- **rspamd** (Apache-2.0) as a sidecar over its HTTP/JSON API - the strongest
  open mail scorer; never embed its Lua/C core.
- SpamAssassin rules as a taxonomy reference; **ClamAV** (GPL-2.0) only over a socket.
- RETVec embeddings are Apache-2.0 but TensorFlow-heavy and stale - watch.
- Ours: prompt-injection classification is agent-specific; the CaMeL planes and a
  corpus of injection tests are our job (`tests/` has adversarial cases).

### L5 - Agent firewall (build; no OSS equivalent)
Capability-scoped tool calls, taint tracking from untrusted prose to any action, and the
Nostr relay policy plugin that enforces L2/L3 *before* an event is stored.

## 4. DDoS specifics

| Attack | Defense |
|---|---|
| Connection flood | L0 buckets, concurrency cap, HAProxy/nftables in front of any WAN bind |
| Slowloris | socket timeouts (SMTP 60 s done; apply to HTTP/IMAP/relay), bounded header lines (done) |
| Oversized frames/bodies | caps enforced before reading (done) |
| Signature-verification CPU burn | cheap shape/id checks first, cached verification, per-IP verification budget |
| Disk fill | per-inbox quotas, blob caps, relay storage cap |
| PoW bypass (attacker mines once, replays) | event ids unique + nonce committed to target difficulty; postage bonds are one-shot |
| Mint flooding | postage checkstate rate limits, bond caps per sender |

## 5. Repos to adopt / interoperate with (verified 2026-12-19)

| Repo | Licence | Role |
|---|---|---|
| `crowdsecurity/crowdsec` | MIT | L0/L3 behaviour engine (separate process) |
| `haproxy/haproxy` | GPL-2.0 (standalone only) | L0 front for WAN deployments |
| `fail2ban/fail2ban` | GPL-2.0 (ops only) | log-driven bans |
| `rspamd/rspamd` | Apache-2.0 | L4 scoring sidecar |
| `trusteddomainproject/OpenDMARC` | TDP licence | legacy-mail auth sidecar |
| `Cisco-Talos/clamav` | GPL-2.0 (socket only) | attachment scanning |
| `scsibug/nostr-rs-relay` | MIT | NIP-42/limits reference |
| `cashubtc/nuts` + `nutshell` | MIT | postage protocol + test mint |
| `BaseSecrete/active_hashcash` | MIT | PoW challenge/verify design to port |
| `axllent/mailpit` | MIT | SMTP/IMAP abuse test harness |
| `hoytech/strfry` | GPL-3.0 (policy pattern only) | relay policy plugin ideas |

Licence rule: GPL/AGPL tools stay behind a process or socket boundary; nothing copyleft is
imported into the MIT/Apache core.

## 6. Roadmap tasks (acceptance commands)

1. [done] `postboxd/ratelimit.py` token bucket + tests: burst/sustained/refill, per-key isolation, clock injection.
2. [done] Wire buckets into SMTP/IMAP/HTTP/relay with `429`/`421` and tests (`AdmissionController`; relay upgrade path emits real HTTP statuses).
3. [done] Relay policy hook: reject events without valid postage/reputation when configured (`RelayPolicy`, `tests/test_relay_policy.py`).
4. [done] rspamd sidecar adapter (optional extra), tested against a mock HTTP scorer (`RspamdAdapter`; CrowdSec alongside it).
5. [done] Structured fuzz corpus + regression gate (`tests/test_spam_policy_fuzz.py`, 100k policy mutations no crash).
6. [open] Injection corpus expansion and live rspamd/CrowdSec integration runs.
