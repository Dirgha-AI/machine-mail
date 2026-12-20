# 31 - Forward Secrecy, Post-Compromise Security and PQ Scope

Status: implemented and tested as described below; **not independently
audited** (see `SECURITY.md`). This document records what the pairwise ratchet
provides, what it does not, and the honest scope of the post-quantum spike.

## 1. Pairwise Double Ratchet (`postboxd/ratchet.py`)

Construction: a Double Ratchet following the public Double Ratchet
specification (root KDF `HKDF-SHA256` with info `MIMP_DR_ROOT`; chain KDF
`HMAC-SHA256` with `0x01` -> message key and `0x02` -> next chain key; a DH
ratchet on every new remote ratchet key; per-message keys expanded with
`HKDF-SHA256` into an encryption key and a MAC key; HMAC-SHA256
encrypt-then-MAC over `header || ciphertext`).

It is a pairwise ratchet, **not** RFC 9420 MLS. The group construction is the
separate `GroupEpochRatchet` (an epoch-key HKDF ratchet modelled on MLS
semantics, not MLS).

### Guarantees and bounds

| Property | Behaviour |
|---|---|
| Forward secrecy | After a message is consumed, its message key is erased from the chain. A later state compromise cannot re-derive it. |
| Post-compromise security | A compromised state can follow the current chain, but a fresh DH ratchet performed by the uncompromised peer heals the session; the stale state is locked out after the next round trip. Test: `tests/test_ratchet_security.py`. |
| Out-of-order delivery | Skipped message keys are stored keyed by `(ratchet public key, message number)`. |
| Skip bound | A forward gap larger than `MAX_SKIP = 1000` is rejected (DoS bound). |
| Skipped-key store | At most `MAX_SKIP_STORE = 100` keys; oldest evicted first. |
| Counter bound | Message numbers are exclusive 32-bit; `2**32` is exhausted and rejected. |
| Replay | A consumed message key is deleted; replay fails. |
| Header confidentiality | The ratchet header is authenticated but not encrypted by this module. The whole content dict, header included, is encrypted by NIP-44 inside NIP-59; relays never see it. |
| State integrity | `from_dict` rejects wrong schema versions, malformed hex, out-of-range counters, duplicate/oversized skipped-key sets, and a `dh_pub` that does not match `dh_priv`. |

### State compromise matrix

Compromise of the serialized state at time `T` exposes: the current root key,
both chain keys, the current DH private key, and the bounded skipped-key store.
It does **not** expose:

- messages already consumed before `T` (their keys are gone),
- future messages after the peer performs a fresh DH ratchet and a round trip
  completes.

It **does** expose messages still derivable from the current chain until the
next DH ratchet, and the (bounded) skipped messages retained for out-of-order
delivery. `tests/test_ratchet_security.py` asserts all three cases, including
the skipped-key caveat, rather than hiding it.

State serialization is versioned (`STATE_SCHEMA_VERSION = 1`) and contains
private key material; store it only in encrypted storage
(`PostboxStorage.save_ratchet_session`), never in logs.

### Deterministic test vectors

`tests/vectors/double_ratchet_v1.json` is a pinned 12-step transcript
(bidirectional messages, one out-of-order delivery served from a skipped key,
DH ratchet turns, counters and skipped-key state after every step).

Provenance: no official or third-party Double Ratchet vector file is vendored
in this repository, so the document was constructed from the public Double
Ratchet specification by a spec-literal reference model in
`tests/test_ratchet_vectors.py` (stdlib `hmac`/`hashlib`, independent of
`postboxd.ratchet`) and then pinned. The test drives the production
implementation through the same script and compares every envelope and state
field. These vectors detect KDF-chain, counter, DH-ratchet and serialization
drift; they are **not** an external conformance claim against another
implementation.

DH key generation has a test-only injection seam (`dh_key_factory`); the
default is `secrets.token_hex(32)` and production callers never pass it.

## 2. Ratchet over NIP-59/NIP-44

`HardwareEnclaveHAL.build_and_wrap_nip59(..., ratchet=session)` keys the Seal
(kind 13) and Gift Wrap (kind 1059) contents with successive ratchet message
keys; the payload remains NIP-44 v2. `unwrap_nip59(..., ratchet=session)` is the
inverse. The outer event shape is unchanged, and the NIP-59 event id/signature
binds the ratcheted content, so a forged ratchet header is rejected before it
can reach the ratchet.

Kind-14 rumors (the private-DM kind) work through the same path and are covered
by `test_ratcheted_nip17_kind14_roundtrip` in
`tests/test_ratchet_integration.py`. This is interop with the repository's own
NIP-59 code; standard-client NIP-59 wire conformance is a separate milestone.

## 3. PQ scope: X-Wing / ML-KEM spike (`postboxd/pq_kem.py`)

### Threat model

A store-and-forward relay (or a seized device backup) can record ciphertext
today and decrypt it after a cryptographically relevant quantum computer
exists ("harvest now, decrypt later"). The countermeasure is a hybrid KEM in
session establishment: X-Wing combines X25519 with ML-KEM-768 so an attacker
must break both.

### What is provable now

- The KEM interface, parameter sizes and fail-closed behaviour
  (`KemUnavailable`, never a silent downgrade).
- The X-Wing combiner `SHA3-256(ss_M || ss_X || ct_X || pk_X)`, which is
  deterministic and tested against an independent `hashlib.sha3_256`
  computation.
- A provider registration seam so an optional extra can supply ML-KEM without
  touching callers, plus a vector-check entry point that fails closed.

### What is not available (honest limits)

- There is **no ML-KEM implementation in the stdlib-only core**, and no
  permissive pure-Python ML-KEM primitive is vendored here. Real PQ
  encapsulation/decapsulation and official-vector checks stay unavailable until
  an optional provider exists. No PQ security claim is made today.
- The combiner alone is not a KEM and provides no security without real ML-KEM
  and X25519 components.
- The pure-Python secp256k1/P-256 arithmetic in this repository is not
  constant-time; no constant-time claim is made for any of this code.

### Sizes (from the specifications)

| Component | Public key | Secret key | Ciphertext | Shared secret |
|---|---|---|---|---|
| ML-KEM-768 (FIPS 203) | 1184 B | 2400 B | 1088 B | 32 B |
| X-Wing (X25519 + ML-KEM-768) | 1216 B | 32 B (seed) | 1120 B | 32 B |

### Migration path

1. Keep the ratchet unchanged; replace the session-establishment shared secret
   with the X-Wing output (hybrid KEM -> root key).
2. Ship ML-KEM only as an optional extra backed by an audited library
   (OpenSSL 3.5+/liboqs or equivalent), lazily imported per `docs/17`.
3. Run the provider against official ML-KEM and X-Wing vectors before any
   claim; `check_vector` is the entry point.
4. PQ gift-wrap and PQ ratchet DH are separate, larger pieces of work and
   remain roadmap.

## 4. Verification commands

```bash
python3 -m unittest discover -s tests -p "test_ratchet*.py" -v
python3 -m unittest discover -s tests -p "test_pq_kem.py" -v
```
