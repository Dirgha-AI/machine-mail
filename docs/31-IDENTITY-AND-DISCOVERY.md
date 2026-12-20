# 31 — Identity & Discovery (MM3)

Zero-dependency identity and discovery primitives for `postboxd`: NIP-05
resolution, `did:web` resolution, NIP-19 bech32 entities, the MIMP
`kind:10051` ↔ NIP-65 `kind:10002` relay-list bridge, a local SQLite address
book, QR onboarding payloads, and `postbox status` / `postbox onboard`.

## Modules

| Module | Purpose |
|---|---|
| `postboxd/nip19.py` | Bech32 (BIP-173) encode/decode for `npub`, `nsec`, `note`, `nprofile`, `nevent`, `naddr` with TLV validation and typed errors. |
| `postboxd/discovery.py` | NIP-05 resolver (`https://<domain>/.well-known/nostr.json?name=`) and `did:web` resolver (`https://<domain>/.../did.json`) with injectable fetchers, TTL caches, redirect rejection and key extraction. |
| `postboxd/relay_list.py` | Parse/build/sign NIP-65 kind 10002 events, parse/build MIMP kind 10051 policy events, outbox relay selection, publish wrappers. |
| `postboxd/address_book.py` | SQLite contacts store: pubkey/DID, relay hints, labels, optional name/NIP-05, self relay list. |
| `postboxd/onboarding.py` | `mimp://onboard?...` payload encode/parse plus SVG QR rendering (via the existing pure-Python QR encoder in `postboxd/qr_onboarding.py`). |
| `postboxd/cli.py` | `postbox status` (human/JSON) and `postbox onboard` commands. |

## NIP-19

- Supports `npub`, `nsec`, `note` (exactly 32 bytes) and TLV entities
  `nprofile`, `nevent`, `naddr` using NIP-19's TLV layout: type `0` special
  (pubkey / event id / identifier), type `1` relay (repeatable), type `2`
  author, type `3` kind (4-byte big-endian).
- Unknown TLV types are ignored per NIP-19; truncated TLVs, duplicate
  singleton TLVs, wrong lengths and non-ASCII relay hints are rejected.
- Bech32 only (checksum constant 1); bech32m, mixed case, bad checksums,
  oversized strings (>5000 chars) and unsupported prefixes are rejected with
  typed `Nip19Error.code` values.
- Specification vectors are covered in `tests/test_nip19.py`.

## NIP-05 resolver

- `parse_nip05_identifier()` validates `name@domain` and the root form
  `_@domain`; local-part characters are limited to `a-z0-9._-`.
- `Nip05Resolver(fetcher=...).resolve(identifier, expected_pubkey=...)`
  fetches `https://<domain>/.well-known/nostr.json?name=<name>`.
- Validates the response is an object with a `names` object, the resolved
  pubkey is 64-char lowercase hex (rejects `npub`, uppercase, wrong length),
  and optional `relays[pubkey]` is a list of `ws://`/`wss://` URLs.
- `expected_pubkey` mismatch raises `PUBKEY_MISMATCH` (identification is not
  attestation).
- Caching: successful results are cached in memory with a TTL (default 300 s,
  injectable clock). HTTP 404 → `NOT_FOUND`; redirects → `REDIRECT_NOT_ALLOWED`;
  other non-200 → `HTTP_ERROR`; malformed JSON/document/pubkey/relays have
  distinct codes.
- The default HTTPS fetcher disables redirects and caps response size; tests
  use an injectable fake fetcher and never touch the network.

## did:web resolver

- URL mapping: `did:web:example.com` →
  `https://example.com/.well-known/did.json`;
  `did:web:example.com:user:alice` →
  `https://example.com/user/alice/did.json`; percent-encoded ports
  (`did:web:localhost%3A8080`) decode to `https://localhost:8080/...`.
  Path traversal, empty segments, userinfo and bad hosts are rejected.
- Document validation: `id` must match the requested DID; `verificationMethod`
  must be a non-empty array; supported key material is `publicKeyMultibase`
  (base58btc `z...`), `publicKeyBase58`, `publicKeyHex`, and `publicKeyJwk`
  (`EC`, `OKP`, `RSA`). Extracted keys expose their encoding plus decoded
  bytes; `authentication` entries are collected.
- Caching and HTTP error taxonomy mirror the NIP-05 resolver.
- Honest limit: key validation checks structural encoding and plausible byte
  length only — it does not perform curve arithmetic or establish trust in the
  domain.

## kind:10051 ↔ NIP-65 relay-list bridge

- NIP-65 kind 10002 `r` tags support optional `read`/`write` markers (omitted
  means both); duplicate URLs merge markers. Events can be built and signed
  with the existing BIP-340 helpers and verified on parse.
- MIMP kind 10051 policy events accept NIP-65-style `r` tags and legacy
  `relay` tags (read+write; `tcp://` relay hints are normalised to `ws://`).
  `policy_event_from_relay_list()` builds a signed kind 10051 event carrying
  `d`, optional `did` / `p256_pub` / `x509_cert` and `r` relay tags.
- Outbox selection follows NIP-65: publish to the author's write relays plus
  the read relays of tagged users (plus optional extras), deduplicated in
  order; source relays = author write relays; mention relays = author read
  relays.
- Publish wrappers validate the event kind before calling a relay client.
  Nothing auto-publishes or performs network I/O in the bridge itself.

## Address book

- SQLite store (`AddressBook(db_path)`) with contacts keyed by pubkey and/or
  DID, relay hints, labels, optional name/NIP-05, plus a persisted self relay
  list (`set_self_relays` / `get_self_relays`).
- Upsert merges unspecified fields, rejects duplicate pubkey/DID ownership,
  and validates hex pubkeys, DIDs, relay URLs, labels and NIP-05 shape.
- CRUD: `upsert_contact`, `get_contact`, `delete_contact`, `list_contacts`
  (optionally filtered by label). Persistence survives close/reopen.

## QR onboarding payload

- `OnboardingPayload` encodes to `mimp://onboard?v=1&did=...&npub=...&relay=...`
  with optional `nip05`, `address`, `invite`, `label`.
- `parse_onboarding_uri` validates scheme/host, version, allowed/duplicate
  parameters, DID/NIP-19/NIP-05/relay shapes and round-trips to an equal
  payload.
- `render_onboarding_qr()` renders the URI with the pure-Python QR encoder
  (versions 1–10, ECC L, up to 271 bytes; oversized payloads raise instead of
  truncating).
- Honest limit: the payload is unencrypted and carries no private keys; share
  only over trusted channels.

## CLI

```bash
postbox status --db-dir ./.postboxd_data
postbox status --db-dir ./.postboxd_data --relays wss://relay.example --json
postbox onboard --db-dir ./.postboxd_data --relays wss://relay.example
```

`status` shows local identities (`did:key`, P-256 `did:key`, proper NIP-19
`npub`), relay list source/entries, address-book contacts and honest limits.
It never performs network lookups, never publishes, and reports
`NO_STATE` honestly when no persisted state exists. `onboard` emits the
validated URI, payload and QR SVG for the local identity.

## Tests

```bash
python3 -m unittest discover -s tests -p "test_nip19.py" -v
python3 -m unittest discover -s tests -p "test_discovery.py" -v
python3 -m unittest discover -s tests -p "test_relay_list_bridge.py" -v
python3 -m unittest discover -s tests -p "test_address_book.py" -v
python3 -m unittest discover -s tests -p "test_onboarding.py" -v
```

All tests are offline (fake fetchers; loopback-free CLI subprocess checks on
temporary directories).
