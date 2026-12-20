# Verification UX & Key Transparency (MM8)

**Date:** 2026-12-19 · Companion to `21-SENDER-VERIFICATION.md` and `24-INBOX.md`.

This document records what MM8 actually implements, what is mocked, and what is
still missing. Every claim below is covered by a test in the repository.

## 1. RFC 9162 Merkle log (`postboxd/keytransparency.py`)

Already present in v0.5.0: RFC 9162 leaf/interior hashing, inclusion proofs,
signed checkpoints with a prev-hash chain and split-view detection.

MM8 adds:

| Capability | API | Verification |
|---|---|---|
| Consistency proof generation | `KeyTransparencyLog.consistency_proof(old_size)` | RFC 9162 `SUBPROOF`/`PROOF` |
| Consistency proof verification | `verify_consistency(old_size, old_root, new_size, new_root, proof)` | RFC 9162 §2.1.4.2 loop; exhaustive test for every `0 <= m <= n <= 17`, plus tamper cases |
| Witness cosignature | `Witness(name, priv_hex).cosign(ckpt, log_pub_hex)` | BIP-340 over a domain-separated `{size, root}` tree head |
| Witness verification | `verify_witness_cosignature(cosig, head, witness_pub_hex)` | Rejects wrong witness, tampered head/signature |
| Witnessed-head policy | `verify_witnessed_head(ckpt, log_pub_hex, cosigs, witness_pub_hexes, previous=..., max_age_seconds=...)` | Rejects unsigned, stale, forked and expired heads |
| Public mirror export | `export_mirror_jsonl(log)` | Header pins `{size, root}`, then entry and checkpoint records |
| Public mirror import | `import_mirror_jsonl(text, expected_root_hex=..., log_pub_hex=...)` | Sequence continuity, header root, checkpoint prefix roots, checkpoint chain and signatures |

The witness is a **local mock**: it enforces the real policy (refuse unsigned,
stale or forked heads) but there is no gossip network, no remote witness
protocol and no witness persistence beyond the in-process object. The mirror is
a **file format**, not a hosted service: exporting and importing JSONL is
implemented and tamper-tested; publishing it anywhere is deployment work.

Consistency can also be checked by an auditor that holds all leaves:
`verify_checkpoint_consistency(checkpoint, entries)` recomputes the prefix root.

## 2. Verifiable Credentials (`postboxd/verifiable_credentials.py`)

A deliberately small W3C VC data model with secp256k1 `did:key` issuers:

- `issue_credential(...)` refuses an issuer key that does not derive to the
  issuer DID (a DID never authorises a key by itself).
- `verify_credential(vc, trusted_issuers=..., now=...)` reports
  `verified` / `failed` / `unverified` / `stale` (expired), distinguishing a
  bad signature from a valid-but-untrusted issuer.
- `verify_credential_chain([leaf, delegation, ...], trusted_issuers=...)`
  checks each issuer is the next credential's subject and that the root is
  trusted.
- `credential_display(vc, result)` reuses the verdict for the UI: title,
  subtitle, badge and claim rows.

Limits: JSON-LD contexts are not processed and there is no RDF
canonicalisation, no remote DID resolution (only `did:key`), and no revocation
list. The proof cryptosuite is local (`bip340-jcs-sha256-2026`), not a
standardised one.

## 3. Autocrypt cross-check

`postboxd.email_interop.detect_autocrypt()` already parsed the `Autocrypt:`
header and the OpenPGP key fingerprint. MM8 adds
`postboxd.verification.cross_check_autocrypt(autocrypt_info, kt_entry)`:

- `verified` when the Autocrypt fingerprint equals the optional
  `pgp_fingerprint` bound in the key-transparency entry and the addresses agree;
- `failed` with `AUTOCRYPT_FINGERPRINT_MISMATCH`, `AUTOCRYPT_ADDRESS_MISMATCH` or
  `KT_ENTRY_REVOKED`;
- `unverified` with `NO_AUTOCRYPT_HEADER`, `AUTOCRYPT_KEY_UNPARSEABLE`,
  `NO_KT_ENTRY` or `NO_KT_FINGERPRINT`.

Key-transparency entries carry `pgp_fingerprint` only when supplied, so existing
logs keep their exact entry shape and leaf hashes.

## 4. Verification UX (`postboxd/verification.py`, `inbox/verification.py`)

Badge states, each always a **word plus an icon** (never colour alone), with an
`aria_label` that repeats the word and the reason:

| State | Icon | Word | Meaning |
|---|---|---|---|
| `verified` | ✓ | Verified | Key matches a signed KT entry / pinned key and all checks passed |
| `failed` | ✕ | Failed | Key mismatch, bad signature or conflicting history |
| `unverified` | ? | Unverified | No trusted evidence yet (no pin, no proof, untrusted issuer) |
| `stale` | ◷ | Stale | Evidence too old or predates a newer tree head |

The inbox pins the first fingerprint it sees per sender. A later, different key
is **staged, never applied silently**: the thread pane shows a split view of the
old (pinned) and new (presented) key with two explicit decisions, `Keep old key`
or `Accept new key`. Pending changes surface as `input-required`, persist with
the inbox snapshot, and are exposed over HTTP:

- `GET /api/verification` - badge catalog, pins, pending changes;
- `POST /api/verification/observe` - `{address, fingerprint, key?, reason?, kt_seq?}`;
- `POST /api/verification/decide` - `{address, action: "keep" | "accept"}`.

The end-to-end test drives exactly that flow over a live `InboxHTTPServer`:
pin → mismatch → split view in `/api/thread/<id>` → keep → second change →
accept → pin moved.

## 5. Screenshots

Rendered with headless Chromium (no interactive browser session, so these are
deterministic captures rather than a human walkthrough):

- `docs/screenshots/mm8-verification.html` - static fixture of the four badge
  states and the quarantine split view (checked by a test);
- `docs/screenshots/mm8-verification.png` - the fixture rendered;
- `docs/screenshots/mm8-inbox-quarantine.png` - the live Inbox served by
  `InboxHTTPServer` with a staged key mismatch, showing the `✕ Failed` badge,
  the old/new key split view and the Keep/Accept buttons.

The older `inbox-main.png` / `inbox-quarantine.png` predate this work. An
interactive walkthrough (clicking the decisions in a real browser) is still a
manual step.

## 6. What remains

- Hosted public mirror + gossip between witnesses (this is a mock/format only).
- Standardised VC proof suite and JSON-LD canonicalisation; DID resolution
  beyond `did:key`; revocation list.
- Cryptographic verification of OpenPGP self-signatures (optional PGPy extra)
  before Autocrypt fingerprints are trusted as more than a binding claim.
- Browser screenshots of the badge and quarantine states.
- Wiring the KT log to the inbox's persisted sender directory (the pieces exist
  in `postboxd/keytransparency.py` and `inbox/verification.py`, the store still
  keeps pins separately).
