# Sender Verification Architecture (decentralized, open standards)

**Date:** 2026-12-19 · Companion to `13-LANDSCAPE-AUDIT.md` and `20-SPAM-AND-DDOS-DEFENSE.md`.
Licences verified via GitHub API on this date.

## 1. Principle

A sovereign mail rail cannot outsource "is this sender who they claim?" to DNS alone,
a certificate authority, or a SaaS. Machine Mail verifies senders with a chain of
**open, auditable** evidence:

```
hardware-attested did:key  ->  enrolment attestation VC  ->  key-transparency log
        (root)                     (TPM/WebAuthn/OEM)           (history, split-view proof)
```

Each hop is independently verifiable offline; nothing requires trusting Dirgha.

## 2. What exists in Machine Mail today

- did:key with real W3C multicodec encoding (secp256k1 `zQ3sh…`, P-256 `zDn…`)
- hardware P-256 signing (Windows CNG live; Linux/macOS modelled)
- Merkle key-transparency directory in `reputation_ledger.py`
- Autocrypt/OpenPGP header and packet parsing (`email_interop.py`)
- UCAN capability chains with BIP-340 verification (`firewall.py`)

## 3. Components to integrate (verified repos)

| Need | Repo | Licence | Mode |
|---|---|---|---|
| Identity root | `w3c-ccg/did-key-spec` | W3C doc licence | spec (done) |
| Web DID fallback | `w3c-ccg/did-method-web` | W3C doc licence | embed (stdlib resolver) |
| Rotatable DID | `did-method-plc/did-method-plc` | MIT/Apache-2.0 | embed resolver |
| Pairwise DIDs | `decentralized-identity/peer-did-method-spec` | Apache-2.0 | embed |
| Prefix trees for KT | `transparency-dev/merkle` | Apache-2.0 | embed (RFC 9162 proofs) |
| KT auditing | `cloudflare/plexi` | Apache-2.0 | embed logic / reference |
| AKD key directory | `meta/akd` | Apache-2.0 | sidecar/reference |
| Public witness log | `sigsum/sigsum-go` | BSD-2-Clause | sidecar |
| Tiled transparency log | `transparency-dev/tessera` | Apache-2.0 | sidecar |
| Attestation container | `w3c/vc-data-model` | W3C doc licence | embed |
| TPM2 quotes | `microsoft/TSS.MSR` | MIT | embed/extras |
| WebAuthn attestation | `Yubico/python-fido2` | BSD-2-Clause | extras |
| Sender-key gossip | `autocrypt/autocrypt` | CC0 | embed (done) |
| Bitcoin anchoring | `opentimestamps/opentimestamps-client` | LGPL-3.0 | sidecar only |
| PoW naming | `namecoin/namecoin-core` | MIT | watch |

**Do not embed:** Signal KT (AGPL-3.0), libsignal (AGPL-3.0), SimpleX (AGPL-3.0),
CONIKS (stale), Google KT (archived 2021), Play Integrity (proprietary).
OpenTimestamps is LGPL - sidecar process only.

## 4. Verification ladder (per inbound message)

1. **Parse** the envelope; extract sender did:key and `p256_sig` tag.
2. **Self-certifying check:** did:key decodes to the claimed public key; the
   enclave signature verifies (done today).
3. **Key history:** look up the did in the local KT Merkle log; require the key to
   be present, unrevoked, and consistent (inclusion + consistency proofs). A
   conflicting entry is a **split-view alarm** and quarantines the message.
4. **Attestation (optional, VC):** the sender presents an enrolment VC - TPM quote,
   WebAuthn attestation, or OEM certificate - checked against its issuer DID.
5. **Capability:** UCAN chains authorise the mailbox/intent (done today).
6. **Reputation/economics:** TrustGrid score, PoW, postage/bond (see `docs/20`).
7. **Autocrypt interop:** for legacy email arriving via a bridge, cross-check the
   Autocrypt keydata fingerprint against the KT entry.

Result: `VERIFIED_MACHINE`, `VERIFIED_CLASS_ONLY` (blinded proof), `UNVERIFIED_LEGACY`,
or `QUARANTINED_SPLIT_VIEW`.

## 5. Why this is donor-attractive

Public-interest funders explicitly favour open standards and transparency
infrastructure: NLnet funds P2P/encrypted comms and transparency tooling; Sovereign
Tech Fund funds foundational open-source infrastructure; OpenSats funds
Bitcoin/Nostr; OTF funds censorship-resistant privacy tools. The story is concrete:
"hardware-attested machine identities with a public, auditable key-transparency log,
built only from open standards."

## 6. Roadmap tasks

1. `postboxd/keytransparency.py`: RFC 9166-style inclusion/consistency proofs over the existing Merkle log + tests (embed `transparency-dev/merkle` design).
2. Split-view detection + quarantine state in `reputation_ledger.py` + tests.
3. Enrolment VC: issue/verify a TPM or WebAuthn attestation VC (`crypto`/`fido2` extras) with fixtures.
4. did:web resolver (stdlib HTTPS) + tests with a local HTTPS mock.
5. Autocrypt fingerprint cross-check in `legacy_smtp_gateway.py` + tests.
6. Optional Sigsum/Tessera mirroring of log roots (sidecar), documented, not in core.
