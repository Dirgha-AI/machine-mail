# Security Audit Preparation

**Date:** 2026-12-19 · Status: ready to commission (not yet audited)

## 1. Why an audit

Machine Mail / Inbox handles hardware-bound identity, end-to-end envelopes, capability
gates and money rails. No "secure" claim should be made publicly until an independent
cryptography and application-security review has been completed.

## 2. Scope for the auditor

**In scope (this repository):**

- `postboxd/crypto_hal.py` — secp256k1 BIP-340, P-256 ECDSA, HKDF, NIP-44 v2 (ChaCha20,
  padding, HMAC), did:key encoding, NIP-59 seal/gift-wrap, enclave tag verification.
- `postboxd/ratchet.py` — Double Ratchet (pairwise) state machine and persistence.
- `postboxd/firewall.py` — UCAN verification (BIP-340), CaMeL split-plane, postage gate.
- `postboxd/postage.py` — refundable bonds, NUT-10 secret serialisation.
- `postboxd/nostr_relay.py`, `postboxd/nostr_ws_client.py` — NIP-01 validation, frame caps.
- `postboxd/bridges.py`, `inbox/mailgw.py` — SMTP/IMAP/HTTP parsing and limits.
- `inbox/paid.py` — escrow state machine, auction, Stripe/Razorpay/Lemon Squeezy/Paddle
  webhook signature checks, Abundance/x402 rails.
- `inbox/store.py`, `inbox/persistence.py`, `inbox/attachments.py` — gate enforcement,
  SQLite persistence, attachment storage.
- `postboxd/mls_sidecar.py`, `rust/mls-sidecar/` — subprocess boundary and JSON protocol.

**Out of scope (documented, not claimed):**

- Pure-Python curve arithmetic is not constant-time; no side-channel resistance is claimed.
- The built-in factory CA is a demo (`FACTORY_CA_IS_DEMO`); no real OEM attestation.
- BLE/LoRa/Iroh transports are framing models / optional extras.
- "MLS" groups use an epoch-key ratchet; real RFC 9420 lives only in the OpenMLS sidecar.
- The IMAP/SMTP gateway requires TLS and app-password auth by default (docs/29); cleartext is an explicit dev-only opt-in.

## 3. Known limitations to disclose

See `SECURITY.md` and `docs/13-LANDSCAPE-AUDIT.md`. Key items: demo CA, no audit,
timing side-channels, SQLite snapshot persistence, webhook secrets via environment.

## 4. Suggested firms (permissive public-interest pricing preferred)

- **Radically Open Security** (Netherlands, non-profit, common for NLnet grantees)
- **Least Authority** (used by open-source privacy projects; also an NLnet grantee)
- **Cure53** (audited NIP-44)
- **Trail of Bits**, **Doyensec**, **Include Security** (commercial)

## 5. Budget sketch

| Item | Estimate |
|---|---|
| Crypto review (NIP-44/did:key/ratchet/UCAN) | 5–8 days |
| Application security (HTTP/IMAP/SMTP/persistence/rails) | 4–6 days |
| Report + remediation re-check | 2 days |
| **Total** | ~11–16 days (typically €12k–€30k) |

## 6. Pre-audit checklist

- [x] Threat model written (this doc + SECURITY.md)
- [x] Tests: 431+ passing, Windows + Linux (`dirgha-server`)
- [x] Deterministic dependency-free core (stdlib only)
- [x] `pip-audit`-free by construction (no runtime dependencies)
- [ ] Public repository + reproducible tag (v0.4.0) — pending publication approval
- [ ] Audit firm engaged and scope agreed
- [ ] Findings remediated and re-verified; then and only then claim "audited"
