# Threat Model - Machine Mail (`postboxd` / MIMP) and Inbox

**Status:** living document, last reviewed 2026-12-19. This is a self-assessment,
not an independent review. The external audit is not done; its scope is in
`docs/32-AUDIT-RFP.md`. Findings from this document that needed code changes are
tracked in `docs/33-SELF-AUDIT-FIX-LOG.md`.

**Method:** STRIDE (Spoofing, Tampering, Repudiation, Information disclosure,
Denial of service, Elevation of privilege) over assets, actors and trust
boundaries. Every threat is either mitigated (with the code path and test that
show it) or explicitly accepted (with the reason). "Accepted" is not "safe": it
is a known limit of a pre-1.0 research prototype.

## 1. System in one paragraph

A local daemon (`postboxd`) owns a machine identity (`did:key`, secp256k1 for
Nostr, P-256 for the device), speaks ordinary SMTP/IMAP/JMAP/MCP on loopback,
moves sealed Nostr envelopes over relays, and can bridge to radio/Blossom/Iroh
transports. The Inbox console (`inbox/`) is a web UI, HTTP API, MCP server and
IMAP/SMTP gateway over the same store. Money rails (Cashu bonds, Abundance/LND,
fiat webhooks) attach postage and paid-inbox escrow. A Rust OpenMLS sidecar can
be spawned as a subprocess.

## 2. Assets

| ID | Asset | Why it matters |
|---|---|---|
| A1 | Long-term private keys (Nostr secp256k1, device P-256) | Identity spoofing, decryption of all mail |
| A2 | Message plaintext, subjects, metadata, attachments | Confidentiality of mail |
| A3 | Capability tokens (UCAN-shaped chains) and role keys | Authorization of agent actions |
| A4 | Postage, bonds and escrow funds (Cashu, Lightning, fiat) | Direct monetary loss |
| A5 | Reputation and trust attestations | Spam and abuse decisions |
| A6 | Key-transparency log state and checkpoints | Detecting key substitution |
| A7 | Local state: SQLite DB, `mesh_state.json`, attachments | Everything above at rest |
| A8 | Relay event store | Availability and integrity of envelopes in transit |
| A9 | Build artifacts (wheel/sdist) and SBOM | Supply-chain integrity |
| A10 | Human attention / agent context | Prompt injection and phishing |

## 3. Actors

- **Operator** - runs the daemon, holds admin keys, trusts the local machine.
- **Legitimate remote peer** - another machine/client, possibly on a different stack.
- **Malicious sender** - sends crafted mail, oversized frames, injection text.
- **LAN attacker** - can reach non-loopback binds of the mail gateway / API.
- **Local attacker / malware** - can read the data directory and loopback ports.
- **Relay operator** - stores and can drop or reorder events.
- **Payment provider / webhook caller** - claims a payment happened.
- **Malicious attachment / web content** - parsed or rendered by the console.
- **Supply-chain attacker** - build tooling, optional extras, CI.
- **Auditor** - trusted to read code, not to hold keys.

## 4. Trust boundaries

| ID | Boundary | Crosses |
|---|---|---|
| TB1 | Process <-> local filesystem | SQLite DB, state JSON, blob store |
| TB2 | Daemon <-> loopback/LAN network clients | SMTP, IMAP, JMAP, MCP, Inbox HTTP |
| TB3 | Daemon <-> Nostr relay (WAN) | NIP-01 events, WebSocket/TCP |
| TB4 | Daemon <-> optional transport / MLS sidecar | BLE/radio framing, Iroh/Blossom, OpenMLS subprocess |
| TB5 | Daemon <-> hardware enclave | CNG/TPM/Secure Enclave calls |
| TB6 | Daemon <-> payment rails | LND REST, Cashu mint, Abundance, fiat webhooks |
| TB7 | Source tree <-> build/CI | setuptools, wheel, CI runners |
| TB8 | Inbox UI <-> untrusted mail content | HTML/Markdown/attachments |
| TB9 | Human <-> agent | typed intents, capabilities, approvals |

---

## 5. Keys and identity (A1, A3, A6)

| ID | STRIDE | Threat | Mitigation / accepted risk |
|---|---|---|---|
| TM-K-01 | Spoofing | Attacker substitutes a device key and gets an attestation signed by the demo factory CA. | `FACTORY_CA_IS_DEMO` is set unless `MIMP_FACTORY_CA_SECRET_HEX` is injected; `tests/test_security_defaults.py::TestFactoryCADemoLabel` pins the label. **Accepted:** with the default demo CA, attestation proves nothing. |
| TM-K-02 | Information disclosure | Long-term private keys leak from `mesh_state.json` or the DB. | `mesh_state.json` is redacted by design; node secrets can be AEAD-sealed with `MIMP_STATE_KEY` (`teams.py::_seal_node_secrets`, `tests/test_state_at_rest.py`). **Accepted:** without `MIMP_STATE_KEY` the secrets are plaintext in the DB; protect the data directory. |
| TM-K-03 | Tampering | Forged event ids or signatures. | NIP-01 canonical id recomputation and BIP-340 verification on relay and auth paths (`tests/test_nip01_canonical.py`, `tests/test_relay_hardening.py`, `tests/test_inbox_auth.py`). |
| TM-K-04 | Repudiation | A peer denies a signed action. | Signatures are verifiable, but no external timestamp/notary exists; the Merkle audit log is local. **Accepted.** |
| TM-K-05 | Information disclosure | Timing/power analysis recovers a key. | **Accepted risk:** pure-Python big-int arithmetic is not constant-time (`SECURITY.md`). No side-channel resistance is claimed; do not use where a local attacker can measure. |
| TM-K-06 | Denial of service | Key loss or wrong `MIMP_STATE_KEY` makes state unrecoverable. | Restore path refuses to guess: `tests/test_state_at_rest.py::TestStateAtRest.test_encrypted_at_rest_roundtrip_and_wrong_key`. **Accepted:** no key escrow exists; operators must back up. |
| TM-K-07 | Spoofing | `did:key` multicodec confusion (wrong curve/prefix). | Vector tests in `tests/test_did_key.py`. |

## 6. Relay and envelope transport (A8)

| ID | STRIDE | Threat | Mitigation / accepted risk |
|---|---|---|---|
| TM-R-01 | Spoofing | Forged event accepted by the relay. | Id and signature verification before storing (`postboxd/nostr_relay.py`, `tests/test_relay_hardening.py::TestRelayValidation`). |
| TM-R-02 | Tampering | Oversized or malformed frames crash or corrupt the relay. | Frame caps and validation (`test_oversized_tcp_frame_is_dropped_without_crash`, `test_malformed_event_rejected`). |
| TM-R-03 | Information disclosure | Relay operator sees pubkeys, timestamps and connection metadata. | **Accepted:** Nostr metadata is public by design; NIP-59 gift wrap hides sender/content from the relay, not recipient timing. |
| TM-R-04 | Denial of service | Flood of events exhausts memory. | Token-bucket rate limits and frame caps (`ratelimit.py`, `tests/test_ratelimit.py`); the store is in memory. **Accepted:** no durable backpressure or disk quota yet. |
| TM-R-05 | Repudiation | Relay loses events; sender has no receipt. | **Accepted:** the relay is a best-effort rail, not a durable mailbox. |
| TM-R-06 | Elevation of privilege | Anyone who can connect can publish. | Publishing still needs a valid signature; there is no NIP-42 AUTH and no per-pubkey policy. **Accepted:** local relay is a convenience rail. |
| TM-R-07 | Spoofing | WAN relay impersonation / downgrade. | `wss://` uses `ssl.create_default_context()` (certificate and hostname verification on); `ws://` is plaintext only when explicitly chosen (`postboxd/nostr_ws_client.py`). |

## 7. Storage and local state (A2, A5, A7)

| ID | STRIDE | Threat | Mitigation / accepted risk |
|---|---|---|---|
| TM-S-01 | Information disclosure | Message bodies and metadata are readable from the SQLite file. | **Accepted:** the DB is not encrypted as a whole; `SECURITY.md` says so. Protect the data directory / full-disk encryption. |
| TM-S-02 | Tampering | Local attacker edits the DB or audit log. | Merkle audit chain with previous-root linking (`postboxd/storage.py`); no external witness, so tampering is detectable only if a root was recorded elsewhere. **Accepted (partial).** |
| TM-S-03 | Information disclosure | Stolen attachment blob. | Blobs are AEAD-encrypted with a random per-blob key (`put_encrypted_blob`). **Caveat:** the key travels in the attachment tag stored next to the message, so this separates blob storage from the DB, not a DB attacker from the plaintext. |
| TM-S-04 | Denial of service | Disk exhaustion or a huge attachment. | Attachment size cap (8 MiB) and server limits (`tests/test_server_limits.py`). **Accepted:** no global disk quota. |
| TM-S-05 | Tampering | FTS index or migration corrupts data. | WAL mode, idempotent migrations, persistence tests (`tests/test_inbox_persistence.py`). |

## 8. Network services and transports (A2, A3, A10)

| ID | STRIDE | Threat | Mitigation / accepted risk |
|---|---|---|---|
| TM-N-01 | Spoofing | Any local process connects to the loopback services. | **Accepted:** loopback means "the local machine is trusted" (`SECURITY.md`); servers bind `127.0.0.1` by default (`tests/test_security_defaults.py::TestLoopbackDefault`). |
| TM-N-02 | Tampering | LAN attacker reads/edits IMAP/SMTP traffic. | Gateway requires TLS and app-password auth by default (`inbox/mailgw.py`, `docs/29`); cleartext and any-non-empty dev login are explicit opt-in only (`--allow-cleartext-mailgw`, `--mailgw-dev-login`). **Accepted only for trusted LANs:** never expose it beyond a trusted LAN without TLS. |
| TM-N-03 | Information disclosure | Inbox HTTP API and SSE are open when `INBOX_AUTH_KEYS` is unset. | Opt-in signed requests (kind 27235, BIP-340, replay cache, roles) when keys are configured (`inbox/auth.py`, `tests/test_inbox_auth.py`). **Accepted:** auth is off by default and the SSE stream stays exempt even when it is on (`inbox/server.py`), so a port-reachable attacker can read the event stream. |
| TM-N-04 | Elevation of privilege | A viewer or approver performs admin actions. | Role matrix: viewer GET-only, approver cannot POST `/api/withdraw`, `/api/price`, `/api/avatar/budget`, `/api/reset` (`tests/test_inbox_auth.py::TestKeyStoreAndPolicy.test_policy_matrix`, `TestHTTPAuth`). |
| TM-N-05 | Spoofing | Forged payment webhook. | Provider HMAC verified with `hmac.compare_digest` before settlement (`inbox/paid.py`, `tests/test_inbox_paid_extras.py`); missing secret fails closed with 500 (`inbox/server.py`). |
| TM-N-06 | Tampering | Webhook replay. | Settlement is idempotent (`mark_paid`/`mark_settled`, `tests/test_inbox_settlement.py`); provider timestamp headers are checked with a tolerance where supported. **Accepted (partial):** other providers rely on idempotency, not freshness. |
| TM-N-07 | Denial of service | Slow or idle clients hold handler threads. | IMAP idle timeout (60 s), HTTP rate limiting, bounded handlers (`tests/test_http_smtp_hardening.py`). |
| TM-N-08 | Tampering | Outbound HTTP to LND/Abundance/Blossom is intercepted. | Default `ssl.create_default_context()`; `POSTBOX_ALLOW_INSECURE_TLS=1` is an explicit dev-only opt-out (`tests/test_security_defaults.py::TestTLSVerifiedByDefault`). |
| TM-N-09 | Elevation of privilege | Prompt injection through mail content drives the agent. | Untrusted text is fenced and shown in a quarantined display plane; actions are typed intents gated by CaMeL planes + UCAN + postage (`postboxd/firewall.py`, `inbox/store.py`, `tests/test_ucan_verify.py`, `tests/test_inbox.py`). **Accepted (partial):** no adversarial corpus or external red-team yet. |
| TM-N-10 | Information disclosure | Secrets in environment variables (auth keys, macaroon, webhook secret) leak via process listings. | **Accepted:** env is the documented configuration channel; use a service manager with a protected environment. |

## 9. Enclaves and hardware roots (A1)

| ID | STRIDE | Threat | Mitigation / accepted risk |
|---|---|---|---|
| TM-E-01 | Spoofing | Software-only attestation is mistaken for real hardware. | `FACTORY_CA_IS_DEMO`, status labels in `README`/`SECURITY.md`, and the claim map mark the difference. **Accepted:** only Windows CNG is live. |
| TM-E-02 | Tampering | Enclave response or tag is swapped. | Enclave tag verification in `postboxd/crypto_hal.py`; CNG backend in `postboxd/win_tpm_enclave.py` (`tests/test_v05_sequential.py`, Windows only). |
| TM-E-03 | Information disclosure | Modelled backends keep the private key in process memory. | **Accepted:** Linux TPM/macOS Secure Enclave/StrongBox/ATECC are modelled or probed, not production. |
| TM-E-04 | Denial of service | Enclave unavailable or slow. | Signing failures surface as errors; there is no silent fallback to software keys. **Accepted:** availability is best-effort. |

## 10. Payments and postage (A4)

| ID | STRIDE | Threat | Mitigation / accepted risk |
|---|---|---|---|
| TM-P-01 | Spoofing | Fake fiat webhook marks an invoice paid. | HMAC per provider with constant-time compare (`inbox/paid.py`); handler rejects invalid signatures (`PermissionError`). |
| TM-P-02 | Tampering | Double settlement or refund of the same bond. | Idempotent settlement and double-settle rejection (`tests/test_inbox_paid.py::TestEngineFixedPrice.test_double_settle_rejected`, `tests/test_inbox_settlement.py`). |
| TM-P-03 | Information disclosure | LND macaroon leaks. | `LND_MACAROON_HEX` from the environment, TLS verified by default. **Accepted:** environment exposure as above. |
| TM-P-04 | Elevation of privilege | Anyone reaches `/api/withdraw` and moves funds. | Withdraw is admin-only when signed auth is on; otherwise loopback trust applies. **Accepted:** do not bind the console to a LAN without auth. |
| TM-P-05 | Repudiation | A payment is claimed but not provable. | Ledger receipts and idempotent records exist; **accepted:** no external settlement proof, and mainnet rails are unverified. |
| TM-P-06 | Tampering | Cashu mint misbehaves or lies. | The mint is a trusted third party; NUT-10/11 bonds are verified against a test mint (`tests/test_postage_bonds.py`, `tests/test_postage_integration.py`). **Accepted:** mint trust is out of scope. |
| TM-P-07 | Denial of service | Auction or bond spam. | Rate limits and escrow state machine (`tests/test_inbox_paid.py::TestAuction`). **Accepted:** economic griefing on test rails is not fully modelled. |

## 11. Build, supply chain and release (A9)

| ID | STRIDE | Threat | Mitigation / accepted risk |
|---|---|---|---|
| TM-B-01 | Tampering | A compromised dependency ships code. | Zero runtime dependencies (`pyproject.toml`), optional extras only and lazily imported; the Rust sidecar is built from in-repo source. |
| TM-B-02 | Tampering | Non-reproducible artifact hides a change. | Wheel builds are compared twice under `SOURCE_DATE_EPOCH` (`scripts/repro_build.py`, `docs/34-REPRODUCIBLE-BUILDS.md`). **Accepted:** sdist archives are not byte-identical (documented non-determinism). |
| TM-B-03 | Information disclosure | A secret is committed. | No secret is in the tree as of this review (targeted grep); **accepted:** no automated secret scanner runs in CI yet. |
| TM-B-04 | Spoofing | A release is replaced after publication. | **Accepted:** artifacts are not signed yet; tags and hashes are the only anchor. |
| TM-B-05 | Tampering | The SBOM drifts from the artifact. | SBOM is generated from `pyproject.toml` and gated (`scripts/make_sbom.py`, `scripts/check_licenses.py`). |

## 12. Accepted-risk summary (read before deploying)

1. The local machine is trusted (loopback services, unencrypted DB, plaintext state without `MIMP_STATE_KEY`).
2. The IMAP/SMTP gateway requires TLS and app-password auth by default, but is still a LAN/loopback development surface; cleartext/dev-login are explicit opt-ins and it is not internet mail.
3. Inbox signed auth is opt-in, and the SSE stream is exempt even when enabled.
4. Hardware attestation is a demo by default; only Windows CNG is live.
5. Group epochs are not RFC 9420 MLS; in-process crypto is not side-channel safe.
6. No independent audit has been completed. Do not call this project "audited", "secure" or "production-ready".
7. Payment mainnet flows are unverified; do not put real funds on it.

## 13. Out of scope

Physical attacks on the host, OS compromise, browser 0-days, the fiat payment
providers themselves, third-party relay/mint/LND operators, and social
engineering of the operator. See `docs/32-AUDIT-RFP.md` section 3.2.

## 14. Maintaining this document

Update when a trust boundary or asset changes, when a threat is fixed (link the
test), or when the audit adds findings. Every "accepted" row should have a
reason a reviewer can disagree with. The claim-to-evidence map
(`docs/claim-evidence-map.tsv`) links public claims back to tests and code.
