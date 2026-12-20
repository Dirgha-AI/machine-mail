# Security Policy

## Status

`postboxd` / MIMP is a pre-1.0 research prototype. **No independent security
audit has been completed.** The audit scope template is
[`docs/32-AUDIT-RFP.md`](docs/32-AUDIT-RFP.md); the threat model is
[`docs/31-THREAT-MODEL.md`](docs/31-THREAT-MODEL.md); issues found and fixed
during internal self-audit are in
[`docs/33-SELF-AUDIT-FIX-LOG.md`](docs/33-SELF-AUDIT-FIX-LOG.md). Do not use
this software to protect sensitive production traffic, and do not describe it
as audited, secure or production-ready.

Every public claim in this file and in `README.md` is tracked in
[`docs/claim-evidence-map.tsv`](docs/claim-evidence-map.tsv) and checked by
`scripts/check_claim_map.py`. Claims that are only partly backed by tests are
marked `partial`; claims with no test evidence are marked `gap`.

## Reporting a vulnerability

Open a private security advisory on GitHub, or email the maintainer
(Salik Shah). Please do not open a public issue for exploitable bugs. Include:
affected module, reproduction, and impact. Expect an acknowledgement within
7 days.

## What is implemented (and what the tests cover)

- **Loopback-by-default services.** SMTP, IMAP, JMAP/webmail and the Inbox
  HTTP server bind `127.0.0.1` unless `--host` is passed explicitly. Loopback
  trust means the local machine is trusted; see limitation 3.
- **Signed-request auth is opt-in.** The Inbox HTTP API enables signed-request
  auth (kind 27235, BIP-340 verified, replay cache, viewer/approver/admin
  roles) when `INBOX_AUTH_KEYS` or `INBOX_AUTH_KEYS_FILE` is configured. With
  no keys configured, auth is disabled. The SSE stream stays exempt from
  signed-request auth even when it is enabled; see limitation 8.
- **Identity and cryptography.** `did:key` encoding for secp256k1 and P-256
  is vector-tested; NIP-44 v2 passes the official test vectors; NIP-01 event
  ids and BIP-340 signatures are verified on the relay and auth paths.
- **Capability chains and key transparency.** UCAN-shaped capability chains
  are BIP-340 verified. The local key-transparency log provides Merkle
  inclusion proofs, signed checkpoints, split-view detection and consistency
  helpers. There is no public witnessed log or network gossip.
- **Relay hygiene.** The local Nostr relay verifies event ids and signatures
  before storing, and drops oversized/malformed frames without crashing.
  `wss://` clients verify certificates and hostnames using the platform trust
  store; `ws://` is plaintext and only used when chosen explicitly.
- **Webhook and payment checks.** Supported provider webhook signatures are
  verified with constant-time comparison before settlement, and settlement is
  idempotent. A missing webhook secret fails closed. Fiat provider calls and
  mainnet funds are not exercised by tests; do not put real funds on it.
- **Rate limits and frame caps.** HTTP/relay token buckets and frame/body size
  caps bound local services. There is no global disk quota.
- **Encryption at rest is optional.** Node secrets can be encrypted at rest
  with `MIMP_STATE_KEY`. Without that variable they are stored in plaintext;
  the SQLite database as a whole is not encrypted.
- **Outbound TLS is verified by default.** The LND REST adapter verifies TLS
  unless `POSTBOX_ALLOW_INSECURE_TLS=1` (or `verify_tls=False`) is set
  explicitly for local development.
- **Storage.** Messages persist in local SQLite (WAL, FTS5). Protect the data
  directory and database file accordingly.

## Known security-relevant limitations

1. **Demo factory CA.** `postboxd/crypto_hal.py` ships a built-in demo
   factory-CA secret (`FACTORY_CA_IS_DEMO`). The CLI (`init`, `serve`,
   `join`) **refuses to start with it** unless `--dev` or
   `MIMP_DEV_DEMO_CA=1` is passed explicitly. Silicon certificates issued
   with it prove nothing about real hardware. Production deployments must
   set `MIMP_FACTORY_CA_SECRET_HEX` (64 hex chars) from a protected store.
   `postbox status` reports the active mode and whether it is usable.
   Silicon certificates are time-bounded (24 h by default) and bound to the
   subject P-256 key; verification rejects a wrong CA, an expired or
   not-yet-valid certificate, a key mismatch and a bad CA signature.
   Certificates issued by older builds (no validity window) are rejected
   and must be re-issued.
2. **Group epochs are not RFC 9420 MLS.** `RatchetSession` and the team epoch
   keys in `postboxd/teams.py` are an HKDF/SHA-256 ratchet modelled on group
   ratcheting semantics, not RFC 9420 MLS ("MLS" here is a placeholder). Real
   OpenMLS exists only behind the optional Rust subprocess sidecar
   (`postboxd/mls_sidecar.py`), which must be built manually and is not wired
   into the default daemon path. Do not call the in-process construction MLS
   in deployments or publications.
3. **Loopback trust.** SMTP/IMAP/JMAP/webmail daemons bind `127.0.0.1` by
   default and assume the local machine is trusted. Binding non-loopback
   (`postbox serve --host 0.0.0.0`) exposes an unauthenticated local API.
   The Inbox IMAP/SMTP gateway is the exception: it requires TLS before
   accepting credentials and authenticates with scoped app passwords, unless
   `--allow-cleartext-mailgw` is passed explicitly (loopback dev only).
4. **TLS opt-out.** The LND REST adapter verifies TLS by default.
   `POSTBOX_ALLOW_INSECURE_TLS=1` disables verification for local development
   only; never use it with real funds.
5. **Enclave coverage.** `postbox status` prints the platform × backend
   capability matrix. Windows CNG (`bcrypt.dll`) is the only live
   hardware-key path. Linux TPM 2.0 is optional and probe-first: it needs
   `/dev/tpmrm0` or `/dev/tpm0`, an installed TPM client (optional
   `tpm2-pytss` extra or `tpm2-tools`), a persistent handle in
   `MIMP_TPM2_KEY_HANDLE`, and an injected signer; it skips cleanly when any
   is missing. macOS Secure Enclave and Android StrongBox are **probe-only**
   (availability detection only, no key operations); ATECC608B is modelled.
   The software fallback is always available and is explicitly never
   hardware-backed. The Windows CNG tests skip on non-Windows hosts.
6. **Pure-Python crypto is not side-channel safe.** Curve arithmetic is
   constant-time-*intended* but Python big-int operations are not side-channel
   safe. Not suitable where timing or power attacks are in scope.
7. **Storage is plaintext by default.** Messages persist in local SQLite
   (`*.db`) and are not encrypted as a whole; protect the data directory.
   `mesh_state.json` is redacted; secrets live in SQLite and are only sealed
   when `MIMP_STATE_KEY` is set. Losing that key makes sealed state
   unrecoverable, and there is no key escrow.
8. **Signed-request auth is opt-in and SSE is exempt.** With
   `INBOX_AUTH_KEYS` unset the HTTP API relies on loopback trust. When auth is
   enabled, `/` and `/healthz` are public and `/api/events` (SSE) is exempt
   because `EventSource` cannot send an `Authorization` header: anyone who can
   reach the port can read the event stream. Provider webhook paths are also
   exempt from signed-request auth because they carry their own HMAC.
9. **Attestations are VC-shaped, not certified VCs.**
   `postboxd/attestation.py` issues and verifies a W3C-VC-shaped P-256
   credential over the subject key, platform claims and caller-supplied
   evidence. Expiry, issuer, subject-key binding and the signature are
   enforced, and the evidence check is injectable. There is no JSON-LD
   canonicalisation, DID resolution (the issuer trust anchor is passed in),
   revocation/status list, or independent audit; evidence verification is
   only as good as the verifier the caller supplies.
10. **IMAP/SMTP gateway is a LAN/tailnet surface.** `inbox/mailgw.py`
    requires TLS before accepting credentials and authenticates with scoped
    app passwords (`inbox app-password`, or the one-command `inbox k9-setup`);
    `--allow-cleartext-mailgw` is an explicit loopback-only development
    opt-in. It exposes `INBOX` (every message of non-deleted threads as its own
    UID in chronological order) and a `Sent` mailbox advertised with the
    `\Sent` special-use flag; durable per-message UIDs, full folders
    (`Priority`, `Quarantine`, `Archive`, `Trash`), flags, IDLE push and
    per-user mailbox isolation are not implemented yet (ROADMAP M1.1). Bind it
    to loopback or a trusted LAN/tailnet only; the browser console is not
    protected by `INBOX_AUTH_KEYS` (ROADMAP M0.2).
11. **No independent audit has been completed.** The RFP and self-audit log
    are preparation artifacts, not an audit report. There is no audit result
    to cite yet.
12. **Wire-format and protocol limits.** NIP-59-style sealed envelopes use a
    JSON envelope content encoding verified against NIP-44 v2 conformance
    vectors, our own client and a live public relay round trip, but not yet
    interop-tested against an independent NIP-59 client. The local relay
    implements NIP-01/11/42/45/09/40/65/86 with optional SQLite persistence;
    NIP-17 kind-14/15 DMs travel inside kind-1059 gift wraps via the Inbox
    bridge (`publish_nip17_message`); there is no remote signer. BLE,
    LoRa/LXMF and Iroh/Blossom paths are framing models or optional extras
    without radio drivers in this repository. Key-transparency consistency
    proofs and witness cosignatures are implemented, but there is no
    independent public witness operator yet.
13. **Environment variables hold secrets.** Auth keys, the LND macaroon,
    webhook secrets and `MIMP_STATE_KEY` are read from the environment. Use a
    service manager with a protected environment; process listings may expose
    environment variables to other local users.
14. **Payment mainnet flows are unverified.** Cashu bonds are tested against a
    test mint and fiat webhooks only verify signatures/state transitions; mint,
    relay and payment-provider trust is out of scope. Do not put real funds on
    this software.

## Supported versions

Only `main` (pre-1.0 research line) is maintained. Security fixes land on
`main`; old tags are not patched.
