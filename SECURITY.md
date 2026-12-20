# Security Policy

## Status

`postboxd` / MIMP is a research prototype. It has **not** had an independent
security audit. Do not use it to protect sensitive production traffic yet.
Known limitations are listed below; treat any claim not backed by a test in
`tests/` as aspirational.

## Reporting a vulnerability

Open a private security advisory on GitHub, or email the maintainer
(Salik Shah). Please do not open a public issue for exploitable bugs.
Include: affected module, reproduction, and impact. Expect an acknowledgement
within 7 days.

## Known security-relevant limitations

1. **Demo factory CA.** `postboxd/crypto_hal.py` ships a built-in demo
   factory-CA secret (`FACTORY_CA_IS_DEMO`). Silicon certificates issued
   with it prove nothing about real hardware. Production deployments must
   set `MIMP_FACTORY_CA_SECRET_HEX` (64 hex chars) from a protected store.
2. **"MLS" is a placeholder.** `RatchetSession` and the team epoch keys are
   an HKDF/SHA-256 ratchet modelled on MLS semantics, not RFC 9420 MLS.
   Do not describe it as MLS in deployments or publications.
3. **Loopback trust.** SMTP/IMAP/JMAP/webmail daemons bind `127.0.0.1` by
   default and assume the local machine is trusted. Binding non-loopback
   (`postbox serve --host 0.0.0.0`) exposes an unauthenticated local API.
   The Inbox IMAP/SMTP gateway is the exception: it requires TLS before
   accepting credentials and authenticates with scoped app passwords, unless
   `--allow-cleartext-mailgw` is passed explicitly (loopback dev only).
4. **TLS opt-out.** The LND REST adapter verifies TLS by default.
   `POSTBOX_ALLOW_INSECURE_TLS=1` disables verification for local dev only.
5. **Enclave coverage.** Windows CNG (via `bcrypt.dll`) is the only live
   hardware-enclave path. Linux TPM 2.0, macOS Secure Enclave, Android
   StrongBox and ATECC608B backends are modelled/probed, not production.
6. **Pure-Python crypto.** Curve arithmetic is constant-time-*intended* but
   Python big-int operations are not side-channel safe. Not suitable where
   timing/power attacks are in scope.
7. **No forward-secrecy guarantee across stores.** Messages persist in
   local SQLite (`*.db`); protect the data directory accordingly.

## Supported versions

Only `main` (pre-1.0 research line) is maintained.
