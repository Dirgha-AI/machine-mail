# Release & Grant Proposal

**Date:** 2026-12-19 · Proposes the first public release of Machine Mail and the
grant sequence. Nothing here has been pushed: public acts require Salik's
explicit per-instance approval.

## 1. Release proposal

**Version:** `0.2.0` (pre-audit research release). The changelog currently
labels the prototype `1.0.0`; `0.x` is the honest signal for an unaudited
research daemon, and `1.0.0` should wait for an external crypto review.

**Tag:** annotated `v0.2.0`, one per product, never force-pushed.

**Highlights for the release notes**
- NIP-44 v2-conformant payload encryption (ChaCha20, padding, HMAC) verified
  against official vectors.
- Spec-conformant `did:key` (secp256k1 `zQ3sh…`, P-256 `zDn…`).
- Relay validates NIP-01 event ids + bounded frames.
- Secure defaults: loopback binding, TLS verification, demo CA labelled,
  optional at-rest encryption with `MIMP_STATE_KEY`.
- Dual MIT/Apache-2.0 licence, SECURITY.md, CONTRIBUTING.md, CI matrix
  (Python 3.11–3.13).

**Pre-release checklist (all must pass)**
1. Full suite green on Windows **and** Linux (mlai cloud sandbox or
   `dirgha-server`) for 3.11/3.12.
2. No secrets in tree: `git grep` for key material; `mesh_state.json` is
   redacted by design.
9. Confirm `git log --format='%an <%ae>'` shows only `Salik Shah`.

**Publication mechanics (needs approval)**
- `git init` already done; final commit, then `gh repo create salikshah/postboxd
  --public --source . --push` **only after** Salik says "publish".
- Default backup remote stays the private Gitea (`salik/postboxd-backup`).
- PyPI package name: `postboxd` (reserve before paper submission).

## 2. Paper

Draft: `D:\Programs\Capy\workspace\machine-mail-paper\paper.md`. Scope is
deliberately limited to what the code demonstrates (attestation-bound
identity, split-plane firewall, postage semantics, measured loopback
latency) and cites the interop targets (Marmot/MDK, OpenMLS, chatmail,
Cashu, CaMeL, NIP-17/44/59). Before submission: add the landscape audit
citation, a real-vector NIP-44 section, a Linux timing table, and an
independent review of claims.

## 3. Grant targets and process (2027)

| Order | Funder | Ask | When | Gate |
|---|---|---|---|---|
| 1 | **OpenSats** Nostr Fund | $25–100k | Jan window (first 2 months of quarter) | Public repo, 2 reference letters, one-page proposal, 2-min video |
| 2 | **NLnet Restack** | €5–50k first grant | 3 Jan 2027 deadline, then odd months | Strong European dimension; pitch core mail/Nostr bridge, not AI agents |
| 3 | **Spiral** | ~$100k/12m | Rolling | Detailed proposal + prototype + <1 min video |
| 4 | **HRF / OTF** | $50–200k | Rolling | Must serve people under repressive regimes; specific beneficiaries |
| 5 | **Sovereign Tech Fund** | >€50k | Later | Established technology with dependents, not a prototype |

**Process per application:** verify claims against the code (reviewers do
independent fact-checking), one page + references + video, progress reports
every 90 days, and never double-bill the same milestone across funders.
```
