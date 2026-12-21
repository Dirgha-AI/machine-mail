# Machine Mail paper — preprint v0.1.1

Public preprint, 21 December 2026. Author: Salik Shah, Dirgha (corresponding author).
Repository: [Dirgha-AI/machine-mail](https://github.com/Dirgha-AI/machine-mail).
Paper text licensed [CC-BY-4.0](https://creativecommons.org/licenses/by/4.0/); the
Machine Mail software (`postboxd`, MIMP) and Dirgha Inbox are licensed MIT OR Apache-2.0.

The manuscript describes Machine Mail and Dirgha Inbox at version 0.1.1: a loopback mail
daemon (`postboxd`, MIMP) with device-rooted `did:key` identity, NIP-59-style sealed
envelopes, a split-plane agent firewall with UCAN-gated typed intents, refundable postage
and a gated paid inbox, paired with a zero-dependency console, a TLS-required IMAP/SMTP
gateway (verified with K-9 Mail on Android over Tailscale), a PWA and a 24-tool MCP
server with a live HTTP bridge (rehearsed with a live coding agent). A revision line covers
post-v0.1.1 `main` (waves R1–R6, unreleased): seven mailboxes with durable UIDs/SEARCH/IDLE,
FTS5 search, read-only JMAP, opt-in outbound DKIM relay and inbound SPF/DKIM/DMARC + MX
listener, an allowlist HTML sanitiser, schema migrations, RBAC/proxy auth, quotas and signed
webhooks, plus a cloud-sandbox deployment experiment. It separates what is verified, what is
measured, what is recorded from earlier dated observations and what is explicitly not claimed.

## Files

- [`paper.md`](paper.md) — manuscript source (Markdown, no YAML front matter, Savvy style:
  H1 title, author line, status line, `## Abstract`, numbered sections, 60 numbered
  references, Appendices A-D). ~12,975 words including tables (prose ~11,143 + table
  cells ~1,832), 10 tables and 60 references.
- [`paper.html`](paper.html) — **review copy regenerated directly from `paper.md`** via
  [`scripts/build_paper.mjs`](../scripts/build_paper.mjs) (Node.js zero-dependency
  Markdown→HTML renderer with safe HTML escaping and `paper.css`). Includes hero, KPI
  strip, inline SVG architecture and measurement figures, sticky TOC rail and the full
  manuscript. 158,253 bytes.
- [`paper.pdf`](paper.pdf) — A4 review copy printed from `paper.html` with headless Chrome
  (`--print-to-pdf`), re-rendered on 2026-12-21 after the R1–R6 revision: 41 pages,
  1,836,725 bytes (~1.84 MB). See "Build" below for the exact command.
- [`paper.css`](paper.css) — print and screen stylesheet for the review copies (adapted
  from the Savvy paper stylesheet).
- [`evidence/`](evidence/) — evidence documents for this paper:
  - [`MACHINE-MAIL-FACTS-2026-12-21.md`](evidence/MACHINE-MAIL-FACTS-2026-12-21.md) —
    verified fact sheet (release, counts, dated observations, limits);
  - [`MEASUREMENTS-2026-12-21.md`](evidence/MEASUREMENTS-2026-12-21.md) — measurement log
    (environment, method, raw values, caveats);
  - [`measurements.json`](evidence/measurements.json) — raw JSON output of the measurement
    run;
  - [`measure.py`](evidence/measure.py) — the small measurement script (in-process SMTP
    probe n = 10, one short console start, static counts);
  - [`REFERENCE-VERIFICATION-2026-12-21.md`](evidence/REFERENCE-VERIFICATION-2026-12-21.md)
    — reference verification log for all 60 references;
  - [`urls.json`](evidence/urls.json), [`check_urls.py`](evidence/check_urls.py) — raw HTTP
    status list and the script that produced it;
  - [`INSTABOX-EXPERIMENT-2026-12-21.md`](evidence/INSTABOX-EXPERIMENT-2026-12-21.md) —
    cloud-sandbox deployment experiment (Instabox Free microVM): creation/transfer/server
    timings and phone → sandbox relay-bridged delivery (`phone@dirgha.mail` →
    `instabox@dirgha.mail`).
- [`../scripts/build_paper.mjs`](../scripts/build_paper.mjs) — regenerates `paper.html`
  from `paper.md` and runs static checks (no YAML front matter, required header lines,
  contiguous references, every citation resolves, no uncited reference, table column
  consistency, word counts).
- [`../.zenodo.json`](../.zenodo.json) — Zenodo deposit metadata (see Archival below).
- [`../CITATION.cff`](../CITATION.cff) — citation metadata for the repository.

Not produced: a LaTeX `main.tex` (skipped to keep the build small; HTML + PDF + Markdown
are the review copies). A LaTeX or Overleaf version can be generated from `paper.md` later
if a venue requires it.

## Build

From the repository root:

```powershell
node scripts/build_paper.mjs
# writes paper/paper.html and prints static-check results; exit code 1 on failure

chrome --headless=new --disable-gpu --no-sandbox `
  --user-data-dir="$env:TEMP/chrome-paper-profile" `
  --no-pdf-header-footer --print-to-pdf="paper/paper.pdf" `
  "file:///$($PWD.Path.Replace('\','/'))/paper/paper.html"
```

The build is zero-dependency Node (24+) and writes only `paper/paper.html`. The PDF print
is a single headless-Chrome pass over a ~144 KB HTML file; it needs the Google Fonts link
to resolve for exact typography and falls back to system fonts offline.

## Verified facts (current numbers, 2026-12-21)

| Fact | Value | Source |
|---|---|---|
| Product / console / engine | Machine Mail (a Dirgha project) / Dirgha Inbox / `postboxd` (MIMP) | `README.md`, `CHANGELOG.md` |
| Release | `v0.1.1` = commit `7f0e2bd` (2026-12-21 02:37 +0530); `v0.1.0` = `292dcc7` | `git rev-parse`, `git log` |
| Package | `postboxd` 0.1.1, Python >= 3.11, zero runtime dependencies, MIT OR Apache-2.0 | `pyproject.toml` |
| Demo organisation | `dirgha.mail` (`laptop@`, `phone@`, `linux@dirgha.mail`) | `CHANGELOG.md`, `DEMO_RUNBOOK.md` |
| Test tree | `main`: 107 test modules, 1,616 test functions (AST); 50 modules importing `inbox` with 807 functions. v0.1.1 tag: 88 modules, 1,150 functions; 34 modules importing `inbox` with 388 functions | counted 2026-12-21 |
| Post-release Linux spot-check | 22 affected test modules, 386 tests, 0 failures (Python 3.12, 2026-12-21) | project record of this revision |
| MCP tools | 24 (includes `inbox_compose`) | `len(inbox.mcp.TOOLS)` |
| CI | Ubuntu 3.11 / 3.12 / 3.13 + Windows 3.12 + audit gates; README records green on `main` at `dcef8eb` | `.github/workflows/tests.yml`, `README.md` |
| Recorded v0.1.1 local run | 1,117 passed, 29 skipped; 2 wheel/package tests in build venv (not re-run for the paper) | project record |
| Loopback SMTP round trip (fresh) | median 216.4 ms, min 199.5, max 232.2, mean 215.9 (n = 10); 11/11 delivered; mesh + two nodes init/enroll 212.5 ms | `evidence/measurements.json` |
| Console startup / footprint (fresh) | 1.274 s to first healthy `/healthz`; working set 26.76 MB (peak 26.79 MB); `GET /` 57,201 bytes in 3.5 ms | `evidence/measurements.json` |
| PWA assets (fresh) | manifest 716 B; `sw.js` 2,099 B (`inbox-shell-v3` at v0.1.1; `inbox-shell-v4` on `main`); icons 10,934 / 32,746 / 29,860 B | `evidence/measurements.json` |
| Cloud sandbox experiment (2026-12-21) | Instabox Free microVM: create → ready 2 s; `serve` → first healthy 101 ms; RSS 36,840 KiB; 20.95 MiB archive pushed in 33.11 s; TLS SMTP send 1,698 ms; relay publish → verified import same second / ≤1 poll cycle; phone ↔ sandbox replies verified (`VERIFIED_MACHINE`, 850) | [`evidence/INSTABOX-EXPERIMENT-2026-12-21.md`](evidence/INSTABOX-EXPERIMENT-2026-12-21.md) |
| Demo DB after shutdown (fresh) | 98,696 B (4,096 DB + 61,832 WAL + 32,768 SHM), about 96.4 KiB | `evidence/measurements.json` |
| Live relay round trip (2026-12-20) | publish 9.72 s; pull #1 7.35 s (`imported: 0`); pull #2 4.45 s (`imported: 1`, `th-imp-001`); ~25.5 s total; `VERIFIED_MACHINE`, trust 850 | 2026-12-20 rehearsal report (project record) |
| K-9 Mail on Android (2026-12-21) | Verified over Tailscale: INBOX synced, `Sent` via `\Sent`, replies as new UIDs | 2026-12-21 device verification record |
| MCP agent rehearsal (2026-12-21) | 13 s, exit 0, first attempt; 23 -> 24 threads; reply `th-c011-r2`; new `th-c018`; IMAP UID 3 | 2026-12-21 agent rehearsal report (project record) |
| Public relay reachability (2026-12-19) | 6 of 22 answered (27%) | v0.5 draft / project record |
| Claim-evidence map | 39 claims: 22 mapped, 15 partial, 2 gap | [`docs/claim-evidence-map.tsv`](../docs/claim-evidence-map.tsv) |
| Audit status | No independent audit; RFP template not sent; no quote requested or received as of 2026-12-19 | [`docs/32-AUDIT-RFP.md`](../docs/32-AUDIT-RFP.md) |

Facts deliberately *not* claimed in the paper: MLS conformance (the in-process group
ratchet is an HKDF/SHA-256 epoch construction, not RFC 9420), production hardware
attestation (demo factory CA, `FACTORY_CA_IS_DEMO`), constant-time pure-Python crypto,
real BLE/LoRa/Iroh drivers, a complete internet mail service (the opt-in MX listener is
receive-only cleartext without STARTTLS or DKIM signing; inbound SPF/DKIM/DMARC is a subset
with no ARC; outbound relay is opt-in), live payment-rail settlement (rails are mock-tested;
`refund_on_reply` and slash escrow-engine methods are not called by the store/compose reply
path), a native Android APK, Thunderbird desktop verification, a physical-phone PWA install,
a built-in console OIDC login flow or 2FA (console session login, roles and proxy/OIDC
header auth are opt-in), or a relay fee market / public witness operator.

## Reference verification log

All 60 references are cited in the body and numbered contiguously (verified by
`scripts/build_paper.mjs`). Full log:
[`evidence/REFERENCE-VERIFICATION-2026-12-21.md`](evidence/REFERENCE-VERIFICATION-2026-12-21.md).

- **HTTP 200 on 2026-12-21** ([`evidence/urls.json`](evidence/urls.json)): refs 1-18,
  20-51, 54, 57-60 (W3C did:key spec at `https://w3c-ccg.github.io/did-key-spec/`; the
  older `did-method-key/` URL returns 404), including RFCs 3501, 5321, 5322, 2047, 6154,
  6455, 8620, 8621, 9420, 9162, 8032; NIPs repository and individual NIP pages; Cashu NUTs,
  Nutshell, LND; CaMeL (arXiv:2503.18813); MCP, AP2, x402; OpenMLS, Marmot, MDK; Proton
  Mail Bridge, Nostr Mail Bridge, chatmail, Delta Chat, Stalwart, Mailpit, GreenMail,
  an open-source webmail project (ref 35), OpenAgentEmail, a hosted agent-email service
  (ref 37), mcp-email-server, K-9 Mail / Thunderbird for Android, Thunderbird, Bitchat,
  Reticulum, LXMF, Meshtastic, iroh, Blossom, Briar, SimpleX, Cwtch, XMTP, Matrix,
  libsignal, Rythm, Abundance, Phosphor Icons, Tailscale Serve, OpenCode.
- **Web search only**: ref 52 Kraut et al., CSCW 2002 (DOI 10.1145/587107.587108; DOI
  resolver returned 403 to the script; the v0.5 draft's attribution of this title to
  Loder et al. was corrected); ref 53 Loder, Van Alstyne and Wash 2006 (DOI
  10.2202/1538-0637.1322); ref 55 Fortune, 16 April 2018 (Earn.com acquisition by
  Coinbase; URL from search result, not fetched); ref 56 BitBounce (site found in search
  results; direct HTTPS fetch from this host failed).
- **No URL check**: ref 19 Chaum 1983 (classic paper, no URL cited). CentMail is
  mentioned in the text as a historical service without a numbered reference.

## Citation

Use [`CITATION.cff`](../CITATION.cff) at the repository root for the citation metadata
(author, title, version 0.1.1, release date 2026-12-21, licence, repository URL, DOI).
The preprint is archived on Zenodo: **DOI [10.5281/zenodo.25474892](https://doi.org/10.5281/zenodo.25474892)**
(concept DOI [10.5281/zenodo.25474891](https://doi.org/10.5281/zenodo.25474891), record
[25474892](https://zenodo.org/records/25474892), published 2026-12-21). Cite the DOI or the
version tag `v0.1.1`.

## Archival

Archived on Zenodo on 2026-12-21: **DOI 10.5281/zenodo.25474892** (concept DOI
10.5281/zenodo.25474891). The deposit metadata is in
[`../.zenodo.json`](../.zenodo.json) and summarised here:

| Field | Value |
|---|---|
| Title | Machine Mail: Device-Rooted Identity, Capability-Gated Agent Mail, Refundable Postage and a Paid Inbox in a Loopback Mail Daemon (Preprint v0.1.1) |
| Creators | Salik Shah (Dirgha AI; ORCID [0009-0006-5703-6647](https://orcid.org/0009-0006-5703-6647)) |
| DOI | 10.5281/zenodo.25474892 (version); 10.5281/zenodo.25474891 (concept) |
| Description | The paper abstract (verbatim; see `.zenodo.json` and `paper.md`) |
| Keywords | machine mail; agentic email; did:key; Nostr; NIP-44; NIP-59; loopback mail daemon; IMAP; SMTP; MCP; capability-based security; prompt injection; paid inbox; refundable postage; Cashu; K-9 Mail; preprint |
| Licence (paper text) | Creative Commons Attribution 4.0 International (`CC-BY-4.0`); the software itself is MIT OR Apache-2.0 |
| Resource type | Publication / Preprint (`upload_type: publication`, `publication_type: preprint`) |
| Version | 0.1.1 |
| Language | English (`eng`) |
| Publication date | 2026-12-21 |
| Related identifiers | `https://github.com/Dirgha-AI/machine-mail` (relation: documents), `https://github.com/Dirgha-AI/machine-mail/releases/tag/v0.1.1` (relation: isSupplementedBy) |

Archival upload: `paper/paper.pdf` (1.84 MB, 41 pages) was uploaded as the primary file on
2026-12-21 with the metadata above; Zenodo minted DOI 10.5281/zenodo.25474892 (concept DOI
10.5281/zenodo.25474891).

## Notes and open items

- **Full test suite not re-run for the paper.** To keep the build light, no heavy
  processes were run for the paper. Static counting gives 1,150 test functions across 88
  modules at the v0.1.1 tag and 1,616 across 107 modules on post-release `main`; the
  recorded v0.1.1 local run reports 1,117 passed and 29 skipped (1,146 outcomes; the
  4-test difference is unexplained in the record), plus 2 wheel/package tests in the build
  venv. For the revision, 22 affected modules (386 tests) passed on Linux (Python 3.12) on
  2026-12-21. The CI matrix was last reported green on `main` at `dcef8eb`. A fresh
  full-suite run in CI is a reasonable follow-up.
- **Claim-evidence map notes slightly stale for NIP-59.** `docs/claim-evidence-map.tsv`
  rows R04 and S17 still describe the envelope as JSON-envelope encoded; the changelog and
  code say the NIP-59 wire encoding has been conformant since v0.6.0 (bare NIP-44 v2
  string). The paper describes the code/changelog state and keeps the "partial" status
  because third-party NIP-59 interop is still untested.
- **Thunderbird desktop** has not been run against the gateway; the paper says so.
- **Physical-phone PWA install** was not verified (the phone was offline in the
  2026-12-20 rehearsal); the paper says so.
- **No LaTeX `main.tex`.** HTML + PDF + Markdown are the review copies; a LaTeX build is
  a small follow-up only if a venue requires it.
- **K-9 verification and agent rehearsal are single runs** recorded in project documents
  dated 2026-12-20 and 2026-12-21, not repeated trials; the paper says so in Section 5 and
  Section 7.
- **No external audit yet.** No independent security audit has been completed. The Zenodo
  DOI was minted on 2026-12-21: 10.5281/zenodo.25474892 (concept 10.5281/zenodo.25474891).
