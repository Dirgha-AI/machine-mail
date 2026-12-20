# Machine Mail paper — v0.1.1 preprint

Review draft, 21 Dec 2026. Author: Salik Shah, Dirgha (corresponding author).
**Not submitted and not published.** Publication (GitHub release, Zenodo, arXiv or any
other public upload) is a public act and needs Salik's explicit per-instance approval.
The repository `Dirgha-AI/machine-mail` is private at the time of writing.

The manuscript describes Machine Mail and Dirgha Inbox at version 0.1.1: a loopback mail
daemon (`postboxd`, MIMP) with device-rooted `did:key` identity, NIP-59-style sealed
envelopes, a split-plane agent firewall with UCAN-gated typed intents, refundable postage
and a gated paid inbox, paired with a zero-dependency console, a TLS-required IMAP/SMTP
gateway (verified with K-9 Mail on Android over Tailscale), a PWA and a 24-tool MCP
server with a live HTTP bridge (rehearsed with a live coding agent). It separates what is
verified, what is measured, what is recorded from earlier dated observations and what is
explicitly not claimed.

## Files

- `paper.md` — manuscript source (Markdown, no YAML front matter, Savvy style: H1 title,
  author line, status line, `## Abstract`, numbered sections, 60 numbered references,
  Appendices A-D). ~11,400 words including tables and references (prose ~9,860 + table
  cells ~1,590); main text (Abstract to Acknowledgments) ~9,560 words.
- `paper.html` — **review copy regenerated directly from `paper.md`** via
  `scripts/build_paper.mjs` (Node.js zero-dependency Markdown→HTML renderer with safe HTML
  escaping and `paper.css`). Includes hero, KPI strip, inline SVG architecture and
  measurement figures, sticky TOC rail and the full manuscript.
- `paper.pdf` — A4 review copy printed from `paper.html` with headless Chrome
  (`--print-to-pdf`), one quick render on 2026-12-21: 37 pages, 1,657,808 bytes
  (~1.66 MB). See "Build" below for the exact command.
- `paper.css` — print and screen stylesheet for the review copies (adapted from the
  Savvy paper stylesheet).
- `evidence/` — evidence documents for this paper:
  - `MACHINE-MAIL-FACTS-2026-12-21.md` — verified fact sheet (release, counts, dated observations, limits);
  - `MEASUREMENTS-2026-12-21.md` — measurement log (environment, method, raw values, caveats);
  - `measurements.json` — raw JSON output of the measurement run;
  - `measure.py` — the small measurement script (in-process SMTP probe n = 10, one short console start, static counts);
  - `REFERENCE-VERIFICATION-2026-12-21.md` — reference verification log for all 60 references;
  - `urls.json`, `check_urls.py` — raw HTTP status list and the script that produced it.
- `../scripts/build_paper.mjs` — regenerates `paper.html` from `paper.md` and runs static
  checks (no YAML front matter, required header lines, contiguous references, every
  citation resolves, no uncited reference, table column consistency, word counts).
- `../.zenodo.json` — Zenodo deposit metadata (see Publication plan).

Not produced: a LaTeX `main.tex` (skipped to keep the build small; HTML + PDF + Markdown
are the review copies). A LaTeX or Overleaf version can be generated from `paper.md` later
if a venue requires it.

## Build

```powershell
node scripts/build_paper.mjs
# writes paper/paper.html and prints static-check results; exit code 1 on failure

& 'C:\Program Files\Google\Chrome\Application\chrome.exe' --headless=new --disable-gpu --no-sandbox `
  --user-data-dir='D:\Programs\Cache\temp\opencode\chrome-paper-profile' `
  --no-pdf-header-footer --print-to-pdf='D:\Projects\Public\machine-mail\paper\paper.pdf' `
  'file:///D:/Projects/Public/machine-mail/paper/paper.html'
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
| Test tree | 88 test modules, 1,150 test functions (AST); 34 modules importing `inbox` with 388 functions | counted 2026-12-21 |
| MCP tools | 24 (includes `inbox_compose`) | `len(inbox.mcp.TOOLS)` |
| CI | Ubuntu 3.11 / 3.12 / 3.13 + Windows 3.12 + audit gates; README records green on `main` at `dcef8eb` | `.github/workflows/tests.yml`, `README.md` |
| Recorded v0.1.1 local run | 1,117 passed, 29 skipped; 2 wheel/package tests in build venv (not re-run for the paper) | project record |
| Loopback SMTP round trip (fresh) | median 216.4 ms, min 199.5, max 232.2, mean 215.9 (n = 10); 11/11 delivered; mesh + two nodes init/enroll 212.5 ms | `measurements.json` |
| Console startup / footprint (fresh) | 1.274 s to first healthy `/healthz`; working set 26.76 MB (peak 26.79 MB); `GET /` 57,201 bytes in 3.5 ms | `measurements.json` |
| PWA assets (fresh) | manifest 716 B; `sw.js` 2,099 B (`inbox-shell-v3`); icons 10,934 / 32,746 / 29,860 B | `measurements.json` |
| Demo DB after shutdown (fresh) | 98,696 B (4,096 DB + 61,832 WAL + 32,768 SHM), about 96.4 KiB | `measurements.json` |
| Live relay round trip (2026-12-20) | publish 9.72 s; pull #1 7.35 s (`imported: 0`); pull #2 4.45 s (`imported: 1`, `th-imp-001`); ~25.5 s total; `VERIFIED_MACHINE`, trust 850 | 2026-12-20 rehearsal report |
| K-9 Mail on Android (2026-12-21) | Verified over Tailscale: INBOX synced, `Sent` via `\Sent`, replies as new UIDs | `docs/29` |
| MCP agent rehearsal (2026-12-21) | 13 s, exit 0, first attempt; 23 -> 24 threads; reply `th-c011-r2`; new `th-c018`; IMAP UID 3 | 2026-12-21 agent rehearsal report |
| Public relay reachability (2026-12-19) | 6 of 22 answered (27%) | v0.5 draft / project record |
| Claim-evidence map | 39 claims: 22 mapped, 15 partial, 2 gap | `docs/claim-evidence-map.tsv` |
| Audit status | No independent audit; RFP template not sent; no quote requested or received as of 2026-12-19 | `docs/32-AUDIT-RFP.md` |

Facts deliberately *not* claimed in the paper: MLS conformance (the in-process group
ratchet is an HKDF/SHA-256 epoch construction, not RFC 9420), production hardware
attestation (demo factory CA, `FACTORY_CA_IS_DEMO`), constant-time pure-Python crypto,
real BLE/LoRa/Iroh drivers, external internet mail delivery, live payment-rail settlement
(rails are mock-tested; `refund_on_reply` and slash escrow-engine methods are not called by
the store/compose reply path), a native Android APK, Thunderbird desktop verification, a
physical-phone PWA install, or browser-console session auth (`INBOX_AUTH_KEYS` protects
API/MCP clients only).

## Reference verification log

All 60 references are cited in the body and numbered contiguously (verified by
`scripts/build_paper.mjs`). Full log: `evidence/REFERENCE-VERIFICATION-2026-12-21.md`.

- **HTTP 200 on 2026-12-21** (`evidence/urls.json`): refs 1-18, 20-51, 54, 57-60 (W3C
  did:key spec at `https://w3c-ccg.github.io/did-key-spec/`; the older `did-method-key/`
  URL returns 404), including RFCs 3501, 5321, 5322, 2047, 6154, 6455, 8620, 8621, 9420,
  9162, 8032; NIPs repository and individual NIP pages; Cashu NUTs, Nutshell, LND;
  CaMeL (arXiv:2503.18813); MCP, AP2, x402; OpenMLS, Marmot, MDK; Proton Mail Bridge,
  Nostr Mail Bridge, chatmail, Delta Chat, Stalwart, Mailpit, GreenMail, Mail-0/Zero,
  OpenAgentEmail, AgentMail, mcp-email-server, K-9 Mail / Thunderbird for Android,
  Thunderbird, Bitchat, Reticulum, LXMF, Meshtastic, iroh, Blossom, Briar, SimpleX,
  Cwtch, XMTP, Matrix, libsignal, Rythm, Abundance, Phosphor Icons, Tailscale Serve,
  OpenCode.
- **Web search only**: ref 52 Kraut et al., CSCW 2002 (DOI 10.1145/587107.587108; DOI
  resolver returned 403 to the script; the v0.5 draft's attribution of this title to
  Loder et al. was corrected); ref 53 Loder, Van Alstyne and Wash 2006 (DOI
  10.2202/1538-0637.1322); ref 55 Fortune, 16 April 2018 (Earn.com acquisition by
  Coinbase; URL from search result, not fetched); ref 56 BitBounce (site found in search
  results; direct HTTPS fetch from this host failed).
- **No URL check**: ref 19 Chaum 1983 (classic paper, no URL cited). CentMail is
  mentioned in the text as a historical service without a numbered reference.

## Publication plan

Publication is owner-gated. Nothing in this repository uploads, pushes or publishes; the
steps below are for Salik to run after explicit approval.

### 1. Zenodo (preprint DOI) — recommended first deposit

Metadata is in `../.zenodo.json` and summarised here:

| Field | Value |
|---|---|
| Title | Machine Mail: Device-Rooted Identity, Capability-Gated Agent Mail, Refundable Postage and a Paid Inbox in a Loopback Mail Daemon (Preprint v0.1.1) |
| Creators | Salik Shah (Dirgha); Dirgha (Dirgha) |
| Description | The paper abstract (verbatim; see `.zenodo.json` and `paper.md`) |
| Keywords | machine mail; agentic email; did:key; Nostr; NIP-44; NIP-59; loopback mail daemon; IMAP; SMTP; MCP; capability-based security; prompt injection; paid inbox; refundable postage; Cashu; K-9 Mail; preprint |
| Licence (paper text) | Creative Commons Attribution 4.0 International (`CC-BY-4.0`); the software itself is MIT OR Apache-2.0 — choose CC-BY-4.0 for the paper text, and note the code licence in the description or a related identifier if desired |
| Resource type | Publication / Preprint (`upload_type: publication`, `publication_type: preprint`) |
| Version | 0.1.1 |
| Language | English (`eng`) |
| Publication date | 2026-12-21 |
| Related identifiers | `https://github.com/Dirgha-AI/machine-mail` (relation: documents / isSupplementTo), `https://github.com/Dirgha-AI/machine-mail/releases/tag/v0.1.1` (relation: isVersionOf) — the repository is private today; make it public (or keep the identifier as a private-repo pointer) before or with the deposit |

Step-by-step owner upload:

1. Sign in at https://zenodo.org with the account whose credentials are in the owner's
   secrets store (not in this repository).
2. Click **New upload**.
3. Upload `paper/paper.pdf` (primary) and optionally `paper/paper.md` and `paper/paper.html`
   as additional files.
4. Fill the fields from the table above (or use the **Import from .zenodo.json** /
   GitHub-Zenodo integration path if the repository is made public with `.zenodo.json` at
   its root).
5. Choose **Reserve DOI** if the DOI is wanted for the README or release notes before
   publishing; the record stays private until published.
6. Review the preview, then click **Publish**. This is the irreversible public step and is
   owner-gated. Zenodo mints a DOI; record it in the repository release notes (not on the
   marketing site; see the volatile-facts rule).
7. Optional: add the DOI badge to `README.md` after publication.

### 2. arXiv (preprint, optional)

- Primary category suggestion: **cs.CR** (Cryptography and Security); cross-list
  **cs.NI** (Networking and Internet Architecture) or **cs.DC** (Distributed, Parallel,
  and Cluster Computing). Final category choice is the owner's.
- Licence: **CC-BY-4.0** for the paper text (matches the Zenodo choice); arXiv's default
  licence is more restrictive, so choose explicitly.
- arXiv needs an arXiv account and, for a first submission or a new category, likely
  endorsement; check the current endorsement and submission-rate policy at submission
  time (`https://info.arxiv.org/help/endorsement.html`).
- Upload format: arXiv prefers LaTeX. No `main.tex` is included here; generate one from
  `paper.md` (or use the arXiv HTML/PDF route where accepted) and compile before upload.
  If a LaTeX build is too costly, Zenodo alone gives a citable DOI.
- Do not submit to arXiv and Zenodo simultaneously without deciding which is canonical;
  Zenodo can host the same PDF with the arXiv ID added as a related identifier after
  acceptance.

### 3. Alternatives / mirrors

Workshop or conference tracks in security, networking or agents (check deadlines at the
time; none are asserted here) are a later option. Mirrors such as Hugging Face Papers or
ResearchGate are not canonical; no predatory journals.

### 4. Pre-submission checklist

- [x] Manuscript rewritten in Savvy style, v0.1.1 facts, no YAML front matter.
- [x] Every number traced to a fresh measurement, a dated project record or the CI/local
      record, and labelled accordingly.
- [x] Fresh measurements taken on 2026-12-21 and logged in `evidence/`.
- [x] Reference list numbered, every reference cited, URLs checked (log in `evidence/`).
- [x] `paper.html` regenerated from `paper.md`; static checks pass.
- [x] `paper.pdf` printed from `paper.html` (one headless-Chrome pass).
- [x] `.zenodo.json` written; publication plan drafted.
- [x] IP-hygiene pass: no closed competitor product names; only projects, standards,
      papers and client software named and credited.
- [ ] Salik reviews and gives explicit per-instance approval before any public step.
- [ ] Decide whether `Dirgha-AI/machine-mail` becomes public before the deposit; if so,
      re-check that `README.md` version/test counts and `docs/claim-evidence-map.tsv`
      notes match v0.1.1 (see open items).
- [ ] Optional: generate and compile a LaTeX version if arXiv requires it.
- [ ] Owner uploads to Zenodo (and optionally arXiv); record the DOI.

## Open items / notes for the owner

- **Full test suite not re-run for the paper.** The owner asked that no heavy processes be
  run on this laptop. Static counting gives 1,150 test functions across 88 modules; the
  recorded v0.1.1 local run reports 1,117 passed and 29 skipped (1,146 outcomes; the
  4-test difference is unexplained in the record), plus 2 wheel/package tests in the build
  venv. The CI matrix was last reported green on `main` at `dcef8eb`. Re-run the suite on
  `dirgha-server` or in CI before publication if a fresh full-run number is wanted.
- **Claim-evidence map notes slightly stale for NIP-59.** `docs/claim-evidence-map.tsv`
  rows R04 and S17 still describe the envelope as JSON-envelope encoded; the changelog and
  code say the NIP-59 wire encoding has been conformant since v0.6.0 (bare NIP-44 v2
  string). The paper describes the code/changelog state and keeps the "partial" status
  because third-party NIP-59 interop is still untested. Another worker owns `docs/`; the
  TSV note should be reconciled before publication.
- **`README.md` header still says Version 0.1.0** while `pyproject.toml` is 0.1.1 and the
  content describes v0.1.1 features; another worker owns `README.md`. The paper uses
  `pyproject.toml`, the changelog and the tags.
- **Thunderbird desktop** has not been run against the gateway; the paper says so.
- **Physical-phone PWA install** was not verified (the phone was offline in the
  2026-12-20 rehearsal); owner-run item.
- **No LaTeX `main.tex`.** HTML + PDF + Markdown are the review copies; a LaTeX build is
  a small follow-up only if arXiv requires it.
- **K-9 verification and agent rehearsal are single runs** recorded in project documents
  (`D:\Programs\Capy\workspace\DEMO-REHEARSAL-REPORT.md`, `AGENT-DEMO-REHEARSAL.md`), not
  repeated trials; the paper says so in Section 5 and Section 7.
- **Zenodo / arXiv upload is owner-gated** and has not been performed.
