# Inbox: UI/UX lineage, taxonomy, MCP and Avatars/Swarm

**Date:** 2026-12-19 · Companion to `24-INBOX.md`

## 1. Where the UI/UX layer comes from

Inbox borrows interaction patterns from established open-source and product
inboxes, and the agent-mail taxonomy from the closest open-source peer:

| Source | Licence | What was borrowed |
|---|---|---|
| **Mail-0/Zero** (`Mail-0/Zero`, 10.9k★) | MIT | Design tokens (dark palette, radii, Geist font stack) from `apps/mail/app/globals.css`, and the Gmail-style 3-pane layout (folder sidebar, thread list with avatar/star/snippet, reading pane, compose) |
| **OpenAgentEmail** (`openagentemail/openagentemail`) | Apache-2.0 | Task states (`submitted`, `working`, `input-required`, `completed`, `failed`), the **UNTRUSTED EXTERNAL EMAIL** nonce fence for external content, the mail / task / approval tool split, and the rule that an approval records a decision and never executes it |
| **Wh1isper/mcp-email-server** | BSD-3 | MCP tool naming and allowlist-style surface |
| **Gmail / Linear / Superhuman-style inbox** | patterns | List + detail split, filter tabs, search, `j`/`k` navigation, `a`/`r`/`s` quick actions, trust chips |
| **Proton Bridge / Nostr Mail Bridge** | GPL-3.0 / MIT | Loopback and SMTP↔Nostr bridge concepts (not code) |
| **Dirgha Avatars + relay/swarm** (`D:\Projects\Public\dirgha\public`, `docs/architecture/AVATARS.md`, `AVATARS-RELAYS.md`) | own project | Avatar teammates (role, instructions, model, status, colour, memory) and the relay-swarm pattern: independent legs propose, a host-side evaluator scores, only the best is promoted |

No GPL/AGPL code was copied. The visual design is original (dark, zero-asset,
vanilla JS) so the app runs offline with no build step.

## 2. Shared taxonomy (`inbox/taxonomy.py`)

- **Trust levels:** `VERIFIED_MACHINE`, `CLASS_ONLY`, `UNVERIFIED_LEGACY`, `QUARANTINED`
- **Classifications:** `PROGRAMMATIC_DETERMINISTIC`, `AGENTIC_LOCAL_LLM`, `QUARANTINED`
- **Flags:** `OK`, `PROMPT_INJECTION`, `UNSIGNED_LEGACY_INTENT`, `CLASS_ONLY_ATTESTATION`,
  `CAPABILITY_MISMATCH`, `HIGH_RISK_COMMAND`, `NOT_FULLY_VERIFIED`
- **Actions:** `approve`, `reject`, `slash`, `refund`
- **Task states:** `submitted`, `working`, `input-required`, `completed`, `failed`

Exposed at `GET /api/taxonomy` and as the MCP resource `inbox://taxonomy`.

## 3. MCP server (`inbox/mcp.py`, `python -m inbox mcp`)

JSON-RPC 2.0 over stdio (also served over HTTP at `POST /mcp`); the same store
the web console uses, so humans and agents work one inbox together. The server
defines 24 tools; the core ones:

| Tool | Purpose |
|---|---|
| `inbox_list_threads` | filter: `all` / `needs_review` / `quarantined` / `verified` |
| `inbox_get_thread` | messages, trust verdict, triage, fenced untrusted text, swarm result |
| `inbox_triage_thread` | deterministic classification, flags, rationale |
| `inbox_act` | approve / reject / slash / refund (gate enforced; 403 on quarantined or unverified approve) |
| `inbox_search` | subject, sender, intent or display-text search |
| `inbox_stats` | counters including `by_classification` |
| `inbox_taxonomy` | the shared vocabulary |
| `inbox_list_avatars` | Avatar teammates and their assignments |
| `inbox_assign_avatar` | assign a thread to an Avatar |
| `inbox_run_swarm` | bounded Avatar swarm triage (proposes only) |
| `inbox_compose` | compose a new mail or reply (`reply_to_thread`); local `@dirgha.mail` recipients land in INBOX |

## 4. Avatars and swarm (`inbox/avatars.py`, `inbox/swarm.py`)

- **Avatars** are persistent teammates with a role, versioned instructions, a
  model, a status, a colour and memory: `Triage`, `Sentinel` (security),
  `Ledger` (finance), `Ops`.
- **Swarm triage**: for a thread, each Avatar (up to `max_legs`) is one bounded
  leg that independently proposes an action and confidence. The console runs 3
  legs by default from the four Avatar teammates (Triage, Sentinel, Ledger,
  Ops), so the default legs are Triage, Sentinel and Ledger. A host-side
  evaluator scores every leg against deterministic policy (agreement +
  confidence, with a hard penalty for approving quarantined content). The best
  leg is promoted when it scores ≥ 70; the swarm never executes anything.
- The result is stored on the thread and shown in the console (per-leg score,
  promoted badge) and in `inbox_get_thread`.

## 5. What is still roadmap

- Real LLM-backed Avatar proposals (Fireworks Nexus) behind the same evaluator.
- Team chat / captain actions (from Dirgha Avatars) mapped to thread assignment.

Already implemented: persistent SQLite storage of avatar memory and budgets
(`--db`) and per-Avatar budgets with over-budget refusal (409) (`POST
/api/avatar/budget`, `POST /api/avatar/spend`; see `26-PAID-INBOX.md`).
