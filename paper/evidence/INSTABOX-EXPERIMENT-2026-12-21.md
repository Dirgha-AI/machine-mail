# Cloud sandbox experiment — Instabox — 2026-12-21

Evidence for the preprint: running the Machine Mail node and console inside a
commercial Firecracker microVM sandbox (Instabox, Free plan) and delivering mail into
it from a phone mail client over a public relay bridge. Raw logs and scripts are kept in
the project workspace (`instabox-experiment/`); this file records the reproducible
facts and timings.

## 1. Environment

- Sandbox: Instabox `mm-desk` (`m_agrjm4zn5fzw3v7a5jntxedgla`), template
  `agent-browser@2026-12-17.t48ed459b`, Free plan (1 machine limit).
- Guest: 4 vCPU, 8,032 MiB RAM, 20 GiB persistent `/data`, Debian 13, Python 3.13.5.
- Repository at `7f0e2bd` (v0.1.1) pushed as a 20.95 MiB tar archive and extracted to
  `/data/mm`; zero runtime dependencies.
- Laptop side: Windows 10, CPython 3.12.6, demo inbox server with TLS IMAP 1143 / SMTP
  14670 and app password for `phone@dirgha.mail` (K-9 Mail over Tailscale).
- Sandbox identity: `instabox@dirgha.mail` (node HAL handle `instabox`, org
  `dirgha.mail`; `INBOX_OWNER=instabox@dirgha.mail`), scoped app password created for
  IMAP/SMTP. Sandbox Nostr pubkey:
  `41f32a662ee106a74b39d8037d14071ce3acbe969ab2eb06807d7b2a059f0f1c`.

## 2. Measured timings

| Step | Value |
|---|---|
| Sandbox `create` → `readyAt` | 2 s (created 02:34:20Z, ready 02:34:22Z) |
| Sandbox `create` → `updatedAt` | 3 s (02:34:23Z) |
| `port publish --private` (HTTPS console URL) | 3.04 s |
| `instabox cp` small file (CLI round trip) | 7.71 s |
| `instabox exec -- true` (CLI round trip) | 4.30 s |
| `instabox port ls` | 2.84 s |
| `instabox push` 20.95 MiB archive | 33.11 s (≈ 0.63 MiB/s) |
| `python3 -m inbox serve` → first healthy `/healthz` in box | **101 ms** (6 seed threads) |
| Server RSS at start in box | 36,840 KiB |
| TLS SMTP login + send on laptop gateway | 1,698 ms |
| Relay publish → import (first test) | same second (02:38:39Z) via `relay.primal.net` |
| Relay publish → import (real phone mail) | ≤ 1 pull cycle (~4 s), via `relay.ditto.pub` |
| End-to-end phone → sandbox | SMTP store → forwarder poll (≤ 3 s) → publish → relay → pull (≤ 4 s): a few seconds |

## 3. Delivery path (no inbound ports on the sandbox)

1. Phone K-9 (account `phone@dirgha.mail`) sends over Tailscale to the laptop TLS SMTP
   gateway (implicit TLS 14670). The gateway stores the thread in the laptop store
   (`th-c021`, `th-c022`; from `phone@dirgha.mail` to `instabox@dirgha.mail`).
2. A workspace forwarder (`relay_forward.py`) polls the laptop SQLite snapshot (3 s) and
   publishes each new message addressed to `instabox@dirgha.mail` as a NIP-59 gift wrap
   (kind 1059, NIP-44 encrypted seal, P-256 enclave tag over the rumor) to the sandbox
   pubkey on two public relays (`wss://relay.primal.net`, `wss://relay.ditto.pub`).
   Sender HAL handle `phone` → `from` tag `phone@dirgha.mail`.
3. In the sandbox, `relay_pull.py` polls both relays (4 s), unwraps with the sandbox node
   key, verifies the P-256 enclave tag, and POSTs the rumor to the live console's
   `/api/import` endpoint (needed because the running server holds the store in memory and
   does not observe another process's SQLite writes).
4. The console (published as a private HTTPS URL) shows the imported thread immediately:
   `VERIFIED_MACHINE`, trust score 850, `from_did` present.

## 4. Results

| Test | Laptop thread | Sandbox thread | Trust | Relays | Outcome |
|---|---|---|---|---|---|
| Scripted test mail (`Hello instabox from phone`) | `th-c021` | `th-imp-001` | VERIFIED_MACHINE / 850 | 2/2 published | imported, HTTP 200 |
| Real phone mail (subject/body `hi`) | `th-c022` | `th-imp-002` | VERIFIED_MACHINE / 850 | 2/2 published | imported, HTTP 200 |

Sandbox console after both deliveries: 8 threads (6 seed + 2 imported). Sandbox server
started with 6 seed threads and was healthy in 101 ms.

### Reply round-trip (after clearing the sandbox inbox to 0 threads)

A third phone mail ("Hello world!" — *"Hey, I'm writing from phone. Confirm receipt."*)
was forwarded to the sandbox as `th-imp-001` (VERIFIED_MACHINE 850) into an otherwise
empty inbox. The sandbox identity then replied via the console API (`/api/compose` on
`th-imp-001`, from `instabox@dirgha.mail` to `phone@dirgha.mail`) and the reply was
published back over the relay (rumor `aa80c9a9d5d1…`, wrap `7c93325cdc52…`, accepted by
both relays). A laptop-side puller unwrapped and verified the reply (VERIFIED_MACHINE 850)
and delivered it to the phone's INBOX (`Re: Hello world!`); IMAP verification shows INBOX
UID 3 with `From: instabox@dirgha.mail`, `Subject: Re: Hello world!`. Note: imported MIMP
rumors do not carry a `to` field, so the laptop puller delivers the verified reply to the
phone mailbox via a local compose rather than a raw `/api/import` (which would create a
legacy thread owned by the default owner).

## 5. Observations and limits

- The Free plan allows one concurrent sandbox; the experiment therefore uses a single
  sandbox plus the real phone (Tailscale) and a relay bridge rather than a multi-sandbox
  topology. Credits ($1,000) do not change plan limits; Pro unlocks more machines.
- Public-relay propagation varied: the first mail was imported from `relay.primal.net` in
  the same second; the second was imported from `relay.ditto.pub` on the next query. The
  pull loop deduplicates by rumor id, so a message already imported from one relay is not
  duplicated when the other relay returns it.
- Imported MIMP rumors show the thread-list subject as the intent id (`mail.compose.v1`)
  rather than the email subject; the message body and `typed_intent.args.to` are intact.
  This is existing `import_mimp_rumor` behaviour (non-NIP-17 kinds use the intent as the
  thread subject), recorded here as a known limitation rather than a sandbox defect.
- The sandbox HTTP console was exposed only through a private tokenised URL; the
  sandbox has no inbound IMAP/SMTP listener in this run (`--no-mailgw`). The phone talks
  to the laptop gateway; the sandbox is reached only through outbound relay polling.
- Not measured here: multi-sandbox topology, Android template + K-9 APK, snapshot/fork
  timings, paid-plan limits.

## 6. Reproduce

Scripts (workspace `instabox-experiment/`): `relay_pull.py` (sandbox), `relay_forward.py`
(laptop), `send_test.py` (SMTP test), `sandbox_setup.sh`, `sandbox_check.py`,
`fundamentals.json`. Logs: sandbox `/data/mm/server.log`, `/data/mm-relay/pull.log`,
`/data/mm-relay/pull-state.json`; laptop `laptop-server.log`, `forwarder.log`,
`forward-state.json`.
