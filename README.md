# Dirgha Mail — Machine Mail (`postboxd` / MIMP) + Dirgha Inbox

**Author:** Salik Shah · **Licence:** MIT OR Apache-2.0 · **Status:** pre-audit research release (see below)

> **A free rail for messages.** If you have internet, why should anyone else have to carry - or charge for - your mail? Every machine deserves its own inbox, rooted in its own silicon, delivered over whatever link exists: a relay, a radio, a cable.

Machine Mail is sovereign mail infrastructure: a local daemon that turns any server,
robot, phone or AI agent into a self-certifying mail peer. It speaks ordinary
SMTP/IMAP/JMAP/MCP on `127.0.0.1` so existing software works unchanged, and moves
sealed envelopes over Nostr relays or offline mesh instead of a rented mailbox.

Product brand: **DakYak** (डाक = mail, carried by a yak). Daemon: `postboxd`.
Protocol: **MIMP** (Machine Identity Mail Protocol).

## Status

Research prototype, not a product. 300+ tests pass on Windows and Linux. Read
[`SECURITY.md`](SECURITY.md) first: no independent audit has been completed
(see [`docs/32-AUDIT-RFP.md`](docs/32-AUDIT-RFP.md) for the audit scope and
[`docs/31-THREAT-MODEL.md`](docs/31-THREAT-MODEL.md) for threats and accepted
risks), and several features are framed or modelled rather than fully
implemented (`docs/13`).

## What it does

| Capability | State |
|---|---|
| Loopback SMTP :1025, IMAP :1143, JMAP/webmail :8080, MCP stdio | implemented |
| `did:key` identity (secp256k1 + P-256), spec-conformant; hardware-backed on Windows CNG | implemented |
| NIP-44 v2 encryption (ChaCha20 + padding), official vectors | implemented |
| NIP-59-style sealed envelopes (JSON envelope encoding; third-party wire interop pending) + Double Ratchet for pairwise sessions | implemented |
| Nostr relay (TCP + WebSocket) with id/signature verification | implemented |
| BLE mesh, LoRa/LXMF, Iroh/Blossom transports | framing models / optional extras |
| MLS groups (OpenMLS sidecar), Marmot envelopes | sidecar exists; in-process epochs are an HKDF ratchet, not RFC 9420 MLS; group interop evolving |
| Hardware enclaves | Windows CNG live; Linux/macOS roadmap |

## The two hard problems

**Spam.** A free rail must still cost the sender something. Machine Mail layers:
attested identity, UCAN capabilities, the CaMeL split-plane agent firewall,
Hashcash proof-of-work, Cashu postage (refunded on reply, slashed on abuse),
refundable bonds, and TrustGrid reputation - with rate limits and frame caps at
the transport. Full design and the open-source components to interoperate with:
[`docs/20-SPAM-AND-DDOS-DEFENSE.md`](docs/20-SPAM-AND-DDOS-DEFENSE.md).

**Verification.** Senders are verified through open, auditable infrastructure:
`did:key` (hardware-backed only where a live enclave exists) -> enrolment
attestation (demo CA by default) -> key-transparency log -> UCAN -> reputation,
with Autocrypt parsing for legacy mail:
[`docs/21-SENDER-VERIFICATION.md`](docs/21-SENDER-VERIFICATION.md).

## Inbox — the agent mail console

![Dirgha Inbox — main view](docs/screenshots/inbox-main.png)
![Dirgha Inbox — quarantined prompt injection](docs/screenshots/inbox-quarantine.png)

`inbox/` is the console built on top of the engine: a zero-dependency web app
(`python -m inbox serve`, default http://127.0.0.1:8090/) where a human reviews
machine mail with trust badges, quarantined display text, capability-gated
typed intents and one-click Approve / Reject / Slash actions. It ships a
**monochrome mail UI** (folders, search, labels, stars, archive, trash,
undo-send, reply threading, attachments, bulk actions, live SSE updates,
light/dark theme), **SQLite persistence** (`--db inbox.db`), a **23-tool MCP
server** (`python -m inbox mcp`) for agents, **Avatar teammates + bounded swarm
triage**, a **Paid Inbox** (Earn.com-style priority access with auctions and
ledger/Cashu/Abundance/Stripe/Razorpay/Lemon Squeezy/Paddle/x402 rails) and an
**IMAP4rev1 + SMTP gateway** (ports 1143/1025, STARTTLS + per-device app
passwords) so K-9 Mail / Thunderbird can connect over the LAN, and an
installable PWA for the console.
Guides: [`docs/24-INBOX.md`](docs/24-INBOX.md) ·
[`docs/25-INBOX-AGENTS-AVATARS.md`](docs/25-INBOX-AGENTS-AVATARS.md) ·
[`docs/26-PAID-INBOX.md`](docs/26-PAID-INBOX.md) ·
[`docs/29-ANDROID-AND-EXTERNAL-MAIL.md`](docs/29-ANDROID-AND-EXTERNAL-MAIL.md).

## Quickstart

```powershell
py -m unittest discover -s tests -p "test_*.py" -v
py -m inbox serve --port 8090        # Inbox web console
py -m postboxd.cli init --handle edge-node-01 --org acme.mimp --db-dir ./.postboxd_data
py -m postboxd.cli serve --org acme.mimp --db-dir ./.postboxd_data --demo
```

Servers bind `127.0.0.1` by default; `--host 0.0.0.0` is for trusted LANs only
(put rate limiting in front - see `docs/20`).

## Documentation

- `docs/13` - open-source landscape audit (60+ repos, licences, verdicts)
- `docs/14` - plain-English explainer + SWOT
- `docs/15` - release and grant proposal
- `docs/16` - epic/sprint plan and status
- `docs/17` - ADR: optional crypto extras
- `docs/18` - packaging and CI
- `docs/19` - Cashu library/mint interop results
- `docs/20` - spam, abuse and DDoS defense
- `docs/21` - sender verification architecture
- `docs/22` - grant pitches
- `docs/31` - transport licence boundary and realism matrix
- `docs/08` - MIMP wire specification
- `docs/31` - threat model (assets, trust boundaries, STRIDE, accepted risks)
- `docs/32` - independent audit RFP template and quote-request placeholders
- `docs/33` - internal self-audit fix log
- `docs/34` - reproducible builds and non-determinism notes
- `docs/claim-evidence-map.tsv` - public claim -> test/code evidence map
- `SECURITY.md` - security policy and known limitations

## Licence

Dual-licensed MIT OR Apache-2.0. No blockchain token is required or issued.
