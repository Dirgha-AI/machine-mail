# AGENTS.md — Machine Mail (`postboxd` / MIMP)

Instructions for coding agents working in this repository. The operator's
global rules (`AGENTS.md` / `SHARED_MEMORY.md` in the home directory) always
take precedence over this file.

## What this is

A Python 3.11+ **stdlib-only** daemon giving machines and AI agents
hardware-attested inboxes: loopback SMTP/IMAP/JMAP/MCP on `127.0.0.1`,
sealed NIP-59-style envelopes over Nostr relays, mesh transports, and
capability-gated agent mail (`docs/13` has the landscape).

## Golden rules

1. **Zero runtime dependencies.** `pyproject.toml` keeps `dependencies = []`.
   Optional extras only (`crypto`, `pgp`, `iroh`, `serial`), always lazily
   imported (see `docs/17-ADR-OPTIONAL-EXTRAS.md`).
2. **No pushes without explicit per-instance approval.** Local commits are
   fine. The remote is `Dirgha-AI/machine-mail` (private first).
3. **Claim only what the code does.** If a transport is a framing model, say
   so. Never call the epoch ratchet "MLS".
4. **Verify before claiming.** Run the command and read the result.
5. **Secret hygiene.** Never commit keys; `mesh_state.json` is redacted by
   design, secrets live in SQLite (`MIMP_STATE_KEY` encrypts them at rest).

## Build & test

```powershell
# full suite (Windows laptop; ~2 min)
py -m unittest discover -s tests -p "test_*.py" -v

# single module
py -m unittest tests.test_ratchet -v

# Linux gate (authoritative CI): copy the tree, then
ssh dirgha-server "cd /root/suite-test/machine-mail && python3 -m unittest discover -s tests -p 'test_*.py'"
```

Python used for development: 3.12.6 (`uv`-managed). The suite also runs on
3.11 (mlai sandbox) and 3.12.3 (dirgha-server). Windows-only tests skip on
Linux and vice versa.

## Architecture map

| Area | Files | Notes |
|---|---|---|
| Identity/crypto | `crypto_hal.py`, `win_tpm_enclave.py` | secp256k1 + P-256, NIP-44 v2, did:key, NIP-59 |
| Ratchets | `ratchet.py` | Double Ratchet (pairwise); group epoch ratchet lives in `teams.py` |
| Storage | `storage.py` | SQLite + FTS5, Merkle audit, blob store, kv |
| Bridges | `bridges.py` | SMTP/IMAP/JMAP/MCP on loopback |
| Org/teams | `teams.py` | `@<org>.mimp`, broadcast/anycast/quorum, persistence |
| Firewall | `firewall.py` | CaMeL planes, UCAN (BIP-340 verified), PoW, Cashu postage |
| Postage | `postage.py` | Refundable bonds, NUT-10 secrets |
| Transports | `nostr_relay.py`, `nostr_ws_client.py`, `transport.py`, `*_bridge.py` | relay real; BLE/LoRa framing models; iroh optional |
| Interop | `email_interop.py`, `marmot.py`, `mls_sidecar.py` | MIME/OpenPGP, Marmot envelopes, OpenMLS sidecar |
| Economy | `abundance_escrow.py`, `commercial_cloud.py`, `machine_economy_depin.py` | optional add-ons, lazily exported |

## Parallel work

Waves of agents may run at once: each lane owns an exclusive write area,
never two owners on one file, and the coordinator runs the full suite on
Windows **and** `dirgha-server` before integration. If you are a lane
worker: do not run git commands, do not touch files outside your area, and
return your acceptance command's output.

## Release state

See `docs/15-RELEASE-AND-GRANT-PROPOSAL.md` and `docs/18-PACKAGING-AND-CI.md`.
Not audited; read `SECURITY.md` before making security claims.
