# 31 - Transport licence boundary and realism matrix

- **Status:** accepted
- **Date:** 2026-12-19
- **Related:** `docs/13-LANDSCAPE-AUDIT.md`, `docs/17-ADR-OPTIONAL-EXTRAS.md`,
  `postboxd/transport_registry.py`, `postboxd/transport_adapters.py`

## Why this document exists

Machine Mail carries mail over several bearers with very different legal and
technical realities. Some are ordinary permissive libraries, some are
custom-licensed external processes, some are copyleft device firmware, and
some are platform APIs that only exist on the user's phone. A single sentence
like "supports Reticulum" would be a lie in every one of those cases.

This document records, per transport, **what ships in this repository**,
**what the user must install or run themselves**, and **which licence boundary
applies**. The machine-readable version is
`postboxd/transport_registry.py`, surfaced by `postbox transports`.

## What ships in the tree

- All adapter code in `postboxd/transport.py`, `postboxd/transport_adapters.py`
  and `postboxd/radio_bridge.py` is original work, dual-licensed
  **MIT OR Apache-2.0** with the rest of the project.
- **No third-party transport code is vendored.** There is no copy of a
  Reticulum module, a Meshtastic client, an iroh wheel, a pyserial port layer
  or a Bluetooth stack in this repository.
- Optional dependencies are declared in `pyproject.toml` under
  `[project.optional-dependencies]` and installed by the user. The core
  (`dependencies = []`) never requires them.

## Matrix

Licence status uses the same three values as the registry:

- **permissive** - MIT/Apache-2.0/BSD-style code, either original or a
  user-installed optional extra.
- **injectable-only** - no third-party code ships; the caller injects the
  boundary (a GATT object, a serial port, a socket).
- **not-bundled** - third-party code exists but is never imported or
  distributed here: it stays an external process or device.

| Transport | In-tree implementation | Third party | Licence | Boundary | Ships by default | Optional |
|---|---|---|---|---|---|---|
| **Nostr relay** | `postboxd/nostr_relay.py`, `postboxd/nostr_ws_client.py` | none | permissive (original) | in-process relay + TCP/WebSocket client | yes | no |
| **iroh** | `IrohTransport`, `BlobStreamProtocol` (`postboxd/transport.py`) | `iroh` wheel via the `iroh` extra | permissive (Apache-2.0 OR MIT) | lazy import inside the constructor; `TransportUnavailable` when absent | adapter yes, dependency no | yes - `pip install 'postboxd[iroh]'` |
| **Blossom blob store** | `BlossomBlobAdapter` (`postboxd/transport_adapters.py`), Blossom mirror in `postboxd/storage.py` | BUD-01 spec only (no code) | permissive (spec is Unlicense; our client is original) | stdlib `urllib` HTTP; a server URL is configured by the user | yes | server external |
| **Reticulum sidecar** | `ReticulumSidecarAdapter` (JSON-lines protocol) | Reticulum / LXMF | **not-bundled** (custom non-OSI licence) | external sidecar process only; `RNS` is never imported | adapter yes, sidecar no | yes - user runs the sidecar; legal counsel advised |
| **Meshtastic** | `MeshtasticAdapter` (thin length-prefixed JSON model) | vendor firmware / Python client | **not-bundled** (copyleft device stack) | injected serial/TCP boundary; the vendor client is never imported | adapter yes, client no | yes - a device or gateway |
| **BLE courier** | `BLECourier` (fragmentation, dedupe, TTL, spray-and-wait) | platform GATT | **injectable-only** | injected GATT object; no radio stack bundled | yes | yes - a platform BLE implementation |

Supporting optional extras from the same policy: `serial` (pyserial) for real
KISS/RNode ports, `crypto` and `pgp` for verified OpenPGP/DKIM.

## Realism labels

The registry labels every transport so documentation and UIs can only claim
what is proven:

| Label | Meaning |
|---|---|
| `real` | The shipped code speaks the actual protocol over the actual boundary (e.g. the in-tree NIP-01 relay client/server; Blossom HTTP once a URL is configured). |
| `simulated` | The protocol is modelled in-tree (framing, state machine) but the peer, hardware or external process is not real in this environment (e.g. iroh streams-only blob framing; an injected serial/TCP or GATT boundary). |
| `mock` | Only an injected mock/fixture boundary is present, as in the transport tests. |
| `unavailable` | The optional module, binary, server URL or boundary is absent. The code says so and tests skip with a reason - they never fail or pretend. |

Current defaults with nothing configured: Nostr relay is `real`; iroh is
`unavailable` (or `simulated` when the extra is installed); Blossom is
`unavailable` without `BLOSSOM_SERVER_URL` (then `real`); the Reticulum
sidecar, Meshtastic and BLE courier are `unavailable` until a boundary is
injected. Tests inject mock boundaries and report `mock`.

## Rules for future transports

1. Never import a copyleft or custom-licensed transport stack. Use a sidecar,
   a subprocess or an injected boundary.
2. One import site per optional capability, inside the function or
   constructor that needs it; a named error with the install hint when absent.
3. No silent fallbacks: if the bearer is absent, the registry says
   `unavailable` and the caller decides what to do.
4. Add the dependency's licence to this matrix before the first line of code.
5. Tests must pass with zero extras: absence is simulated with the documented
   `sys.modules` pattern or a skip with a reason.

## What does not ship

- No Reticulum/LXMF source code (custom licence, AI-training restriction).
- No Meshtastic firmware or Python client (copyleft).
- No iroh wheel in the repository or as a hard dependency.
- No Bluetooth or LoRa driver; the radio edge is an injected boundary.
- No third-party code without a provenance record and NOTICE update.
