# 31 — Local Nostr Relay Completeness (`postboxd/nostr_relay.py`)

The local relay (`LocalNostrRelayServer`, default `ws://127.0.0.1:7777`) speaks
line-delimited NIP-01 over raw TCP and RFC 6455 WebSocket on the same port. It
remains a stdlib-only core with no new runtime dependencies.

## Supported NIPs

| NIP | Support |
| :--- | :--- |
| 1 | `EVENT`, `REQ`, `EOSE`, `OK`, `CLOSE`, `CLOSED`, canonical event ids, BIP-340 signatures, replaceable (`0`, `3`, `10000-19999`), addressable (`30000-39999`), and ephemeral (`20000-29999`) kind ranges. Live subscriptions push new matching events after `EOSE`; per-subscription `sent_ids` avoids duplicates during the `REQ` snapshot race. |
| 9 | `kind: 5` delete requests delete same-author events referenced by `e` tags and same-author addressable coordinates referenced by `a` tags. Deleted ids and coordinates are tombstoned so deleted events cannot be resurrected; newer addressable versions (`created_at` after the delete request) remain allowed. |
| 11 | HTTP `GET` with `Accept: application/nostr+json` returns the relay information document (`Content-Type: application/nostr+json`, CORS `*`) with `name`, `description`, `supported_nips`, `software`, `version`, and `limitation`. WebSocket upgrades are still detected by `Upgrade: websocket` / `Sec-WebSocket-Key`. |
| 40 | `["expiration", "<unix>"]` tags are validated on ingest; already-expired events are rejected (`invalid: event has expired`) and expired stored events are purged/omitted from `REQ` and `COUNT`. |
| 42 | The relay sends `["AUTH", "<challenge>"]` on connect. Clients reply `["AUTH", <signed kind:22242 event>]` with exactly one `challenge` tag matching the connection challenge and one `relay` tag matching the relay URL (loopback aliases accepted). The relay verifies kind, empty content, timestamp window (default ±600s), canonical id, and BIP-340 signature, then tracks the authenticated pubkey per connection. `AUTH` events are never stored. |
| 45 | `["COUNT", <sub_id>, <filter>...]` returns `["COUNT", <sub_id>, {"count": n}]` across the union of filters. |
| 65 | `kind: 10002` relay-list events are replaceable and parsed/built by `parse_nip65_relay_list`, `build_nip65_relay_list_tags`, `build_relay_list_event`, `NostrRelayClient.query_relay_list`, and `LocalNostrRelayServer.get_relay_list`. `r` tags support optional `read` / `write` markers (omitted means both). |
| 77 | Optional hook only: pass `negentropy_hook(sub_id, filter, initial_message)` to handle `NEG-OPEN`; without a hook `NEG-OPEN`/`NEG-MSG`/`NEG-CLOSE` receive an unsupported `NOTICE` and NIP-77 is not advertised. Full negentropy sync is not implemented. |
| 86 | Optional management API over HTTP `POST` JSON-RPC when `admin_token` is configured (or `MIMP_RELAY_ADMIN_TOKEN` is set in `postbox serve`). Accepts `Authorization: Bearer <token>`, HTTP Basic with the token as password/username, or `X-Admin-Token`. Methods: `supportedmethods`, `stats`, `banpubkey`, `listbannedpubkeys`, `allowpubkey`, `listallowedpubkeys`, `banevent`, `listbannedevents`, `allowevent`, `listallowedevents`. |

## Policy hooks

- `policy(event) -> (accept: bool, reason: str)` runs after shape/id/signature/expiry validation and before storage (existing postage/reputation hook).
- `auth_policy(event, auth_pubkey) -> (accept: bool, reason: str)` additionally receives the connection's NIP-42 authenticated pubkey (`None` when anonymous). Both hooks also accept a single-argument form.
- `require_auth=True` gates `REQ`/`COUNT` and writes; `auth_required_kinds={...}` gates writes for specific kinds; `require_auth_matches_pubkey` (default `True`) requires the authenticated pubkey to match the event author.

## Persistence

Pass `db_path="/path/relay.sqlite"` (CLI: `postbox serve --relay-db`) to enable
SQLite persistence (WAL). Events, deletion tombstones (`relay_deleted_events`,
`relay_deleted_coords`), and admin ban/allow entries survive restarts. Open
subscriptions are connection-bound and intentionally not persisted; a restart
drops live subscriptions and clients re-issue `REQ`.

## Client helpers

`NostrRelayClient` and `PublicNostrWSClient` tolerate the initial `AUTH` frame,
support optional `auth_priv_hex` auto-authentication, and expose `count(...)`.
`build_auth_event(...)` and `build_relay_list_event(...)` build signed NIP-42
and NIP-65 events.

## Remaining / limits

- Full NIP-77 negentropy reconciliation is not implemented (hook surface only).
- No external-relay interoperability capture is part of this slice; tests cover
  loopback TCP/WebSocket integration (`tests/test_nostr_relay_mm2.py`) plus the
  existing relay suites.
- The relay is a loopback/local relay without TLS termination; put a TLS
  reverse proxy in front for public `wss://` exposure.
