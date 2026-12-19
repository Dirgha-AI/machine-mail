# mls-sidecar

A small Rust binary that wraps [OpenMLS](https://openmls.tech) (RFC 9420 MLS)
behind JSON lines on stdio. Machine Mail's stdlib-only Python daemon never
links MLS code: `postboxd/mls_sidecar.py` spawns this process, writes one JSON
request per line and reads one JSON response per line.

State is in memory only. One process is one MLS member (`new`) plus the groups
it created or joined; a restart loses it and the caller creates a member or
joins again from a Welcome.

## Protocol

Every response is `{"ok": true, ...}` or `{"ok": false, "error": "..."}`.
Binary values are base64; `group_id` is the lowercase-hex MLS group id.

| Request | Success response |
|---|---|
| `{"op":"new","name":"alice"}` | `member_id`, `name`, `ciphersuite` |
| `{"op":"keypackage"}` | `keypackage_b64` (serialized MLSMessage) |
| `{"op":"group_create","members":[kp_b64,...]}` | `group_id`, `welcome_b64`, `commit_b64`, `member_count` |
| `{"op":"welcome","group_id":"..."}` | `welcome_b64` |
| `{"op":"join","welcome_b64":"..."}` | `group_id` |
| `{"op":"encrypt","group_id":"...","plaintext_b64":"..."}` | `ciphertext_b64` |
| `{"op":"decrypt","group_id":"...","ciphertext_b64":"..."}` | `plaintext_b64` (application), or `commit_merged` / `proposal_stored` |

Ciphersuite: `0x0001`, `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`. Groups
are created with the ratchet-tree extension, so a Welcome is self-contained.

## Build

Rust 1.91 or newer is required by openmls 0.9.2.

Linux:

```sh
cargo build --release
# target/release/mls-sidecar
```

Windows (the laptop, when a Rust toolchain is installed):

```powershell
cargo build --release
# target\release\mls-sidecar.exe
```

Resolved dependencies (from `Cargo.lock`, verified 2026-12-19):

| crate | version |
|---|---|
| openmls | 0.9.2 |
| openmls_traits | 0.6.0 |
| openmls_rust_crypto | 0.6.0 |
| openmls_basic_credential | 0.6.0 |
| serde_json | 1.x |
| base64 | 0.23 |

## How Machine Mail finds it

1. `MLS_SIDECAR_BIN`, if set (a path ending in `.py` is run with the current
   interpreter - that is how the test suite drives a fake sidecar).
2. Otherwise `rust/mls-sidecar/target/release/mls-sidecar` (`.exe` on
   Windows) relative to the repository root.

When neither exists, `MlsSidecarUnavailable` is raised with this build
instruction, and the real-MLS tests in `tests/test_mls_sidecar.py` skip.

## Licence

MIT OR Apache-2.0, same as Machine Mail. OpenMLS is MIT.
