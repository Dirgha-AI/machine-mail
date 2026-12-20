# Kind Registry — Machine Mail / NIP-MIMP / NIP-17 / NIP-59

Consolidated registry of Nostr event kinds implemented or reserved by
`postboxd` and `inbox`. Standard NIP-01 canonical ids (compact JSON
separators, UTF-8 unescaped) and BIP-340 signatures apply to every signed
event.

## Standard wire kinds

| Kind | Name | Layer / transport | Validation notes |
| :--- | :--- | :--- | :--- |
| `13` | `NIP59_SEAL` | Inside `kind:1059` | Signed by the real sender key; `tags` MUST be `[]`; `content` is a bare NIP-44 v2 base64 ciphertext string. Relays MUST NOT accept it as a top-level event. |
| `14` | `NIP17_CHAT_RUMOR` | Inside `kind:1059` | Unsigned rumor; plain-text `content`; `p` tags for recipients, optional `e` (parent id), `subject`; canonical id over the full rumor. Relays MUST NOT accept it bare. |
| `15` | `NIP17_FILE_RUMOR` | Inside `kind:1059` | Unsigned rumor; `content` is the encrypted file URL; tags `file-type`, `encryption-algorithm`, `decryption-key`, `decryption-nonce`, `x`, optional `ox`, `size`, `dim`, `thumbhash`, `blurhash`, `thumb`, `fallback`, plus `p`/`e`/`subject`. |
| `1059` | `NIP59_GIFT_WRAP` | Public relay | Signed by a fresh one-time ephemeral key; `tags` include the recipient `p` tag (or blinded queue tag for MIMP privacy profiles); `content` is a bare NIP-44 v2 base64 ciphertext string wrapping the Seal JSON. |
| `21059` | `NIP59_EPHEMERAL_GIFT_WRAP` | Public relay (ephemeral) | Same structure as `1059`; relays MUST NOT store it. Accepted by the wire helpers. |
| `10050` | `NIP17_DM_RELAYS` | Public relay (replaceable) | NIP-17 preferred DM relays (`relay` tags). |
| `10051` | `MIMP_INBOX_POLICY` | Public relay (replaceable) | MIMP inbox relays, hardware enclave cert hash, accepted intents, anti-spam postage policy. |

## MIMP rumor kinds

| Kind | Name | Layer / transport | Validation notes |
| :--- | :--- | :--- | :--- |
| `1401` | `MIMP_MAIL_RUMOR` | Inside `kind:1059` or group epoch message | Dual-plane JSON `content` (`human_markdown`, `typed_intent`, `ucan`); `p256_sig` tag appended after the canonical id (id excludes `p256_sig`). |
| `1402` | `MIMP_SIGNED_RECEIPT` | Inside `kind:1059` or group epoch message | Hardware-attested execution receipt / telemetry record. |
| `1403` | `MIMP_TEAM_COMMIT` | Group epoch message | Anycast queue claim or quorum co-signature. |

## Relay policy (`postboxd/nostr_relay.py`)

* Shape validation requires lowercase hex `id` (64), `pubkey` (64), `sig`
  (128), integer `kind`/`created_at` ≥ 0, string `content`, and `tags` as a
  list of string lists.
* Event id must match the canonical NIP-01 hash; the legacy pre-fix id form
  is accepted but flagged for stored backward compatibility.
* Signature must verify with BIP-340 secp256k1.
* Top-level `kind` `13`, `14`, `15`, `1401`, `1402`, and `1403` are rejected
  with a `blocked:` reason because they are inner rumors/seals that must be
  wrapped in `kind:1059` (or carried in a group epoch message for MIMP team
  kinds).
* Replaceable kinds in `10000..19999` (e.g. `10050`, `10051`) replace older
  events from the same pubkey.

## Wire format compatibility

* New Seal/Gift-Wrap `content` fields are always the bare NIP-44 v2 base64
  ciphertext string per NIP-59.
* Readers detect and decrypt the legacy Machine Mail JSON envelope
  (`{"v":"2","payload":"<nip44>"}` and the older `{"nonce","ct","mac"}` form)
  for backward compatibility only.
* Offline interop fixtures live in `tests/fixtures/nip59_nip17_interop.json`
  and are checked both ways by `scripts/nip44_interop_check.py` (no network).
