# MIMP v0.1 — Machine Identity Mail Protocol Specification

**Status:** Draft Proposal (Nov 2026; claims revised 2026-12-19)  
**Transport Stack:** Nostr (`NIP-01`, `NIP-44`, `NIP-59`, `NIP-65`) over TCP/WebSocket. `libp2p` / `Iroh` QUIC blob transfer is roadmap only — see `docs/13-LANDSCAPE-AUDIT.md`.  
**Identity Anchor:** W3C `did:key` derived from the device's own keys + a non-exportable hardware `P-256` (`secp256r1`) signing key where an enclave exists (Windows CNG is the only live path today). `peaq` / Machine RWA is an OPTIONAL adapter, never required.  
**Economic Model:** Token-free core: `NIP-13` Hashcash PoW or refundable `NIP-60` Cashu ecash postage; optional Lightning escrow and an optional `peaq` RWA adapter sit outside the core.

> **Changelog note (2026-12-19):** This spec previously anchored identity on `did:peaq` (peaq L1) with `$PEAQ` postage. The core is now token-free: `did:key` + hardware `P-256` is primary, and `peaq` / RWA is documented in §2.2–2.4 as an OPTIONAL adapter. BLE/LoRa/Iroh transport claims are labelled roadmap/framing models. See `docs/13-LANDSCAPE-AUDIT.md` and `docs/14-SWOT-AND-EXPLAINER.md`.

---

## 1. Design Goals

1. **Zero Middlemen:** A device must be able to generate its own email address and begin sending/receiving messages immediately upon power-on, without registering a domain name, configuring DNS MX records, or opening an account with a cloud email provider.
2. **Silicon-Rooted Authenticity:** Every email sent by a physical machine must prove not only which software key encrypted it, but that the payload was co-signed by a non-exportable hardware key inside the device's Secure Element / TPM (`secp256r1` / P-256).
3. **Zero Metadata Leakage on Relays:** Untrusted store-and-forward relays must never learn the sender identity, thread correlation, subject line, or message frequency of a machine.
4. **Offline / Local-Mesh Resilience:** Two machines inside the same factory, farm, or microgrid must be able to exchange MIMP emails over a local LAN relay even when the wide-area internet is severed. BLE/LoRa are roadmap framing models, not radio drivers (`docs/13-LANDSCAPE-AUDIT.md`).
5. **Dual Human + Agent Readability:** Every MIMP message is simultaneously readable as a clean Markdown email thread by a human technician/investor *and* parseable as a deterministic, schema-validated intent envelope by an on-device agent.

---

## 2. Addressing & Resolution (`mimp://`, `did:key` Primary, `peaq` Optional)

Every MIMP-enabled device exposes two cryptographically bound address forms:

### 2.1 Level-0 Address (Zero-Chain, Instant on Boot) — PRIMARY
```text
<local-part>@<npub1-bech32>.mimp
Example: inverter-09@npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w6.mimp
```
- Requires **zero blockchain transactions or network registries** to create.
- The device's `did:key` (W3C; secp256k1 `0xe7` → `zQ3sh…`, P-256 `0x1200` → `zDn…`) is the canonical identity; the `npub` is the same secp256k1 key in Nostr form.
- Any peer knowing the `npub`/`did:key` can immediately encrypt a `NIP-59` gift-wrapped email and publish it to default discovery relays or local mDNS relays.

### 2.2 Optional Adapter: `did:peaq` Anchored Machine Address

> **OPTIONAL, not required by the core.** This needs a `peaq` adapter, a peaq RPC endpoint and (for writes) `$PEAQ` gas. The token-free core never reads or writes peaq state; a deployment that wants RWA/escrow features installs the adapter separately.
```text
<service-role>@did:peaq:<ss58-or-evm-machine-id>
Example: dispatch@did:peaq:5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY
```
- Or human-friendly fleet alias resolved via peaq DID attributes:
```text
rover-04@solar-fleet.peaq
```
- Resolved by querying the **peaq DID Pallet** (`peaqDid.readAttribute`) on a peaq RPC node or light client, bypassing ICANN DNS and MX records. This resolution path is the adapter design; it is not implemented in `postboxd`.

### 2.3 DID Document (`did:key` primary, `#mimp-inbox` service)
The primary DID document is a standard `did:key` document. MIMP adds `#mimp-inbox` and, where hardware is available, `#p256-se` (Secure Element):

```json
{
  "id": "did:key:zQ3sh...device",
  "controller": "did:key:zQ3sh...device",
  "verificationMethod": [
    {
      "id": "#pk-nostr",
      "type": "SchnorrSecp256k1VerificationKey2024",
      "controller": "did:key:zQ3sh...device",
      "publicKeyHex": "3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d"
    },
    {
      "id": "#pk-hardware-p256",
      "type": "P256SecureElementKey2026",
      "controller": "did:key:zQ3sh...device",
      "publicKeyCompressedHex": "0289a4f1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e",
      "attestation": "ATECC608B-Factory-Cert-Chain (modelled; demo CA in this prototype)"
    }
  ],
  "service": [
    {
      "id": "#mimp-inbox",
      "type": "MachineIdentityMail2026",
      "serviceEndpoint": {
        "nostrRelays": [
          "wss://nos.lol",
          "ws://192.168.10.1:7777"
        ],
        "irohNodeId": "iroh1q9x8z7... (roadmap; not implemented)",
        "postagePolicy": {
          "minPowBits": 16,
          "cashuMint": "https://mint.example/Bitcoin",
          "minStakeAmount": "2",
          "currency": "sat",
          "slashOnSpam": true,
          "refundOnValidReply": true
        },
        "capabilities": ["energy.quote", "telemetry.audit", "maintenance.schedule"]
      }
    },
    {
      "id": "#peaq-rwa-adapter",
      "type": "OptionalPeaqRWAAdapter2026",
      "serviceEndpoint": {
        "note": "OPTIONAL adapter only; requires peaq RPC + adapter software. Not part of the core.",
        "rwaTokenContract": "0x7A4c...MachineRWA_SOLAR09",
        "rwaHolderFreeThreshold": "10.0"
      }
    }
  ]
}
```

### 2.4 Optional `peaq` Service Fields
Earlier revisions embedded `#payment` / `#p2p` / `#mimp-inbox` services directly in a `did:peaq` document. Those fields now live only in the optional adapter (`#peaq-rwa-adapter` above) or a separate adapter DID document; the core `did:key` document does not depend on them. `docs/02-PEAQ-MACHINE-TOKENS.md` and `docs/12-OPEN-SOURCE-PEAQ-ALTERNATIVE-ARCHITECTURE.md` cover the adapter design and rationale.

---

## 3. Three-Layer Cryptographic Wire Format (Nostr `NIP-44` + `NIP-59`)

MIMP never publishes plaintext headers to relays. Every email is wrapped in three concentric Nostr objects:

```
+-------------------------------------------------------------------------+
| OUTER LAYER: Gift Wrap (Nostr kind: 1059)                               |
| - Signed by: One-time random ephemeral keypair (destroyed immediately)  |
| - created_at: Randomized within a -48h window (defeats timing analysis) |
| - tags: [["p", "<recipient_nostr_pubkey_hex>"]]                         |
| - content: bare NIP-44 v2 base64 ciphertext of SEAL_JSON                |
|                                                                         |
|   +-----------------------------------------------------------------+   |
|   | MIDDLE LAYER: Seal (Nostr kind: 13)                             |   |
|   | - Signed by: Sender device's real Nostr key (secp256k1)         |   |
|   | - tags: [] (empty — no metadata leaked inside seal header)      |   |
|   | - content: bare NIP-44 v2 base64 ciphertext of RUMOR_JSON        |   |
|   |                                                                 |   |
|   |   +---------------------------------------------------------+   |   |
|   |   | INNER LAYER: Machine Mail Rumor (Nostr kind: 1401)      |   |   |
|   |   | - Unsigned Nostr event (id = SHA-256 of serialized body)|   |   |
|   |   | - Headers (tags): Subject, Thread-ID, In-Reply-To,      |   |   |
|   |   |   From-DID, To-DID, P256-Hardware-Sig, Postage-Proof    |   |   |
|   |   | - Content: Multipart Markdown + Agentic Intent JSON     |   |   |
|   |   +---------------------------------------------------------+   |   |
|   +-----------------------------------------------------------------+   |
+-------------------------------------------------------------------------+
```

### 3.1 Inner Rumor Schema (`kind: 1401` — Machine Mail Message)

```json
{
  "id": "b7e2f8910c3a...",
  "pubkey": "3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d",
  "created_at": 1794148200,
  "kind": 1401,
  "tags": [
    ["from", "drone-04@did:key:zQ3sh...drone04"],
    ["to", "inverter-09@did:key:zQ3sh...inverter09"],
    ["subject", "RFQ: 2.4 kWh Rapid Charge Slot @ Pad-B (14:15 UTC)"],
    ["thread", "urn:uuid:9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d"],
    ["reply", ""],
    ["intent", "energy.quote.request"],
    ["p256_sig", "3045022100d4e5...<secp256r1 hardware signature over rumor id>"],
    ["postage", "cashuA...", "2", "sat"],
    ["attachment", "sha256:4a8f9b2c...", "application/vnd.mimp.flightlog+cbor", "18432", "blossom:sha256:4a8f9b2c..."]
  ],
  "content": "{\"human_markdown\": \"Requesting a 2.4 kWh charge slot on Pad-B between 14:15 and 14:35 UTC. Max ceiling price: 0.42 USDT.\", \"agent_payload\": {\"schema\": \"mimp.energy.rfq.v1\", \"energy_kwh\": 2.4, \"window_start_utc\": \"2026-11-08T14:15:00Z\", \"window_end_utc\": \"2026-11-08T14:35:00Z\", \"max_price_usdt\": 0.42, \"connector\": \"wireless-pad-dc-48v\"}}"
}
```

### 3.2 Why Dual Signing (`secp256k1` + `P-256`) Matters
- **Nostr (`secp256k1`)** provides universal compatibility with thousands of existing Nostr relays, NIP-44 encryption, and NIP-59 gift-wrapping.
- **Hardware Secure Element (`secp256r1` / P-256)** is the curve burned into industrial TPMs, ATECC608 chips, automotive HSMs, and Apple/Android secure enclaves. In this prototype only Windows CNG (`bcrypt.dll`) is a live signing path; the other enclave profiles are modelled. The OPTIONAL `peaq` adapter can additionally anchor P-256 attestations on-chain; that is not part of the core.
- By signing the inner rumor ID with the non-exportable `P-256` hardware key (`["p256_sig", "<sig>"]`), the recipient machine proves that **the physical silicon chip** generated the email—not a stolen config file on a compromised cloud VM.

---

## 4. Event Kinds Reserved for MIMP

| Kind | Name | Purpose |
| :--- | :--- | :--- |
| `1401` | `MIMP_MAIL_RUMOR` | Standard human+agent multipart email rumor (wrapped inside `kind:13` -> `kind:1059`). |
| `1402` | `MIMP_SIGNED_RECEIPT` | Hardware-signed execution receipt / telemetry attestation (the optional peaq adapter may anchor it for Machine Credit Rating). |
| `13` | `NIP59_SEAL` | Standard NIP-59 sender-signed encrypted seal. |
| `1059` | `NIP59_GIFT_WRAP` | Standard NIP-59 ephemeral-signed relay transport envelope. |
| `5` | `NIP09_DELETE` | Author-scoped deletion request for referenced `e` event ids or `a` addressable coordinates. |
| `10002` | `NIP65_RELAY_LIST` | Replaceable relay list with `r` tags and optional `read` / `write` markers. |
| `22242` | `NIP42_AUTH` | Ephemeral client-to-relay AUTH event carrying `relay` and `challenge` tags (never stored). |
| `1403` | `MIMP_TEAM_COMMIT` | Group work-queue claim / quorum co-signature rumor (group epoch message). |
| `14` | `NIP17_CHAT_RUMOR` | NIP-17 private chat rumor (unsigned; wrapped inside `kind:13` -> `kind:1059`). |
| `15` | `NIP17_FILE_RUMOR` | NIP-17 encrypted file-message rumor (unsigned; wrapped inside `kind:13` -> `kind:1059`). |
| `13` | `NIP59_SEAL` | Standard NIP-59 sender-signed seal; `tags` MUST be empty and `content` is a bare NIP-44 v2 base64 string. |
| `1059` | `NIP59_GIFT_WRAP` | Standard NIP-59 ephemeral-signed relay envelope; `content` is a bare NIP-44 v2 base64 string. |
| `21059` | `NIP59_EPHEMERAL_GIFT_WRAP` | Ephemeral gift-wrap variant (not stored by relays). |
| `10050` | `NIP17_DM_RELAYS` | Publishes the device's preferred inbox relays for Nostr clients when the optional `peaq` adapter is not used. |
| `10051` | `MIMP_INBOX_POLICY` | Replaceable device inbox policy / relay / enclave advertisement. |

See `docs/31-KIND-REGISTRY.md` for the consolidated kind registry and relay validation rules. Legacy JSON-envelope wrap `content` (`{"v":"2","payload":"..."}`) is accepted on read only for pre-conformance wraps; new wraps MUST use the bare NIP-44 string.

### 4.1 Relay Kind Ranges (NIP-01)

`postboxd/nostr_relay.py` applies the standard kind ranges:

| Range | Semantics |
| :--- | :--- |
| `0`, `3`, `10000-19999` | Replaceable per `(pubkey, kind)`; newest `created_at` wins, lowest id breaks ties. |
| `20000-29999` | Ephemeral; validated and pushed to live subscribers but never stored. |
| `30000-39999` | Addressable per `(pubkey, kind, d tag)`; newest `created_at` wins, lowest id breaks ties. |
| other kinds | Regular; stored by id. |

`kind: 5` delete requests remove same-author `e` targets and `a` coordinates and leave tombstones that reject resurrection. `expiration` tags (NIP-40) reject already-expired events on ingest and purge expired events from queries. See `docs/31-NOSTR-RELAY.md` for relay frames, NIP-11/42/45/65/86 details, and persistence wiring.

---

## 5. Attachments & Local Offline Mesh (Blossom today; `libp2p` / `Iroh` roadmap)

Never stuff megabytes of base64 MIME attachments into Nostr relays (unlike SMTP, which bloats messages by 33% and chokes servers).
1. **Content-Addressed Attachment Tag:** The `kind: 1401` rumor includes an `["attachment", "<blake3_or_sha256_hash>", "<mime_type>", "<size_bytes>", "<transport_hint>"]` tag, plus a per-attachment symmetric decryption key inside `agent_payload.attachments`.
2. **Retrieval Priority:**
   - **Priority 1 (Local P2P Mesh — ROADMAP):** Direct QUIC stream over `libp2p` or `Iroh` hole-punched P2P connection using the sender's node ID. Not implemented in `postboxd`; today `iroh://` URIs resolve to a local content-addressed store, and BLE/LoRa transports are Python framing models. See `docs/13-LANDSCAPE-AUDIT.md`.
   - **Priority 2 (Blossom Content-Addressed Storage `NIP-B7`):** Encrypted blob fetched by SHA-256 hash from any commodity Blossom server.
