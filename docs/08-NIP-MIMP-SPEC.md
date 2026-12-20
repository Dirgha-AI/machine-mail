# NIP-MIMP
## Machine Identity Mail Protocol (Hardware-Attested Device & Agent Email)

`draft` `optional`

This NIP defines **MIMP** (*Machine Identity Mail Protocol*), a standard for asynchronous, end-to-end encrypted, hardware-attested email and structured task messaging between servers, mobile/desktop devices, autonomous hardware (robots, sensors, gateways), and AI agents over Nostr relays.

It specifies four event kinds (`1401`, `1402`, `1403`, `10051`), a hardware secure-element signature binding (`secp256r1` / P-256), a prompt-injection-safe dual-plane payload structure, refundable anti-spam postage (`NIP-13` Proof-of-Work and `NIP-60` Cashu ecash), and a lossless mapping to RFC 5322 MIME headers for local loopback (`127.0.0.1` SMTP/IMAP/JMAP/MCP) bridges.

> **Implementation note (2026-12-19):** Group epochs in `postboxd` use `GroupEpochRatchet` (an HKDF/SHA-256 epoch-key ratchet), not RFC 9420 MLS. Mentions of MLS/Marmot/OpenMLS below are interoperability targets or roadmap. BLE/LoRa are framing models and `iroh://` resolves to a local content-addressed store; see `docs/13-LANDSCAPE-AUDIT.md`.

---

## Abstract

Legacy SMTP/IMAP requires ICANN domain names, DNS MX records, static IP reputation, and corporate mail relays, making it impossible for servers behind NAT, edge hardware, or local AI agents to self-provision an inbox on boot. Meanwhile, existing Nostr direct messages (`NIP-17`) are designed for human chat rather than threaded RFC 5322 email compatibility, hardware enclave attestation, prompt-injection isolation, or multi-machine work queues.

`NIP-MIMP` bridges this gap by defining:
1. **Rumor Kinds (`1401`, `1402`, `1403`)** transported inside **NIP-59 Gift Wraps (`kind: 1059`)** for initial cold contact and a **group epoch ratchet (`GroupEpochRatchet` today; Marmot / MLS `RFC 9420` is interop roadmap)** for ongoing threads with Forward Secrecy and Post-Compromise Security.
2. **Silicon Co-Signing (`p256_sig`):** A cryptographic proof that the inner rumor ID was signed inside a non-exportable hardware enclave (`TPM 2.0`, `Apple Secure Enclave`, `Android StrongBox`, `WebAuthn Passkey`, or `ATECC608B`).
3. **Dual-Plane Content (`CaMeL` Isolation):** Strict separation between human-readable Markdown (`human_markdown`) and schema-validated machine parameters (`typed_intent`) gated by offline capability tokens (`ucan`).
4. **Zero-Middleman Anti-Spam (`NIP-13` + `NIP-60`):** Cold-contact spam prevention using either CPU Hashcash (`NIP-13`) or refundable Cashu ecash micro-postage (`NIP-60`).
5. **Serverless Team & Work-Queue Modes (`BROADCAST`, `ANYCAST_QUEUE`, `QUORUM_GATE`):** Multi-device coordination primitives over epoch-key groups.

---

## Event Kinds

| Kind | Name | Type | Transport | Description |
| :--- | :--- | :--- | :--- | :--- |
| `1401` | `MIMP_MAIL_RUMOR` | Unsigned Rumor | Wrapped in `NIP-59` (`13`->`1059`) or a group epoch message | Standard multipart human + agent email message. |
| `1402` | `MIMP_SIGNED_RECEIPT` | Unsigned Rumor | Wrapped in `NIP-59` (`13`->`1059`) or a group epoch message | Hardware-attested execution receipt or telemetry audit record. |
| `1403` | `MIMP_TEAM_COMMIT` | Unsigned Rumor | Wrapped in a group epoch message | Atomic `ANYCAST_QUEUE` job claim or `QUORUM_GATE` $K$-of-$M$ hardware co-signature. |
| `10051` | `MIMP_INBOX_POLICY` | Replaceable | Public Relay (`kind: 10051`) | Advertises a device's inbox relays, hardware enclave cert hash, accepted intents, and anti-spam postage policy. |
| `5` | `NIP09_DELETE` | Regular | Public Relay | Author-scoped delete request using `e` tags (event ids) and/or `a` tags (`<kind>:<pubkey>:<d>`). |
| `10002` | `NIP65_RELAY_LIST` | Replaceable | Public Relay | Outbox/inbox relay list with `r` tags and optional `read` / `write` markers. |
| `22242` | `NIP42_AUTH` | Ephemeral (auth frame) | Relay connection (`AUTH`) | Client-to-relay authentication event; never stored. |

Standard relay kind ranges also apply: `0`, `3`, and `10000-19999` are replaceable; `20000-29999` are ephemeral and not stored; `30000-39999` are addressable by `d` tag. `kind: 1059` gift wraps and other regular kinds are stored by id. NIP-40 `["expiration", "<unix>"]` tags are enforced on ingest and query; see `docs/31-NOSTR-RELAY.md`.
| `14` | `NIP17_CHAT_RUMOR` | Unsigned Rumor | Wrapped in `NIP-59` (`13`->`1059`) | Standard NIP-17 private direct-message chat (plain-text `content`; `p`, `e`, `subject` tags). |
| `15` | `NIP17_FILE_RUMOR` | Unsigned Rumor | Wrapped in `NIP-59` (`13`->`1059`) | Standard NIP-17 encrypted file message (`file-type`, `encryption-algorithm`, `decryption-key`, `decryption-nonce`, `x`, `ox`, `size` tags). |
| `13` | `NIP59_SEAL` | Signed Event | Wrapped in `NIP-59` (`1059`) | Sender-signed seal; `tags` MUST be empty; `content` is a bare NIP-44 v2 ciphertext string. |
| `1059` | `NIP59_GIFT_WRAP` | Signed Event | Public Relay | Ephemeral-key gift wrap; `content` is a bare NIP-44 v2 ciphertext string. |
| `21059` | `NIP59_EPHEMERAL_GIFT_WRAP` | Ephemeral Event | Public Relay (not stored) | Ephemeral gift wrap variant accepted by the wire helpers. |
| `10050` | `NIP17_DM_RELAYS` | Replaceable | Public Relay | NIP-17 preferred DM relay list. |

> **Important Security Rule:** Events of `kind: 1401`, `1402`, and `1403` **MUST NEVER** be published to public relays as plaintext top-level events. Like `NIP-17` (`kind: 14`/`15`), they are unsigned *rumors* (with `id` computed as the canonical `NIP-01` SHA-256 hash) that are encrypted inside a `NIP-59` Seal (`kind: 13`) + Gift Wrap (`kind: 1059`), or inside a group epoch message ciphertext (RFC 9420 MLS `PrivateMessage` is roadmap). The local relay rejects bare `kind: 13`, `14`, `15`, `1401`, `1402`, and `1403` events with a `blocked:` reason.

### NIP-59 Wire Format (Normative)

Following NIP-59, the `content` field of both the `kind: 13` Seal and the `kind: 1059` Gift Wrap MUST be the **bare NIP-44 v2 ciphertext string** (base64), i.e. `nip44_encrypt(conversation_key, JSON(event))`. It MUST NOT be a JSON envelope such as `{"v":"2","payload":"..."}`. Readers MAY detect and decrypt the legacy Machine Mail JSON-envelope form for backward compatibility, but all new wraps emit the bare string. Seal `tags` MUST be empty, the Seal `pubkey` MUST equal the rumor `pubkey` (NIP-17 impersonation rule), and all layers MUST have canonical NIP-01 ids and valid BIP-340 signatures. `created_at` on Seal and Gift Wrap is randomized into the past (up to two days) so outer timestamps do not leak the rumor time.

### NIP-17 Private Direct Messages

`postboxd/nip17.py` implements NIP-17 kind `14` (chat) and kind `15` (file) rumors inside the same NIP-59 flow. Each rumor is wrapped separately for every recipient, plus an optional sender copy. Room membership is the `pubkey` + `p` tag set; replies use the `e` tag (parent rumor id) and an optional `subject` tag. Outer wrap tags contain only the recipient `p` tag (no participant, subject, or rumor-kind leak). The Inbox bridge imports kind `14`/`15` rumors as `nip17.chat.v1` / `nip17.file.v1` messages and appends `e`-tagged replies to the parent thread.

---

## 1. Addressing & Discovery (`kind: 10051`)

A MIMP node MAY be addressed in local email clients (`127.0.0.1` SMTP/IMAP/JMAP) using any of three canonical forms:
1. **Direct Npub Address (Zero-Lookup):** `<local-handle>@<npub1...>.mimp`
2. **DID Key Address:** `<local-handle>@did:key:<multibase>`
3. **NIP-05 / Org Alias:** `<local-handle>@<org-or-domain>.mimp`

### `kind: 10051` — Inbox Policy & Enclave Advertisement
To allow cold senders to discover a device's preferred inbox relays, epoch key packages (MLS KeyPackages are roadmap/interop), hardware attestation root, and anti-spam requirements, a device MAY publish a replaceable `kind: 10051` event:

```json
{
  "id": "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b",
  "pubkey": "3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d",
  "created_at": 1794150000,
  "kind": 10051,
  "tags": [
    ["relay", "wss://relay.damus.io"],
    ["relay", "wss://nos.lol"],
    ["blossom", "https://blossom.example"],
    ["p256_pub", "0289a4f1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e", "ATECC608B", "sha256:x509_cert_chain_hash"],
    ["pow", "16"],
    ["cashu_postage", "2", "sat", "https://mint.minibits.cash/Bitcoin"],
    ["capability", "server.health.ping"],
    ["capability", "energy.quote.request"],
    ["capability", "telemetry.audit.request"]
  ],
  "content": "",
  "sig": "908a68..."
}
```

---

## 2. Kind `1401`: Machine Mail Rumor Specification

A `kind: 1401` rumor represents a single email message. Its `id` is the SHA-256 hash of the canonical `NIP-01` serialization `[0, pubkey, created_at, 1401, tags, content]` **excluding** the `p256_sig` tag, after which the `p256_sig` tag is appended by the hardware enclave over that `id`.

### Required and Optional Tags on `kind: 1401`

| Tag Name | Format | Required? | Description |
| :--- | :--- | :--- | :--- |
| `p` | `["p", "<recipient_pubkey_hex>", "<relay_hint>"]` | **Required** | Recipient Nostr public key(s). Multiple `p` tags map to `To` / `Cc`. |
| `from` | `["from", "<handle@domain_or_npub.mimp>"]` | **Required** | Sender's human/machine display address (`From` header). |
| `to` | `["to", "<handle@domain_or_npub.mimp>"]` | **Required** | Primary recipient address (`To` header). |
| `subject` | `["subject", "<UTF-8 subject line>"]` | **Required** | Email subject line (`Subject` header). |
| `thread` | `["thread", "<root_rumor_id_or_rfc5322_msgid>"]` | **Required** | Thread root identifier (`Thread-Index` / root `References`). |
| `reply` | `["reply", "<parent_rumor_id>"]` | Optional | Direct parent rumor ID (`In-Reply-To` header). |
| `intent` | `["intent", "<namespaced.intent.v1>"]` | **Required** | Machine-readable intent identifier (`text.message` for plain human mail). |
| `p256_sig` | `["p256_sig", "<sig_hex>", "<p256_pub_hex>", "<enclave_type>"]` | Recommended | `secp256r1` ECDSA signature over `rumor.id` produced inside hardware enclave. |
| `nonce` | `["nonce", "<nonce_str>", "<target_bits>"]` | Conditional | `NIP-13` Proof-of-Work stamp (required for cold senders if no UCAN/Cashu). |
| `postage_cashu` | `["postage_cashu", "<cashuA_token>", "<refund_npub>"]` | Conditional | `NIP-60` refundable Cashu ecash token for cold-contact anti-spam postage. |
| `attachment` | `["attachment", "<hash>", "<mime>", "<bytes>", "<uri>", "<aead_key_hex>"]` | Optional | Out-of-band encrypted blob via Blossom (`NIP-B7`) today, or `Iroh` (`iroh://`) as roadmap. |

### Dual-Plane `content` JSON Schema (`CaMeL` Isolation)

To prevent **Indirect Prompt Injection** (where untrusted prose inside an email body attempts to hijack an AI agent or override hardware parameters), the `content` field of `kind: 1401` **MUST** be a JSON-serialized object containing three isolated fields:

```json
{
  "human_markdown": "Derate peak phase current to 25A after thermal test #3.",
  "typed_intent": {
    "schema": "mimp.actuator.derate.v1",
    "max_phase_current_amps": 25.0,
    "duration_sec": 3600
  },
  "ucan": {
    "payload": {
      "iss": "did:key:z6MkAdmin...",
      "aud": "did:key:z6MkSender...",
      "att": [{"with": "did:key:z6MkRecipient...", "can": ["actuator.derate"]}],
      "exp": 1794236400
    },
    "sig": "a8f9c2..."
  }
}
```

#### Normative Processing Rules for Receiving Daemons (`mimpd` / `postboxd`):
1. **Quarantined Prose Rule:** The `human_markdown` string is untrusted display text. An agentic daemon **MUST NOT** parse numeric control parameters from `human_markdown` or allow `human_markdown` to invoke privileged tools outside `typed_intent`.
2. **Deterministic Capability Gate:** Before passing `typed_intent` to any tool or agent handler, the daemon **MUST** deterministically verify either:
   - The attached `ucan` capability chain grants `intent` on the recipient resource, **OR**
   - The `intent` is a public cold-contact intent (listed in the recipient's `kind: 10051` advertisement) and carries a valid `nonce` (`NIP-13`) or `postage_cashu` (`NIP-60`) stamp.

---

## 3. Hardware Enclave Co-Signing (`p256_sig`)

Software keys stored in filesystems (`~/.config`) can be cloned if a server or field device is compromised. Most modern hardware security chips—including **TPM 2.0**, **Apple Secure Enclave**, **Android StrongBox**, **FIDO2/WebAuthn Passkeys**, and **Microchip `ATECC608B`**—natively generate and sign with non-exportable **`secp256r1` (NIST P-256)** keys.

### Signature Calculation
1. Compute the canonical rumor `id` (32-byte SHA-256 digest) over `[0, pubkey, created_at, kind, tags_without_p256_sig, content]`.
2. Pass the 32-byte `id` digest into the hardware enclave's `ECDSA_Sign(curve=secp256r1, hash=SHA256)` operation.
3. Append `["p256_sig", "<64_byte_r_s_hex>", "<33_byte_compressed_p256_pub_hex>", "<enclave_profile>"]` to `tags`.

Valid `<enclave_profile>` values: `"TPM2.0"`, `"AppleSecureEnclave"`, `"AndroidStrongBox"`, `"WebAuthnPasskey"`, `"ATECC608B"`, `"SoftwareFallback"`.

---

## 4. Anti-Spam Postage Lifecycle (`NIP-13` & `NIP-60`)

When a sender has no prior active thread and no `ucan` capability from the recipient's organization:

1. **CPU Hashcash Mode (`NIP-13`):**
   - Sender mines a `["nonce", "<nonce>", "<target_bits>"]` tag on the inner `kind: 1401` rumor meeting the recipient's advertised `pow` difficulty (default `16` bits, ~25–60 ms on a modern CPU).
2. **Refundable Sats Postage Mode (`NIP-60` Cashu Ecash):**
   - Sender attaches `["postage_cashu", "cashuA...", "<sender_npub>"]` matching the amount in the recipient's `kind: 10051` policy (e.g., `2 sat`).
   - **Legitimate Message Path:** If the recipient replies to the thread (or the recipient's deterministic filter accepts the RFQ), the outgoing reply (`kind: 1401` or `1402`) re-attaches the unspent `cashuA...` token (or a freshly swapped equivalent token) in `["postage_refund", "cashuA..."]`. Net postage cost to honest senders: **0 sats**.
   - **Spam / Prompt-Injection Path:** If Stage 3 of the recipient's firewall detects adversarial prompt injection or schema violations, the recipient daemon immediately swaps/melts the `cashuA...` token at the mint into its own wallet and drops the message.

---

## 5. Kind `1402` (Receipts) & Kind `1403` (Team Coordination)

### Kind `1402` — Hardware-Attested Execution Receipt
Emitted when a machine completes a physical or computational action (e.g., ZFS scrub completed, kWh delivered, CNC batch finished, freezer temperature logged). Carries the same tag structure as `kind: 1401` plus `["status", "OK" | "ERR", "<receipt_hash>"]` and a required `p256_sig` tag.

### Kind `1403` — Multi-Machine Team Coordination (`ANYCAST_QUEUE` & `QUORUM_GATE`)
Used inside a **team epoch group** (`GroupEpochRatchet`; IETF MLS `RFC 9420` / Marmot is roadmap/interop) representing a team inbox (`cnc-jobs@dirgha.mail` or `fleet-safety@dirgha.mail`):
- **Anycast Work-Queue Claim (`["team_op", "ANYCAST_CLAIM", "<target_job_rumor_id>", "<worker_load_pct>"]`):**
  When multiple worker nodes subscribe to an `ANYCAST_QUEUE` group, the first eligible idle worker to publish a `kind: 1403` `ANYCAST_CLAIM` inside the group epoch claims the job. In the event of simultaneous claims within the same polling window, all group members deterministically award the lock to `min(SHA256(target_job_rumor_id || claim_rumor_id))`.
- **Quorum Co-Signature (`["team_op", "QUORUM_COSIGN", "<proposal_rumor_id>"]`):**
  Appends an administrator's `p256_sig` hardware signature to a pending `QUORUM_GATE` proposal. Target machines execute the proposal only when $K$ distinct authorized hardware signatures are collected in the thread.

---

## 6. Lossless RFC 5322 MIME (`127.0.0.1` Loopback) Mapping

A local loopback bridge (`postboxd` listening on `127.0.0.1:1025` SMTP and `127.0.0.1:1143` IMAP) translates between standard RFC 5322 email messages and `NIP-MIMP` `kind: 1401` rumors using this bijective table:

| RFC 5322 MIME Header / Part | `NIP-MIMP` (`kind: 1401`) Field |
| :--- | :--- |
| `From: db-prod-01@dirgha.mail` | `["from", "db-prod-01@dirgha.mail"]` |
| `To: ops-alerts@dirgha.mail` | `["to", "ops-alerts@dirgha.mail"]` + `["p", "<resolved_pubkey>"]` |
| `Subject: [ZFS] Scrub Complete` | `["subject", "[ZFS] Scrub Complete"]` |
| `Message-ID: <abc@dirgha.mail>` | `rumor.id` (mapped in local IMAP UID cache) |
| `In-Reply-To: <parent@dirgha.mail>` | `["reply", "<parent_rumor_id>"]` |
| `References: <root@dirgha.mail>` | `["thread", "<root_rumor_id>"]` |
| `X-MIMP-Intent: server.health.v1` | `["intent", "server.health.v1"]` |
| `X-MIMP-P256-Sig: <sig>; pub=<pub>; hw=TPM2.0` | `["p256_sig", "<sig>", "<pub>", "TPM2.0"]` |
| `text/plain` or `text/markdown` body | `content.human_markdown` |
| `application/mimp+json` MIME part | `content.typed_intent` |
| Binary MIME Attachment (`>16 KB`) | Uploaded via `Blossom` (`NIP-B7`) today, or `Iroh` (`BLAKE3`) as roadmap -> `["attachment", ...]` |

---

## 7. Complete Wire Example (`kind: 1401` Inner Rumor)

```json
{
  "id": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "pubkey": "4a2a9c2e5b99f7f423a52c9fdaea4e853bf0c63fcb93463407af97a5e5ee64fa",
  "created_at": 1794156000,
  "kind": 1401,
  "tags": [
    ["p", "a5bd4416cdb0281700121c022211133673c0713ee80fe73949babf4119ee1db8"],
    ["from", "db-prod-01@dirgha.mail"],
    ["to", "ops-alerts@dirgha.mail"],
    ["subject", "[ZFS ALERT] Pool tank-01 scrub completed with 0 errors"],
    ["thread", "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"],
    ["intent", "mimp.server.health.v1"],
    ["nonce", "7858", "14"],
    ["attachment", "sha256:9f8e7d6c5b4a3f2e1d0c...", "application/zstd", "48210", "blossom:9f8e7d6c5b4a3f2e1d0c...", "aead_key_hex..."],
    ["p256_sig", "30450221007ad497fddef910276bd84c365d8b776edbab22300e6c4ea6b5dc999a2c28b7b7", "0289a4f1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e", "TPM2.0"]
  ],
  "content": "{\"human_markdown\":\"ZFS scrub finished in 41m12s on db-prod-01. All 8 NVMe mirrors healthy.\",\"typed_intent\":{\"schema\":\"mimp.server.health.v1\",\"pool\":\"tank-01\",\"scrub_errors\":0},\"ucan\":null}"
}
```

---

## Reference Implementations
- `prototype/mimp_sim.py` — NIP-59 3-layer gift-wrap + hardware P-256 signature + postage escrow simulation.
- `prototype/mimp_zero_chain_sim.py` — Zero-chain `did:key` + offline X.509 P-256 cert + UCAN + 14-bit PoW stamp + Forward-Secret ratchet simulation.
- `prototype/mimp_teams_and_bridge_sim.py` — RFC 5322 loopback SMTP bridge + epoch-group `BROADCAST`, `ANYCAST_QUEUE`, `QUORUM_GATE`, and instant Epoch revocation simulation.
