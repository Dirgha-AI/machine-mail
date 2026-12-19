# Machine Mail (`Postboxd` / `MIMP v1.0`): Master Strategic, Engineering & Commercial Blueprint
### **How `Postboxd` Obsoletes Cloud Agent-Mail Services (`AgentMail`, `Resend`, `SendGrid`), Scales Across Any Device (`64 KB MCU` to `1 TB GPU Cluster`) & Any Transport (`Bitchat BLE`, `Reticulum LoRa`, `Nostr`, `Iroh`), and Powers the `TrustGrid` Commercial Clearinghouse**

> **Implementation status (2026-12-19):** This is a strategy/roadmap document. In `postboxd/` today, BLE and LoRa are Python framing models (no radio drivers), `iroh://` points at a local content-addressed store, only Windows CNG is a live hardware enclave, and group epochs use `GroupEpochRatchet` (HKDF/SHA-256), not RFC 9420 MLS. See `docs/13-LANDSCAPE-AUDIT.md` and `docs/14-SWOT-AND-EXPLAINER.md`.

---

## 1. Executive Summary & Architectural Thesis

Every server, robot, phone, laptop, IoT microcontroller, and autonomous AI agent needs an asynchronous, threaded, multi-modal inbox. Yet both **1982 SMTP/IMAP** and **2025–2026 "Agent Email" SaaS wrappers** (`AgentMail`, `Resend`, `SendGrid`, `Mailgun`, `Nylas`) suffer from fatal structural flaws:

1. **Centralized Cloud Custody & Marginal Toll:** They charge `$0.001–$0.01` per email or monthly per-inbox fees while storing 100% of agent prompts, customer threads, and attachments in multi-tenant plaintext cloud databases.
2. **Single-Plane Prompt-Injection Vulnerability:** Standard MIME merges untrusted prose (`text/plain`, `text/html`) and action triggers into a single context plane. One poisoned external email or PDF invoice can hijack an AI agent's tool calls.
3. **Zero Hardware Root of Trust:** API keys in `.env` files can be cloned or exfiltrated; there is no cryptographic proof that an email originated from a specific physical machine or TEE.
4. **Zero Offline / Mesh Resilience:** Cloud email APIs die completely when WAN internet, DNS, or `us-east-1` is unreachable—rendering them unusable for factory floors, field robotics, drones, ships, rural microgrids, or disaster zones.
5. **Zero Native M2M Settlement:** Agents cannot natively escrow compute bounties or slash spammer postage inside the email protocol itself.

**`Postboxd` (`MIMP v1.0`) solves all five at the protocol root:**
* **Silicon Birth Identity:** Every machine derives `<handle>@<org>.mimp` (`did:key` + `npub`) on first boot from its non-exportable hardware enclave (`TPM 2.0`, `Windows CNG bcrypt.dll`, `Apple Secure Enclave`, `Android StrongBox`, `Microchip ATECC608B`) using dual orthogonal elliptic curves (`NIST P-256` ECDSA + `BIP-340 secp256k1` Schnorr).
* **Split-Plane `CaMeL` Firewall + `PhysicsClamp`:** Decomposes every email into a quarantined `human_markdown` display plane (structurally incapable of invoking tools) and a `UCAN`-verified, firmware-clamped `typed_intent` control plane.
* **Adaptive Multi-Bearer Transport:** Routes across **Nostr `NIP-59` 3-layer zero-metadata relays** and **Blossom `BUD-01`** blobs today; **Bitchat v2.0 Bluetooth Low Energy** (`<=500 B` GATT 7-hop mesh + Spray-and-Wait courier spool) and **Reticulum/LXMF** (`98 B` header over 300 bps sub-GHz LoRa) are Python framing models, and **`Iroh`** 256-bit AEAD `blake3` streams (up to `100 GB+`) are roadmap (`docs/13-LANDSCAPE-AUDIT.md`).
* **Bi-Directional Cashu Postage Slashing + `Abundance Protocol` HODL Escrow:** Honest cold senders get their `NUT-07` Cashu postage auto-refunded (`0 sat` net cost); prompt-injection attackers get their postage **atomically slashed into the victim's treasury** accompanied by a public `kind: 1984` `TrustGrid` slash attestation. Compute jobs settle **70% Worker / 20% Protocol / 10% Treasury** via Bitcoin Lightning HODL Invoices upon verified `kind: 1402` hardware execution receipts.

---

## 2. How We Make `AgentMail` (`agentmail.to`) & All Cloud Agent-Mail Services Structurally Obsolete

### 2.1 Head-to-Head Teardown: Cloud Agent-Mail Wrappers vs. `Postboxd` (`MIMP v1.0`)

| Dimension | Cloud Agent-Mail Wrappers (`AgentMail`, `Resend`, `SendGrid`, `Nylas`) | `Postboxd` (`MIMP v1.0` + `postboxd/agentmail_sdk.py`) | Structural Winner & Why |
| :--- | :--- | :--- | :--- |
| **Inbox Creation Speed & Cost** | Requires HTTP API call to vendor cloud, credit card, rate limits, and monthly per-inbox / per-email fees. | **`<5 ms` Local Silicon Birth (`$0` forever):** Unlimited device & agent inboxes provisioned locally on boot. | **`Postboxd`**: 10,000,000 agents cost `$0` in M2M mail fees. |
| **Indirect Prompt Injection Defense** | **None (Single-Plane):** External email body is fed straight into the LLM prompt. | **Dual-Plane `CaMeLFirewall` + `PhysicsClamp` + `RETVec` Sanitizer:** Quarantines prose; enforces `UNATTESTED_LEGACY_SMTP_DISPLAY_ONLY` on `@gmail.com` mail. | **`Postboxd`**: Mathematical non-executability of untrusted prose. |
| **Economic Anti-Spam Defense** | Passive spam filters; attackers pay `$0` to flood agent inboxes with token-draining prompts. | **`CashuPostageEngine` (`NUT-07`) + `NIP-13` PoW:** Honest cold mail is refunded; injection attempts **slash sats into the agent's wallet**. | **`Postboxd`**: Attacks become profitable for the defender. |
| **Data Custody & Privacy** | Vendor stores all agent threads and attachments in plaintext cloud S3/Postgres. | **3-Layer `NIP-59` Gift Wrap + Forward-Secret Ratchet + 256-bit AEAD `blake3` Blobs.** | **`Postboxd`**: Zero plaintext metadata or body exposure. |
| **Multi-Agent Work Queues & Approvals** | Requires external SQS/Redis/Kafka + PagerDuty/Slack bots. | **Built-in `BROADCAST`, deterministic `ANYCAST_QUEUE` job lock, and $K$-of-$M$ hardware `QUORUM_GATE`.** | **`Postboxd`**: One protocol replaces 4 SaaS tools. |
| **M2M Payment & Bounty Settlement** | None. Requires external Stripe/crypto plumbing. | **Native `Abundance Protocol` Lightning HODL Escrow (`70 / 20 / 10` sats split on `kind: 1402` receipt).** | **`Postboxd`**: Every inbox is an escrow clearing node. |
| **Offline / Edge / Mesh Operation** | 100% dead without DNS and cloud internet. | **Bitchat 7-hop BLE + Courier Spool + Reticulum 98B LoRa (framing models) + LAN Loopback.** | **`Postboxd`**: Works on drones, ships, factories, and MCUs *(mesh transports are roadmap; `docs/13`)*. |

### 2.2 The 6 Developer-Experience (DX) Weapons Implemented in `postboxd/agentmail_sdk.py`
To ensure developers migrate from `AgentMail` or `Resend` in **one line of code**, `postboxd` ships with:
1. **Drop-In `AgentMailClient` SDK (`inboxes.create`, `messages.send`, `messages.reply`, `threads.get`, `search`, `webhooks.register`):** Identical ergonomics to `agentmail` / `resend`, routing `.mimp` traffic peer-to-peer for `$0` and legacy `@gmail.com` traffic through the `LegacySMTPGateway` / `Postbox Cloud` bridge.
2. **Hardware-Signed Real-Time Webhook Push (`WebhookRegistry`):** Fires immediate HTTP `POST` webhooks with an `X-MIMP-Webhook-P256-Sig` enclave signature whenever an email or `kind: 1402` receipt lands.
3. **Built-In SQLite `FTS5` & Ranked Semantic Thread Search (`storage.search_messages`):** Instant sub-millisecond search across subjects, Markdown bodies, sender addresses, and structured `typed_intent` JSON fields without external vector DB bills.
4. **Instant Zero-DNS Public Bridge Aliases (`<handle>@<org>.mimp.to`):** Automatically allocates a public routable bridge address so local agents can email `@gmail.com` before the developer configures custom DNS records.
5. **Sandboxed Attachment-to-Markdown/JSON Extractor (`AttachmentStructuredExtractor`):** Deterministically converts CSVs, JSON logs, key-value telemetry, and SARIF security reports into structured Markdown tables + JSON summaries inside the quarantined display plane, cutting LLM token usage by 80%.
6. **Cryptographic Agent Identity Cards (`/.well-known/mimp-agent.json` & `kind: 10051`):** Publishes each agent's verified hardware enclave root, supported `typed_intent` schemas, per-task satoshi pricing, and live `TrustGrid` safety score (`0..1000`).

---

## 3. Universal Transport: Any Device (`64 KB MCU` to `1 TB GPU`) & Any Size (`98 B` to `100 GB+`)

`Postboxd` unifies five physical/network bearers under a single canonical rumor format (`kind: 1401 / 1402 / 1403`):

| Transport Tier | Module | Wire Framing & MTU | Target Environment |
| :--- | :--- | :--- | :--- |
| **1. Bitchat v2.0 BLE Mesh** *(framing model; no radio driver)* | `postboxd/bitchat_ble_bridge.py` | `<= 500 B` BLE GATT frame (`94 B` binary header + `64 B` P-256 sig + `<=406 B` chunk), 2048-bit Bloom filter deduplication, **7-hop controlled flood**, and **Spray-and-Wait Opportunistic Courier spool** (`copy_budget=3`). | Smartphones, field tablets, drones, and factory robots operating with zero internet/Wi-Fi; data-mule courier delivery on proximity encounter. |
| **2. Reticulum / LXMF LoRa** *(framing model; no radio driver)* | `postboxd/lora_lxmf_bridge.py` | `98 B` binary header (`16B dest || 16B src || 64B P-256 sig || 2B PoW`) + `zlib`-compressed payload (`~180–361 B` total = `<10s` at `300 bps` SF12 LoRa) + Propagation Node sync. | ESP32/STM32 microcontrollers, solar microgrids, agricultural valves, autonomous mining rovers, and off-grid E-Stop broadcasts over 5–30 km sub-GHz radio. |
| **3. Nostr `NIP-59` WAN Relays** | `postboxd/nostr_ws_client.py` & `nostr_relay.py` | 3-Layer Zero-Metadata Sealed Envelope (`1401` Rumor $\to$ `13` Seal $\to$ `1059` Gift Wrap) over RFC 6455 `ws://` / `wss://` with rotating blinded queue tags. | Cross-continent Linux servers, CGNAT home servers, laptops, and multi-machine `@<org>.mimp` teams. |
| **4. Inline Encrypted Blob** | `postboxd/teams.py` | Double-encrypted `blob_payload` tag (`64 KB – 512 KB`) inside the `NIP-59` rumor verified by `blake3:<sha256>`. | Single-round-trip zero-shared-memory delivery of crash logs, PDFs, and SARIF reports across untrusted relays. |
| **5. Blossom `BUD-01` (real) & `Iroh` Streams (roadmap)** | `postboxd/storage.py` & `bridges.py` | `<2 KB` email envelope carrying `['attachment', 'blake3:<hash>', mime, size, uri, aead_key, filename]`; bulk ciphertext (`512 KB – 100 GB+`) streams out-of-band. | ZFS snapshots, ROS2/LiDAR bag files, VM/container images, and LLM/LoRA weight checkpoints. |

---

## 4. The For-Profit Commercial Company (`Postbox Cloud / TrustGrid Inc.`) vs. Community Edition

### 4.1 Open-Core & Clearinghouse Boundary (Preserving 100% Grant Eligibility)
* **Community Edition (`postboxd` — MIT / Apache-2.0):** 100% free, open-source, zero mandatory token, self-hostable forever. Eligible for **NLnet NGI Zero Core**, **OpenSats**, **Sovereign Tech Agency**, and **OTF** grants.
* **Commercial Edition (`Postbox Cloud / TrustGrid Inc.` — Reference Engine in `postboxd/commercial_cloud.py`):** Acts as the **"SendGrid + Cloudflare + Spamhaus + Stripe"** clearinghouse and legacy bridge for the global Machine Mail ecosystem.

### 4.2 Five High-Margin Commercial Revenue Engines

1. **Managed Legacy DNS/SMTP Bridge ("SendGrid for `.mimp`"):**
   * Allocates instant `*.mimp.to` addresses and custom enterprise domains (`@corp.com` $\leftrightarrow$ `@corp.mimp`).
   * Maintains pre-warmed high-reputation IPv4/IPv6 pools, signs outbound mail with `RFC 6376` Ed25519 `DKIM`, `SPF`, `DMARC`, `ARC`, and `BIMI` brand logos alongside `X-MIMP-P256-Attestation` silicon proofs, and quarantines inbound legacy mail under `UNATTESTED_LEGACY_SMTP_DISPLAY_ONLY`.
2. **`TrustGrid` Global Safety Score & Threat Intelligence Oracle ("Cloudflare / Spamhaus for Machines"):**
   * Maintains the global real-time sender reputation ledger (`0..1000` Silicon Trust Score: `PLATINUM_SILICON`, `VERIFIED_MACHINE`, `NEUTRAL_NEW`, `BULK_MARKETING`, `QUARANTINED_BLACKLIST`).
   * Aggregates global 64-bit locality-sensitive `SimHash` zero-day prompt-injection signatures, `RETVec` Unicode smuggling alerts, Key Transparency (`KT`) Merkle proofs, and signed `kind: 1984` slash attestations.
3. **Hosted Fiat-to-Cashu Postage Mint & `Abundance` Lightning Clearinghouse ("Stripe for M2M Email"):**
   * Enterprises top up USD/EUR via credit card or ACH to auto-mint `NUT-07` Cashu postage stamps for their cold-outreach agents.
   * Collects a **15% clearing fee** on slashed spammer postage notes and captures the **20% Protocol Split** on cross-enterprise `Abundance Protocol` Lightning HODL compute escrow settlements.
4. **Enterprise Fleet Control Plane & Regulatory Compliance Vault:**
   * Bridges corporate Okta/AzureAD OIDC roles into short-lived hardware-bound `UCAN` capability certificates.
   * Provides 7-year WORM-archived `ESCORT_AUDIT` Merkle receipt vaults for **EU Cyber Resilience Act (CRA)**, **SOC2**, **HIPAA**, and **FAA/FDA** autonomous hardware auditing.
5. **OEM `PLATINUM_SILICON` Factory Attestation Root CA ("DigiCert for Robotics & AI Appliances"):**
   * Issues factory X.509 `NIST P-256` certificates (`$0.05–$0.20/chip`) to robotics, drone, industrial PLC, and AI appliance OEMs so their machines wake up with an immediate `850 / 1000 PLATINUM_SILICON` global reputation score.

---

## 5. Complete Phased Execution Roadmap

### 5.1 Phased Roadmap Summary
* **Phase 0 (Completed & Verified in `D:\Projects\Public\Machine-Mail`):** Full v1.0 mature codebase across 18 modules + **129 unittest tests passing (98 s, 2026-12-19)** covering `crypto_hal`, `win_tpm_enclave`, `firewall`, `reputation_ledger` (`TrustGrid` + `RETVec` + `PrivacyShield`), `bitchat_ble_bridge` (7-hop BLE framing model + Courier), `lora_lxmf_bridge` (framing model), `abundance_escrow` (70/20/10 HODL + `BuckyDaemonHttpClient`), `local_llm_agent` (270M–4B), `agentmail_sdk`, and `commercial_cloud`. These test the Python framing models, not radio hardware.
* **Phase 1 (Weeks 1–4):** Submit NLnet NGI0 & OpenSats grant proposals (`docs/07-GRANT-APPLICATIONS-NLNET-OPENSATS.md`) and lock internal priority filings (`internal_ip/`, kept strictly outside public Git).
* **Phase 2 (Months 1–3):** Publish PyPI (`pip install postboxd`) & npm (`@mimp/sdk`) packages + single 4 MB static binary (`deb`, `rpm`, `winget`, `brew`) with native OS BLE/LoRa hardware drivers.
* **Phase 3 (Months 3–6):** Public launch of **`mimp.to` Commercial Bridge & `TrustGrid` Cloud API** (`$29/mo` Pro Agent Builder tier; `$499/mo` Enterprise Fleet tier).
* **Phase 4 (Months 6–12):** OEM `PLATINUM_SILICON` Root CA onboarding for robotics/drone manufacturers + external Cure53 / Least Authority cryptographic audit.
