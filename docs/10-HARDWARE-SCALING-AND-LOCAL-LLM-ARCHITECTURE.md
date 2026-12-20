# Hardware Scaling Matrix, Use-Case Taxonomy & Local Small-LLM Architecture (`Postboxd` / `MIMP v1.0.0`)

> **Implementation status (2026-12-19):** This document is a scaling design. In `postboxd/` today, BLE and LoRa are Python framing models (no radio drivers), `iroh://` points at a local content-addressed store, only Windows CNG is a live hardware enclave, and group epochs use `GroupEpochRatchet` (HKDF/SHA-256), not RFC 9420 MLS. See `docs/13-LANDSCAPE-AUDIT.md` and `docs/14-SWOT-AND-EXPLAINER.md`.

---

# PART I: Exhaustive Use-Case & Hardware Scaling Matrix (From 64 KB MCUs to Multi-Rack GPU Clusters)

Traditional email (`SMTP`/`IMAP`) assumes a human sitting at a desktop or phone connected to a broadband ISP and a corporate cloud relay (`Gmail`, `Office 365`, `AWS SES`). **Machine Mail (`Postboxd` / `MIMP v1.0.0`)** spans **six distinct hardware size classes**—from solar-powered microcontrollers over 300 bps LoRa radio to multi-megawatt GPU clusters settling compute jobs in Bitcoin Lightning sats.

## 1.1 How `postboxd` Scales Across All 6 Hardware Size Classes

| Hardware Class | Representative Machines | RAM / Compute Footprint | Silicon Identity Root (`HardwareEnclaveHAL`) | Active Transport & Loopback Interfaces | Local LLM Tier (`local_llm_agent.py`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Class 0: Micro-Edge & Industrial MCU** | ESP32-S3, STM32H7, RP2350, solar weather stations, soil/water valves, smart meters, actuator controllers | `512 KB – 8 MB` SRAM/PSRAM (No MMU or FreeRTOS/Zephyr) | **Microchip `ATECC608B` / `OPTIGA Trust M`** over I²C (`secp256r1` P-256 hardware key) | **98-byte header `LoRaLXMFBridge`** over 868/915 MHz SX1262 radio (`300 bps – 9.6 kbps`) or **Bitchat `<=500B` BLE GATT** | **None (`0 LLM tokens`)** — 100% deterministic `PROGRAMMATIC_DETERMINISTIC` C/MicroPython state machine + `PhysicsClamp` |
| **Class 1: Field Robotics, Drones & Vehicles** | Agricultural rovers, UAV drones, marine buoys, humanoid/quadruped joints, CNC mills, EV chargers | `512 MB – 2 GB` RAM (Raspberry Pi Zero 2W, Cortex-A53/A55, RK3566) | **Linux `/dev/tpmrm0` (SPI TPM 2.0)** or `ATECC608B` | Hybrid **`BitchatBLEMeshTopology`** (7-hop BLE) + **`LoRaLXMFBridge`** + **`RelaySyncDaemon`** (`wss://` over LTE/Starlink) | **Tier-1 Sub-1B (`190–395 MB`)**: `FunctionGemma-270M`, `LFM2-350M`, `SmolLM2-360M`, `Qwen3-0.6B` |
| **Class 2: Consumer Mobile & Personal Wearables** | Android phones, iPhones, field technician tablets, ruggedized handheld scanners | `4 GB – 12 GB` RAM (ARMv9 CPU + Mobile NPU) | **`AndroidStrongBox`** (Keystore hardware SE) or **`AppleSecureEnclave`** | `127.0.0.1:1143` (`IMAP4rev1`), `:8080` Webmail, Bitchat BLE Courier Spool, QR `/join` Wi-Fi onboarding | **Tier-1/2 (`395 MB – 1.1 GB`)**: `Qwen3-0.6B`, `Gemma-3-1B-IT`, `Qwen3-1.7B` |
| **Class 3: Developer Laptops & Workstations** | Windows 11 laptops, MacBooks (M-series), Linux engineering workstations | `8 GB – 64 GB` RAM (Multi-core x86_64 / ARM64) | **`WindowsCNG-ECDSA-P256` (`bcrypt.dll` / Pluton TPM)**, Apple Secure Enclave, Linux TPM 2.0 | Full stack: `SMTP :1025`, `IMAP :1143` (`UID FETCH`/`EXPUNGE`), `JMAP/Webmail :8080`, `MCP stdio`, `ws:// :7777` | **Tier-2/3 (`1.1 GB – 2.5 GB`)**: `Qwen3-1.7B`, `Phi-4-mini-3.8B`, `Qwen3-4B` via local Ollama / `llama.cpp` |
| **Class 4: Headless Homelab, NAS & DevOps Servers** | TrueNAS/ZFS storage boxes, Proxmox hypervisors, Linux VPS, CI/CD runners, Raspberry Pi 5 nodes | `2 GB – 128 GB` RAM (Headless Linux / FreeBSD / Windows Server) | **Discrete / fTPM 2.0 (`/dev/tpmrm0`)** + headless `postbox join` CLI | `127.0.0.1:1025` for `cron`, `smartd`, `mdadm`, `zed` (ZFS Event Daemon), `Alertmanager` + `systemd` service | **Tier-2/3 (`395 MB – 2.5 GB`)**: `Qwen3-0.6B` or `Granite-3.1-1B-A400M-MoE` for log RCA |
| **Class 5: Enterprise Cloud Enclaves & GPU Compute Clusters** | Confidential VMs, AI inference/training nodes, decentralized compute workers (`BuckyDaemon`) | `64 GB – 1 TB+` RAM (AMD SEV-SNP / Intel TDX / Multi-GPU) | **AMD SEV-SNP / Intel TDX vTPM + Hardware `P-256` + `BIP-340`** | High-throughput `#work-queue@org.mimp` Anycast claiming + **Abundance Lightning HODL Escrow (`70/20/10`)** + Blossom `BUD-01` | **Tier-3+ (`Qwen3-4B` up to 32B/70B)** gated by `CaMeLFirewall` + Dirgha `lokahi-gate` |

---

## 1.2 How `postboxd` Supports All Email & Attachment Sizes (98 Bytes to 100 GB+)

Legacy SMTP chokes on both extremes: it adds 4 KB of plaintext ASCII headers to a 20-byte sensor reading (a 20,000% overhead that kills satellite/LoRa links), and it base64-inflates attachments by 33% while rejecting files over `25 MB`. `postboxd` dynamically selects **five transport framing tiers** by payload size and link bearer:

| Size Tier | Payload Size Range | Wire Framing Mechanism in `postboxd` | Real-World Examples |
| :--- | :--- | :--- | :--- |
| **Tier S0-A: Sub-GHz LoRa Micro-Frame** | **`98 B – 512 B`** | **`LoRaLXMFBridge` (`postboxd/lora_lxmf_bridge.py`)**: 98-byte binary header (`dest_hash[16] \|\| src_hash[16] \|\| p256_sig[64] \|\| flags[2]`) + `zlib`-compressed payload (`~183 bytes` total on wire = `4.88s` airtime at `300 bps` SF12 LoRa). | Off-grid valve actuation, drone GPS/battery heartbeat, seismic/fire alarm, E-Stop broadcast. |
| **Tier S0-B: Bitchat BLE 7-Hop GATT Frame** | **`94 B – 3.5 KB`** *(fragmented at `<= 500 B` MTU)* | **`BitchatBLEMeshTopology` (`postboxd/bitchat_ble_bridge.py`)**: 94-byte binary header + `<=406 B` chunk, 2048-bit Bloom filter deduplication, 7-hop proximity flood, and Spray-and-Wait Opportunistic Courier spool. | Smartphone/drone/robot coordination in basements, mines, disaster zones, or aircraft with zero internet. |
| **Tier S1: Standard Zero-Metadata Rumor** | **`512 B – 64 KB`** | **3-Layer Zero-Metadata Sealed Envelope (`NIP-59` in `crypto_hal.py`)**: Inner `kind: 1401`/`1402` rumor $\to$ `kind: 13` Seal $\to$ `kind: 1059` Gift Wrap (`secp256k1` ECDH + `RFC 5869` `HKDF-SHA256`). | Server alerts, `cron` outputs, Anycast job dispatches, 2-of-2 Quorum approvals, Lightning HODL receipts. |
| **Tier S2: Inline Encrypted Blob** | **`64 KB – 512 KB`** | **Double-Encrypted `blob_payload` Tag (`postboxd/teams.py`)**: Binary attachment is encrypted with a random 256-bit AEAD key (`blake3:<hash>`) and embedded inside the encrypted `NIP-59` rumor so remote nodes with zero shared storage receive it in a single relay round-trip. | ZFS scrub logs, SARIF security scan reports, PDF invoices, crash stack traces, small firmware patches. |
| **Tier S3: Out-of-Band CAS Stream** | **`512 KB – 100 GB+`** | **Blossom HTTP `BUD-01` (`PUT /upload`, `GET /blossom/<hash>`) & `iroh://` QUIC Blobs (`postboxd/storage.py`, `bridges.py`)**: The email envelope stays `<2 KB` and carries only `['attachment', 'blake3:<hash>', mime, size, uri, aead_key_hex, filename]`. Bulk ciphertext streams out-of-band and is verified against `blake3:<hash>` before AEAD decryption. | VM snapshots, container images, LiDAR/ROS2 bag files, video footage, LoRA model checkpoints, dataset shards. |

---

# PART II: Complete Catalog of Use Cases: Programmatic vs. Agentic (Local-LLM) Emails

A core architectural principle of `postboxd` is that **not every machine email needs an LLM**. Invoking an LLM to parse a routine disk-space ping wastes watts and introduces non-determinism. Conversely, rigid regex scripts cannot triage a novel multi-service crash log.

`postboxd/local_llm_agent.py` divides machine email into **Programmatic Emails (`PROGRAMMATIC_DETERMINISTIC` — 0 LLM tokens, `<1 ms`)** and **Agentic Emails (`AGENTIC_LOCAL_LLM` — drafted/triaged by a sandboxed local LLM and gated by the deterministic Control Plane)**.

## 2.1 Programmatic Emails (`0 LLM Tokens` — Deterministic Silicon-to-Silicon)

| Category | Sender $\to$ Recipient | Intent Schema (`X-MIMP-Intent`) | What Happens Deterministically |
| :--- | :--- | :--- | :--- |
| **1. Infrastructure & Storage Telemetry** | `db-prod-01@dirgha.mail` $\to$ `#ops-alerts@dirgha.mail` (`BROADCAST`) | `server.health.ping` | `cron`, `smartd`, `zed` (ZFS), or `systemd` pipes output into `127.0.0.1:1025`. `postboxd` extracts log files into AEAD blobs, signs with `TPM 2.0` (`P-256`; Windows CNG is the live path today), and broadcasts to all ops devices via the team epoch-key ratchet (`GroupEpochRatchet`, not RFC 9420 MLS). |
| **2. Race-Free Distributed Job Queue** | `scheduler@dirgha.mail` $\to$ `#work-queue@dirgha.mail` (`ANYCAST_QUEUE`) | `task.anycast.v1` | Idle workers (`busy_pct < 80%`) evaluate deterministic tie-break `min(SHA256(job_id \|\| worker_addr))`. Winning worker submits hardware-signed `kind: 1403` claim lock; all other workers stand down. |
| **3. Multi-Admin Hardware Release Gate** | `salik-laptop@dirgha.mail` + `salik-phone@dirgha.mail` $\to$ `#release-gate@dirgha.mail` (`QUORUM_GATE`) | `release.quorum.v1` | High-risk command (e.g. firmware flash, spindle RPM change, production deploy) is held in `HOLDING_FOR_QUORUM (1/2)` until a second Admin device co-signs with a distinct hardware enclave (`AndroidStrongBox` + `WindowsCNG`). |
| **4. M2M Compute & Bounty Settlement** | `client@dirgha.mail` $\leftrightarrow$ `worker-02@dirgha.mail` | `abundance.compute.job.v1` $\to$ `kind: 1402` | Locks a Bitcoin Lightning HODL Invoice (`payment_hash = SHA256(preimage)`). When worker returns a dual-signed (`P-256` + `BIP-340`) `kind: 1402` receipt passing Commit-Reveal, `preimage` is revealed and settles **70% Worker / 20% Protocol / 10% Treasury**. |
| **5. Physical Actuator & Energy Grid Control** | `grid-controller@microgrid.mimp` $\to$ `inverter-04@microgrid.mimp` | `energy.quote.request` / `actuator.command.v1` | Verified against offline `UCAN` capability token + clamped by `PhysicsClamp` (`max_phase_current_amps <= 35.0 A`, `energy_kwh <= 50.0 kWh`) before touching Modbus/CAN bus. |
| **6. Tamper-Evident Compliance Auditing** | Any worker/server $\to$ `audit_storage` (`ESCORT_AUDIT`) | `kind: 1402` | Links every hardware-signed execution receipt into a hash-chained SQLite Merkle tree (`prev_merkle_root -> new_merkle_root`) for EU CRA / SOC2 / ISO 27001 inspection. |

---

## 2.2 Agentic Emails (`AGENTIC_LOCAL_LLM` — Local LLM Intelligence Plane + Deterministic Control Plane)

| Scenario | Triggering Email | Role of the Local Small LLM (Intelligence Plane) | Role of the Deterministic Control Plane (`CaMeL` + `PhysicsClamp` + Enclave) |
| :--- | :--- | :--- | :--- |
| **1. Autonomous Incident Root-Cause Analysis (RCA)** | A Linux server emails a 120 KB kernel panic or OOM log attachment to `inbox-agent-01@dirgha.mail` (`incident.rca.v1`). | Decrypts the attachment, correlates stack frames against recent commits, writes a concise human-readable RCA summary in `human_markdown`, and proposes a safe service restart in `proposed_typed_intent`. | Verifies the proposal does not contain forbidden shell tokens or out-of-bounds parameters, co-signs with `TPM 2.0`, and emails the RCA + 1-click Quorum approval request to `#ops-alerts@dirgha.mail`. |
| **2. Autonomous Security Patching & SARIF Triage** | CI runner emails a Gitleaks/Semgrep/Trivy report (`code.audit.v1`) to `sec-agent@dirgha.mail`. | Summarizes the vulnerability impact, drafts a symbolic patch diff, and attaches the patched file as an encrypted `blake3` blob. | Attaches a cryptographic VEX/CSAF attestation signature and routes to `#release-gate@dirgha.mail` for 2-of-2 human/admin hardware sign-off. |
| **3. M2M Compute & Manufacturing Quote Negotiation** | An external node emails a cold request (`energy.quote.request` or `agent.negotiate.v1`) with a 2-sat Cashu postage stamp asking for batch GPU inference or CNC machining time. | Evaluates current local queue load (`busy_pct`), calculates completion ETA, and drafts a natural-language + structured JSON quote with a Lightning HODL invoice. | Verifies the incoming Cashu `NUT-07` postage stamp (slashing it if prompt injection is detected, or auto-refunding it on valid reply) and clamps pricing/resource bounds. |
| **4. Human-to-Fleet Natural Language Dispatch** | Founder emails from phone (`salik-phone@dirgha.mail`): *"Check why tank-01 scrub took 10 minutes longer tonight and throttle background replication if NVMe temp > 40C."* | Translates the natural-language request into a structured `typed_intent` proposal targeting `db-prod-01@dirgha.mail`. | Enforces `PhysicsClamp` and `UCAN` scope before dispatching the hardware-signed command email. |
| **5. External Legacy Email Triage (`@gmail.com` Bridge)** | An external vendor emails `salik-laptop@bridge.acme.org` with an invoice PDF. | Summarizes the vendor email and extracts structured invoice fields while running inside the quarantined display plane. | `LegacySMTPGateway` enforces `UNATTESTED_LEGACY_SMTP_DISPLAY_ONLY` so external legacy emails can **never** trigger privileged machine intents, even if the vendor PDF contains a prompt-injection payload. |

---

# PART III: Supporting Local LLMs & The Latest 2026 Smallest Agentic Models (`270M` to `4B`)

## 3.1 How `postboxd` Supports Local LLMs Without Cloud APIs
`postboxd` connects to local models through **three zero-cloud interfaces**:
1. **Model Context Protocol (`PostboxMCPServer` in `postboxd/bridges.py`)**: Exposes JSON-RPC 2.0 tools (`postbox_send_email`, `postbox_read_inbox`, `postbox_verify_audit_chain`, `postbox_search_messages`, `postbox_trustgrid_evaluate`, `postbox_bitchat_ble_send`, `postbox_get_agent_card`) over `stdio` so any local agent harness (`Dirgha v2`, `OpenCode`, `Ollama`, `llama.cpp`) can read and send hardware-signed mail.
2. **Loopback Local LLM Bridge (`LocalLLMAgentBridge` in `postboxd/local_llm_agent.py`)**: Connects over `127.0.0.1` to local **Ollama (`:11434/api/chat`)** or **`llama.cpp` / `vLLM` (`:8081/v1/chat/completions`)** using constrained JSON-schema decoding (`"format": "json"`).
3. **RAM-Aware Automatic Model Selection (`recommend_local_model_for_ram`)**: Automatically selects the best local agentic model that fits within 75% of available system RAM:

## 3.2 Benchmark & Selection Matrix of the Smallest Agentic Models (2026)

| Model ID (`Ollama` / `GGUF`) | Parameters | Quantized RAM (`Q4_K_M`) | Target Hardware Class | Why It Excels for Machine Mail (`postboxd`) | License |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`functiongemma:270m`**<br>*(Google FunctionGemma)* | **270M** | **`~190 MB`** | Raspberry Pi Zero 2W, Cortex-A53 gateways, 512 MB containers | Smallest viable JSON tool-calling model; maps short email requests into `typed_intent` JSON schemas in `<150 ms` on CPU. | Gemma Terms |
| **`lfm2:350m`**<br>*(Liquid AI LFM2)* | **350M** | **`~230 MB`** | Drones, embedded ARM64 SBCs, battery-powered field nodes | State-space / hybrid architecture with flat memory footprint on long telemetry log attachments. | Open Weights |
| **`smollm2:360m`**<br>*(HuggingFace SmolLM2)* | **360M** | **`~245 MB`** | Homelab containers, NAS sidecars, low-RAM VPS | Fast CPU summarization of `cron`, `smartd`, and `systemd` alert emails. | Apache-2.0 |
| **`hammer2.1:0.5b`**<br>*(MadeAgents Hammer 2.1)* | **500M** | **`~340 MB`** | Edge routers, industrial IPCs | Purpose-built for function calling and parameter extraction at the 0.5B scale. | Apache-2.0 |
| **`qwen3:0.6b`**<br>*(Alibaba Qwen3 — **Sub-1B Pick**)* | **600M** | **`~395 MB`** | Smartphones, Raspberry Pi 4/5, laptops, universal default | Supports switchable `/think` (reasoning) and `/no_think` (fast reflex) modes + native MCP tool calling in under 400 MB RAM. | Apache-2.0 |
| **`granite3.1-moe:1b`**<br>*(IBM Granite MoE)* | **1.3B total**<br>*(400M active)* | **`~680 MB`** | Enterprise edge servers, DevOps sidecars | Mixture-of-Experts activates only 400M params per token, giving sub-0.5B CPU speed with 1B+ instruction adherence. | Apache-2.0 |
| **`gemma3:1b`**<br>*(Google Gemma 3)* | **1.0B** | **`~720 MB`** | Mobile NPUs, 2 GB SBCs | 32K token context window for summarizing long multi-message email threads. | Gemma Terms |
| **`qwen3:1.7b`**<br>*(Alibaba Qwen3 — **1B–2B Pick**)* | **1.7B** | **`~1,120 MB`** | Jetson Orin Nano, laptops, home servers | Sweet spot for autonomous incident root-cause analysis (`incident.rca.v1`) and multi-step tool orchestration on CPU. | Apache-2.0 |
| **`phi4-mini:3.8b`**<br>*(Microsoft Phi-4-mini)* | **3.8B** | **`~2,400 MB`** | Engineering laptops, CI/CD build servers | 128K context window + strong code reasoning for vulnerability triage (`code.audit.v1`). | MIT |
| **`qwen3:4b`**<br>*(Alibaba Qwen3 — **Workstation Pick**)* | **4.0B** | **`~2,550 MB`** | Workstation CPUs, fleet coordinators | Matches 14B-class models on the Berkeley Function-Calling Leaderboard (BFCL v3). | Apache-2.0 |
