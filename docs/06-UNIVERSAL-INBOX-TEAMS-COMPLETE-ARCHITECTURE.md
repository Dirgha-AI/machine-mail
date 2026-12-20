# Universal Device Adoption, Multi-Machine Teams & Complete Architecture

This document explains:
1. **How every existing mobile phone, laptop, server, container, and robot gets a ready inbox in 3 seconds** without breaking existing email clients or scripts.
2. **How Multi-Machine Organizations & Teams (`@<org>.mimp`) work** with zero central admin servers (Broadcast groups, Anycast work queues, Quorum approvals, and instant cryptographic revocation).
3. **Six practical real-world scenarios** across phones, servers, AI coding agents, and physical robots.
4. **The Complete 6-Layer Architecture Blueprint.**

> **Implementation status (2026-12-19):** This is an architecture/vision document. In `postboxd/` today, BLE/LoRa are Python framing models (no radio drivers), `iroh://` points at a local content-addressed store, only Windows CNG is a live hardware enclave, and group epochs use `GroupEpochRatchet` (HKDF/SHA-256), not RFC 9420 MLS. See `docs/13-LANDSCAPE-AUDIT.md` and `docs/14-SWOT-AND-EXPLAINER.md`.

---

## 1. Making Every Existing Device Have a Ready Inbox (`postboxd`)

### 1.1 Why "New Protocols" Usually Fail—and How We Solve It
If a new email protocol requires every developer to rewrite their software and every human to abandon Apple Mail, Thunderbird, K-9 Mail, or Linux `mailx`, adoption will be zero.

**The Solution: The Local Loopback Bridge (`127.0.0.1`) + Hardware Enclave Auto-Birth.**
Just as `tailscaled` creates a virtual network interface (`tailscale0`) so unmodified apps work over P2P WireGuard, **`postboxd` creates a virtual local mail server on `127.0.0.1`** backed by the device's built-in hardware security chip:

```
+-----------------------------------------------------------------------------------+
| EXISTING UNMODIFIED APPS ON YOUR PHONE, LAPTOP, SERVER, OR ROBOT                  |
|                                                                                   |
|  [Thunderbird / Apple Mail / K-9]  [Linux cron / Alertmanager]  [Claude / OpenCode|
|          | (IMAP 1143 / SMTP 1025)       | (sendmail / SMTP)       | (MCP stdio)  |
|          v                               v                         v              |
|  +-----------------------------------------------------------------------------+  |
|  |                     postboxd (4 MB Local Daemon on 127.0.0.1)               |  |
|  |                                                                             |  |
|  |  1. Auto-Birth Identity: Reads/creates non-exportable P-256 key inside      |  |
|  |     OS Hardware Enclave + derives did:key & epoch key state                |  |
|  |  2. Translates standard RFC 5322 MIME / JMAP / MCP <-> MIMP Wire Envelopes  |  |
|  |  3. Enforces CaMeL Prompt-Injection Firewall + UCAN Capabilities + PoW      |  |
|  |  4. Routes async envelopes via Nostr/LXMF Relays & bulk blobs via Iroh QUIC |  |
|  |     (Iroh/LXMF transports are roadmap; BLE/LoRa are framing models)        |  |
|  +-----------------------------------------------------------------------------+  |
+-----------------------------------------------------------------------------------+
```

### 1.2 How Each Device Class Self-Provisions on First Boot (Zero Signup)

| Device Class | Hardware Root Used Automatically by `postboxd` | How the Inbox Appears to the User / OS |
| :--- | :--- | :--- |
| **Android / iOS Phone** | **Android Keystore (StrongBox)** / **Apple Secure Enclave** (`secp256r1` P-256) | Lightweight background app (`Postbox Mobile`) exposes a local `127.0.0.1` IMAP/SMTP account (works in Apple Mail / Thunderbird Mobile / FairEmail) *plus* a native push-notification inbox & QR scanner to join orgs. |
| **Windows / macOS / Linux Laptop** | **Windows Hello TPM 2.0** / **Apple T2/M-Series Enclave** / **Linux `/dev/tpmrm0`** | Installed via `winget install postboxd`, `brew install postboxd`, or `apt install postboxd`. Auto-registers local IMAP/SMTP profile and `mcp-server-postbox` for Cursor/OpenCode/Claude. |
| **Cloud VM / Bare-Metal Server / NAS** | **vTPM / Nitro Enclave / `systemd-creds`** sealed key | Replaces `postfix`/`msmtp`/SendGrid immediately. Every server gets `<hostname>@<org>.mimp` on boot so `cron`, `smartd`, `zfs`, and `Alertmanager` can email admins with zero AWS SES setup. |
| **Browser / Web App (Zero Install)** | **WebAuthn Passkey (`P-256`)** stored in device biometrics | A PWA (`postbox.local` or embedded JS widget) uses WebAuthn PRF/signing + WebSockets (Nostr) + WebTransport (Iroh, roadmap) to give any browser tab a hardware-backed inbox in 1 fingerprint tap. |
| **Robot / Drone / Solar Inverter** | **Microchip `ATECC608B`** / **Infineon Optiga TPM** / **ESP32-S3 HMAC** | Linked into firmware or Yocto Linux image. Wakes up with `<serial>@<did:key:...>` over Wi-Fi, LTE, or 300 bps Reticulum LoRa radio. |

### 1.3 What About Emailing Legacy `@gmail.com` or `@company.com`?
While device-to-device and org-internal traffic is **100% P2P (zero middlemen)**, users occasionally need a device to email an external human still on legacy Gmail:
- **Outbound/Inbound Bridge Relay (Optional):** An org can toggle an optional SMTP gateway plugin (self-hosted Stalwart/Mox on one VPS or a community bridge) that translates `forklift-04@dirgha.mail` ↔ `forklift-04@acme.com` with automatic DKIM signing. Inside the `.mimp` network, no DNS or SMTP server is ever touched.

---

## 2. Multi-Machine Organizations & Teams (`@<org>.mimp`)

In the real world, devices do not live as isolated islands—they belong to a **household, a startup, a hospital, a factory, or a robotics fleet**. How do you build "Google Workspace / Slack for Humans + Servers + Robots" with **zero central server**?

### 2.1 The Cryptographic Org Tree (`Root Quorum` -> `UCAN Delegation` -> `epoch-key groups`)

```
                    [ ORG ROOT IDENTITY: @dirgha.mail ]
                    did:key:z6MkAcmeRoot (2-of-3 Hardware Keys:
                    Founder YubiKey + CTO Passkey + Offline Backup)
                                   |
          +------------------------+------------------------+
          | (Signs Org Directory CRDT & UCAN Capabilities)  |
          v                                                 v
  [ TEAM: #infra-ops@dirgha.mail ]                   [ TEAM: #fleet-west@dirgha.mail ]
  (team epoch group #42; GroupEpochRatchet)        (team epoch group #19; GroupEpochRatchet)
   |-- salik-thinkpad@dirgha.mail (Admin)             |-- dispatch-agent@dirgha.mail (AI Dispatcher)
   |-- salik-pixel9@dirgha.mail   (Admin)             |--solar-inv-09@dirgha.mail   (Inverter)
   |-- db-prod-01@dirgha.mail     (Linux Server)      |-- cargo-drone-04@dirgha.mail (Quadcopter)
   |-- nas-backup@dirgha.mail     (Synology NAS)      |-- knee-act-L1@dirgha.mail    (Humanoid Joint)
```

1. **Human-Readable Team & Device Names Without ICANN DNS:**
   - When you run `postbox org init acme`, your hardware key creates `did:key:z6MkAcmeRoot` and a **Signed Org Directory Manifest** (replicated across all devices in your org via epoch-key group sync / Willow CRDT).
   - Inside your org, every member device resolves `db-prod-01@dirgha.mail` or `alerts@dirgha.mail` directly from the signed local directory in **0.05 ms** (offline-capable!).
   - Externally, anyone can address `salik@acme.did:key:z6MkAcmeRoot` without paying ICANN a dime.
2. **3-Second Device Onboarding (`postbox org join`):**
   - On a new server or robot: run `postbox org join <one-time-invite-code>` (or scan a QR code from your phone).
   - Your phone verifies the new device's **factory X.509 P-256 silicon certificate**, assigns its human alias (`db-prod-02@dirgha.mail`), issues its **UCAN capability certificate** (what it is allowed to email and what commands it can accept), and commits its key package into the relevant **team epoch groups** (RFC 9420 MLS via OpenMLS is roadmap).
3. **Instant Cryptographic Revocation (<100 ms):**
   - If a laptop is stolen, an employee leaves, or a field drone is captured: run `postbox org revoke cargo-drone-04`.
   - This publishes a **revoke / epoch-rotation commit** and updates the signed Org Revocation List. The epoch ratchet immediately derives a new epoch key across all remaining devices that the compromised device mathematically cannot compute.

---

### 2.2 Four Built-In Team Inbox Modes for Multi-Machine Orgs

Unlike traditional email distribution lists (`all@company.com`), `@<org>.mimp` team inboxes support **four programmable coordination modes** natively inside `postboxd`:

| Team Inbox Mode | Address Example | How It Works Under the Hood | Real-World Use Case |
| :--- | :--- | :--- | :--- |
| **1. `BROADCAST` (epoch key)** | `ops-alerts@dirgha.mail` | Encrypted once with the group's current epoch key; every subscribed phone, laptop, and logging server decrypts it locally (RFC 9420 TreeKEM $O(\log N)$ scaling is roadmap). | Server RAID failure alerts, fleet safety bulletins, daily telemetry summaries. |
| **2. `ANYCAST_QUEUE` (Atomic Claim Lock)** | `cnc-jobs@dirgha.mail` or `render-pool@dirgha.mail` | All 8 worker machines in the team receive the job email. Each idle machine evaluates its local capability/load and races to publish a tiny signed **epoch-group claim (`claim_lock: job_id`)**. The first valid claim timestamp/hash wins; the other 7 machines automatically mark the email `CLAIMED_BY_PEER` and stand down. | Dispatching a G-code machining job to a pool of 8 CNC mills, or assigning a compute/coding ticket to a pool of 5 local OpenCode agent boxes. |
| **3. `QUORUM_GATE` ($K$-of-$M$ Co-Sign)** | `prod-deploy@dirgha.mail` or `safety-override@dirgha.mail` | Target machines (`db-prod-01` or `robot-fleet`) refuse to execute high-risk intents unless the email thread contains **$K$-of-$M$ distinct hardware `P-256` signatures** from members of `@admins.dirgha.mail`. | Pushing a firmware update to 50 actuators, unlocking a physical warehouse gate, or rotating root keys—requires 2 engineers to tap Reply + Biometric Approve on their phones. |
| **4. `ESCORT_AUDIT` (Auto-Twin Logging)** | `audit-trail@dirgha.mail` | Every command or receipt (`kind: 1402`) exchanged between machines in the org is automatically blind-copied into an append-only, Merkle-linked local archive on the org's NAS (`nas-backup@dirgha.mail`). | Tamper-evident black-box flight recorder for ISO/OSHA robotics compliance and financial audits. |

---

## 3. Six Practical Real-World Scenarios (How Devices & Humans Actually Use This)

### Scenario 1: The DevOps / Homelab Fleet (Zero SendGrid, Zero PagerDuty)
- **Devices Involved:** 3 Linux servers (`db-01`, `web-01`, `nas-01`), Salik's Windows workstation (`salik-pc@lab.mimp`), and Salik's Android phone (`salik-phone@lab.mimp`).
- **How It Works:**
  1. At 03:14 AM, `smartd` on `nas-01` detects 4 uncorrectable sectors on `/dev/sdb`.
  2. Standard Linux `mailx` pipes the alert to `127.0.0.1:1025` (`postboxd`).
  3. `postboxd` signs the alert with `nas-01`'s TPM 2.0 key, attaches the `smartctl -x` log via `Iroh` *(roadmap; Blossom/local blob today)*, wraps it in the `#infra-ops@lab.mimp` team epoch cipher, and pushes it to 3 Nostr relays + the local LAN relay.
  4. Salik's phone wakes up, verifies the TPM signature, and displays the email in K-9 Mail / Postbox Mobile.
  5. Salik replies from his phone: `intent: zfs.replace_hot_spare { "faulted": "sdb", "spare": "sdf" }`, co-signed by his phone's Android Keystore P-256 chip.
  6. `nas-01` verifies Salik's Admin UCAN + P-256 signature, initiates the ZFS resilver, and emails back a signed progress receipt. **Zero cloud middlemen touched.**

### Scenario 2: Multi-Agent Software Engineering Cluster (OpenCode / Local Coding Agents)
- **Devices Involved:** Salik's laptop (`salik@studio.mimp`), a headless Ryzen build server (`builder-01@studio.mimp`), and 3 sandboxed coding agent containers (`agent-alpha`, `agent-beta`, `agent-gamma` subscribed to Anycast queue `tasks@studio.mimp`).
- **How It Works:**
  1. While away from his desk, Salik emails `tasks@studio.mimp` from his phone: *"Run the MuJoCo thermal sweep on `actuator-atlas` for 15A–35A and email me the SVG plot."*
  2. `agent-beta` (currently idle) wins the **Anycast Claim Lock** on `tasks@studio.mimp` in 12 ms (`Claimed-By: agent-beta@studio.mimp`). `agent-alpha` and `agent-gamma` stay idle.
  3. `agent-beta` runs the simulation on CPU, attaches the generated SVG figure via `Iroh` (`BLAKE3` hash) *(roadmap; Blossom/local blob today)*, and replies on the email thread to Salik's phone.

### Scenario 3: Factory / Warehouse Robotics Pool (Anycast Dispatch + Quorum Safety)
- **Devices Involved:** 6 autonomous mobile robots (`amr-01`..`amr-06` in `haul-queue@plant.mimp`), 1 inventory camera (`cam-dock-B@plant.mimp`), and 2 floor supervisors' phones (`sup-1@plant.mimp`, `sup-2@plant.mimp`).
- **How It Works:**
  1. When a pallet lands on Dock B, `cam-dock-B` emails `haul-queue@plant.mimp` with `intent: material.pickup { "dock": "B", "dest": "Zone-4", "weight_kg": 180 }` over the factory's local Wi-Fi / Reticulum LoRa relay (LoRa is a framing model; works even if the factory's ISP fiber is cut).
  2. `amr-04` (closest robot with >60% battery and >=250 kg payload rating) claims the job via an **epoch-group Anycast Claim** and replies with its ETA.
  3. If an engineer wants to update the speed limit across all 6 AMRs (`fleet-config@plant.mimp`), the `QUORUM_GATE` policy requires **2-of-2 supervisor P-256 signatures** (`sup-1` + `sup-2`) in the thread before any robot accepts the new parameter.

### Scenario 4: Field Solar Microgrid & Agricultural Drone (Offline Rural LoRa Mesh)
- **Devices Involved:** A solar battery inverter (`solar-01@farm.mimp`), a soil moisture sensor array (`soil-north@farm.mimp`), and an autonomous spray/inspection drone (`drone-01@farm.mimp`) operating 40 km from the nearest cellular tower.
- **How It Works:**
  1. Over a 915 MHz **Reticulum / LXMF LoRa radio link** *(framing model today)*, `soil-north` emails `drone-01@farm.mimp` that Zone C moisture dropped below 18%.
  2. `drone-01` emails `solar-01@farm.mimp` to reserve a 1.8 kWh charge slot before takeoff.
  3. When the farmer drives within 2 km of the farm (or when the Starlink gateway powers on for 10 minutes at noon), the farm's **LXMF/epoch-group Propagation Node** syncs the entire day's hardware-signed email audit trail to the farmer's phone and tablet.

### Scenario 5: Medical / Lab Equipment Telemetry & Tamper-Evident Compliance
- **Devices Involved:** 12 cold-chain vaccine freezers (`freezer-01`..`12@clinic.mimp`) with `ATECC608B` chips and the clinic's compliance archive (`audit@clinic.mimp`).
- **How It Works:**
  - Every hour, each freezer emails a `kind: 1402` temperature attestation signed by its internal `ATECC608B` P-256 chip to `audit@clinic.mimp`. Because the private key cannot be exported from the freezer's silicon, the clinic has an unforgeable cryptographic audit log for regulators—with zero recurring SaaS fees.

### Scenario 6: Public B2B Machine Commerce (Optional Phase 3 `peaq` Plugin Enabled)
- **Devices Involved:** An independent roadside EV/drone charging station (`pad-42@grid.mimp`) and a third-party logistics drone (`fedex-drone-88@cargo.mimp`) from a different company.
- **How It Works:**
  - Because the two machines belong to different organizations with no shared UCAN root, `fedex-drone-88` attaches a **16-bit Hashcash PoW stamp** (to pass spam filtering) and negotiates a charge via MIMP email (`RFQ` -> `Quote` -> `Escrow` -> `P-256 Receipt`), optionally settling the $0.40 payment via a `Cashu` bearer token, Lightning invoice, or the **`peaq` Machine RWA / USDT escrow plugin**.

---

## 4. Complete 6-Layer Architecture Blueprint

```
+===================================================================================+
| LAYER 6: EXISTING APPLICATIONS & INTERFACES (Zero Code Changes Required)          |
|  • Human Clients : Apple Mail, Thunderbird, K-9/FairEmail, Mutt, Webmail PWA      |
|  • Server/DevOps : cron, mailx, msmtp, Prometheus Alertmanager, Python smtplib    |
|  • AI Agents     : OpenCode, Claude Code, Cursor, LangGraph via Local MCP Server  |
+===================================================================================+
                                         |
            Loopback Bridges: SMTP(:1025) | IMAP(:1143) | JMAP(:8080) | MCP(stdio)
                                         v
+===================================================================================+
| LAYER 5: AGENTIC FIREWALL & TEAM COORDINATION ENGINE (postboxd Core)              |
|  • CaMeL Dual-Plane Sandbox : Separates Quarantined Prose from Typed JSON/CBOR    |
|  • Team Inbox State Machine :                                                     |
|      - BROADCAST     : epoch-key group delivery (TreeKEM O(log N) is roadmap)    |
|      - ANYCAST_QUEUE : Atomic epoch-group Job-Claim Lock (first idle worker wins)|
|      - QUORUM_GATE   : Requires K-of-M hardware P-256 signatures before execution |
|  • Deterministic Physics Clamp : Enforces hardware safety bounds below the agent  |
+===================================================================================+
                                         |
+===================================================================================+
| LAYER 4: AUTHORIZATION, ORG DIRECTORY & ANTI-SPAM (100% Offline-Verifiable)       |
|  • Org Tree : Root did:key Quorum -> Signed Org Directory CRDT (@<org>.mimp)      |
|  • AuthZ    : UCAN / Eclipse Biscuit attenuated capability certificates           |
|  • Anti-Spam: 16-to-20 bit Hashcash PoW Stamp (NIP-13 / LXMF) for cold senders    |
|  • Optional Phase-3 Plugin : peaq Machine RWA Token Gate & USDT/PEAQ Escrow       |
+===================================================================================+
                                         |
+===================================================================================+
| LAYER 3: CRYPTOGRAPHIC SESSION & METADATA PRIVACY                                 |
|  • 1:1 & Group Ratchet : Double Ratchet + GroupEpochRatchet (RFC 9420 MLS /      |
|    Marmot is roadmap) + Hybrid PQ (X-Wing KEM, roadmap)                           |
|    -> Full Forward Secrecy & Post-Compromise Security if a field device is stolen |
|  • Metadata Blindness  : NIP-59 Gift Wrap (initial contact) + Rotating Blinded    |
|    Queue Tags (SimpleX/Marmot pattern) for all subsequent thread messages         |
+===================================================================================+
                                         |
+===================================================================================+
| LAYER 2: HYBRID MULTI-TRANSPORT MESH (Store-and-Forward + Direct P2P Blobs)       |
|  • Async Envelopes (<64 KB): 1-of-N Explicit Store-and-Forward Relays             |
|      - WAN : Commodity Nostr Relays (WebSocket) / SimpleX SMP Queues              |
|      - LAN / Off-Grid : Reticulum LXMF Propagation Nodes (LoRa, Wi-Fi, Serial)    |
|        (roadmap; LoRa is a framing model, see docs/13)                            |
|  • Bulk Attachments (MB–GB): Iroh (iroh-net QUIC hole-punching + BLAKE3 blobs)    |
|    (roadmap; Blossom/local blob store today)                                       |
+===================================================================================+
                                         |
+===================================================================================+
| LAYER 1: SILICON IDENTITY ROOT (Hardware Enclave Birth Certificate)               |
|  • Hardware Signing Key : Non-exportable P-256 (secp256r1) in TPM 2.0, Apple      |
|    Secure Enclave, Android StrongBox, WebAuthn Passkey, or Microchip ATECC608B    |
|  • Self-Certifying ID   : did:key:z6Mk... + Offline Factory X.509 Cert Chain      |
+===================================================================================+
```
