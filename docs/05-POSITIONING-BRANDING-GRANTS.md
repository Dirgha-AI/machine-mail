# Positioning, Branding & Grant/Fellowship Playbook
### Project Name Proposal: **Postboxd (`mimp` / `@.mimp`)** — *"An Inbox in Every Chip. Zero Mail Servers."*

> **Implementation status (2026-12-19):** In `postboxd/` today, BLE/LoRa are Python framing models (no radio drivers), `iroh://` points at a local content-addressed store, only Windows CNG is a live hardware enclave, and group epochs use `GroupEpochRatchet` (HKDF/SHA-256), not RFC 9420 MLS. The rest of this document is positioning, grant scope or roadmap. See `docs/13-LANDSCAPE-AUDIT.md` and `docs/14-SWOT-AND-EXPLAINER.md`.

---

## 1. The Positioning Brain (Dunford Canvas -> Raskin Narrative -> Graham Test)

### 1.1 Paul Graham One-Line Clarity Test
> **Postboxd (`mimp`) is a 4 MB local daemon that turns any phone, laptop, server, or robot's built-in hardware security chip into a ready-to-use email inbox—with zero mail servers, zero DNS setup, and zero cloud middlemen.**

### 1.2 Naming & Brand Architecture
Why "Web3 Email" and "Crypto Mail" fail with serious systems engineers and grant committees: they sound like speculative token projects. Hardware and infrastructure companies name the physical mechanism:

| Brand Element | Choice | Why It Works |
| :--- | :--- | :--- |
| **Protocol Name** | **MIMP** (*Machine Identity Mail Protocol*) | Sounds like `SMTP`, `IMAP`, `JMAP`, `SNMP`. Clean IETF-style acronym. |
| **Daemon / Binary** | **`postboxd`** (CLI: `postbox`) | Sits alongside `sshd`, `systemd`, `tailscaled`, `containerd`. Engineers immediately know what it is: a background system daemon. |
| **Product Epithet** | **Hardware-Rooted Peer-to-Peer Mail** | Four words, zero buzzwords, states the exact mechanism. |
| **Tagline** | **Every device wakes up with an inbox. No domain. No provider. No middleman.** | States the capability and what it eliminates. |

### 1.3 April Dunford 5-Component Positioning Canvas

| Component | Definition for `postboxd` / MIMP |
| :--- | :--- |
| **1. Competitive Alternatives** | What engineers actually use today:<br>• **For servers/CI/IoT:** AWS SES, SendGrid, Postmark, Mailgun, or brittle webhook tunnels (ngrok/Cloudflare) + Slack/Telegram bot tokens.<br>• **For humans/teams:** Google Workspace, Proton Mail Bridge, self-hosted Postfix/Dovecot/Stalwart.<br>• **For P2P/mesh:** Raw Nostr DMs, Reticulum/LXMF scripts, or custom MQTT brokers. |
| **2. Unique Attributes** | 1. **Zero-Signup Silicon Birth:** Derives address on first boot from OS hardware enclave (`TPM 2.0`, `Apple Secure Enclave`, `Android Keystore`, `ATECC608B`; only Windows CNG is live in this prototype).<br>2. **Local Loopback Bridge (`127.0.0.1`):** Speaks standard `SMTP (1025)`, `IMAP (1143)`, `JMAP (8080)`, and `MCP (stdio)` locally so *every existing mail client, cron job, and AI agent works unmodified*.<br>3. **Dual-Transport Store-and-Forward:** Nostr/LXMF relays hold small ratcheted envelopes when devices sleep; `Iroh` QUIC streams bulk attachments directly P2P *(roadmap)*.<br>4. **Serverless Multi-Machine Teams:** Cryptographic org trees (`UCAN` + an epoch-key group ratchet; RFC 9420 MLS is roadmap) with Broadcast, Anycast Work-Queue, and Quorum inboxes. |
| **3. Value (Mechanism -> Result)** | • **0 minutes spent on DNS/MX/SPF/DKIM/KYC:** `apt install postboxd` gives a Linux server or robot a working inbox in `1.2 seconds`.<br>• **0 cloud bill or rate-limit lockouts:** Cron jobs, Prometheus alerts, and field robots email your phone directly over P2P relays.<br>• **0 prompt-injection or spam takeovers:** Unknown senders must attach a `16-bit Hashcash PoW Stamp`; capabilities require offline `UCAN` signatures. |
| **4. Best-Fit Early Adopters (ICP)** | 1. **Self-hosters, homelab & DevOps engineers** tired of paying SendGrid/SES just so their servers, NAS, and Proxmox nodes can email alerts.<br>2. **Robotics, drone, solar, and edge-AI builders** deploying fleets behind CGNAT/LTE/LoRa that need asynchronous command/telemetry threads.<br>3. **Local AI Agent developers** (OpenCode, Claude Code, local Ollama agents) who need a dedicated, sandboxed email address per agent without Google blocking automated signups. |
| **5. Market Category** | **Zero-Infrastructure Device & Agent Mail** (Positioned as **"Tailscale for Email"**: Tailscale killed corporate VPN gateways by giving every device a WireGuard identity; `postboxd` kills corporate mail gateways by giving every device a cryptographic postbox). |

### 1.4 Official Terminology Lexicon ("Say This, Not That")

| System Layer | Avoid Saying (Alienates Systems Engineers) | Official Term to Use (High-Trust Systems Language) | Underlying Wire Standard |
| :--- | :--- | :--- | :--- |
| **Overall Category** | "Web3 Email", "DePIN Messaging", "Crypto Inbox" | **Zero-Middleman Silicon-Rooted Mail** / **"Tailscale for Email"** | `SMTP` (`:1025`), `IMAP4rev1` (`:1143`), `JMAP` (`:8080`), `MCP` over `NIP-59` |
| **Device Identity** | "Wallet Address", "Seed Phrase Account" | **Silicon Birth Identity** / **Hardware-Bound Postbox** | Non-exportable `NIST P-256` (`TPM 2.0` / `StrongBox` / `Windows CNG`) + `BIP-340 secp256k1` + `did:key` |
| **Message Privacy** | "Nostr Gift Wrap Event Kind 1059" | **Zero-Metadata Sealed Envelope** | 3-Layer `NIP-59` (`1401` $\to$ `13` $\to$ `1059`) + `NIP-44` v2 `HKDF-SHA256` |
| **AI & Agent Safety** | "LLM Guardrail Prompt" | **Split-Plane Agentic Firewall (`CaMeL`)**: *Quarantined Prose Plane* + *Typed Intent Plane* | Deterministic Control/Data separation + offline `UCAN` capability verification |
| **Anti-Spam Gate** | "Paywall", "Gas Fee", "Token Gate" | **Refundable Ecash Postage** & **CPU Proof-of-Work Stamp** | `NIP-60` Cashu (`NUT-00`/`NUT-07`) + `NIP-13` 16-bit Hashcash PoW |
| **M2M Task Settlement** | "peaq Blockchain Smart Contract", "Altcoin Bounty" | **Abundance Lightning Escrow (`70 / 20 / 10` Sats Settlement)** | `@dirgha/abundance-protocol` Bitcoin Lightning HODL Invoice + `kind: 1402` Hardware Execution Receipt |
| **Team Routing** | "DAO Multi-Sig", "Smart Contract Queue" | **Serverless Org Mesh (`@org.mimp`)**: *Team Broadcast*, *Anycast Work Queue*, *Hardware Quorum Gate* | Group epoch-key ratchet (`GroupEpochRatchet`; not RFC 9420 MLS) + deterministic `SHA-256` Anycast claim lock + 2-of-2 `P-256` co-sign |
| **Attachments** | "IPFS Pinning", "Web3 Storage" | **Content-Addressed Encrypted Blobs** | 256-bit AEAD + `BLAKE3` hash over `NIP-59` `blob_payload` & Blossom HTTP (`BUD-01`) |

---

## 2. How This Stands Out ("Tailscale for Email, Built on Silicon")

Most decentralized messaging projects fail adoption for three reasons:
1. They force humans to abandon existing tools (Thunderbird, Apple Mail, Python `smtplib`, Linux `mailx`) and install a weird custom chat app.
2. They only work for 1-on-1 human chat, ignoring **servers, containers, robots, and multi-device organizations**.
3. They attach a speculative crypto token to basic messaging, alienating open-source developers and enterprise security teams.

**How `postboxd` breaks out of that trap:**

| The Trap | What Everyone Else Does | What `postboxd` Does Instead |
| :--- | :--- | :--- |
| **Adoption Friction** | "Rewrite your app to use our custom Web3 SDK." | **Loopback Drop-In:** Speaks `SMTP/IMAP/JMAP` on `127.0.0.1` and `MCP` on `stdio`. `echo "Disk 92% full" \| mail -s "Alert" salik@phone.dirgha.mail` works out of the box. |
| **Identity Root** | Seed phrases written on paper or stored in plaintext `~/.config`. | **Hardware Enclave Binding:** Private key lives inside your laptop's TPM, iPhone's Secure Enclave, Android Keystore, or robot's ATECC608B. Cannot be copied off the device. |
| **Team & Fleet Scale** | Single-user chat accounts; no concept of an organization or server fleet. | **Cryptographic Org Trees (`@dirgha.mail`):** Group broadcast (`ops@dirgha.mail`), Anycast job queues (`cnc-pool@dirgha.mail`), and 1-click device revocation via epoch-key rotation (RFC 9420 MLS is roadmap). |
| **Economic Cleanliness** | Forces users to buy a volatile token to send a message. | **100% Token-Free Core:** Anti-spam uses CPU Hashcash stamps (`NIP-13`/`LXMF`) and `UCAN` capability certificates. Optional RWA/escrow plugins sit completely outside the core repo. |

---

## 3. Grant & Fellowship Eligibility Strategy (2026–2027)

### Critical Rule for Grant Eligibility
> **To win non-dilutive funding from NLnet (EU NGI0), OpenSats, Sovereign Tech Agency, and OTF, the core protocol and daemon MUST be 100% free and open-source (`MIT` or `Apache-2.0` / `AGPLv3`), with ZERO mandatory blockchain token, ZERO ICO/pre-mine, and ZERO centralized SaaS lock-in.**
> Keep the `peaq` RWA token integration in a separate, optional adapter repository (`mimp-plugin-peaq-rwa`) so the core project (`postboxd` / `libmimp`) is a pure public-interest internet commons project.

### Target Grant & Fellowship Programs

| Funder / Program | Award Size | Why `postboxd` (MIMP) Fits Their Exact Mandate | Recommended Proposal Angle |
| :--- | :--- | :--- | :--- |
| **1. NLnet Foundation (NGI Zero Core / Open Technology Projects)**<br>*(Bi-monthly deadlines: Feb 1, Apr 1, Jun 1, Aug 1, Oct 1, Dec 1)* | **€5,000 – €50,000** *(scalable follow-ons)* | Funds open internet standards, end-to-end encrypted communication, P2P routing, and hardware-rooted privacy. Has previously funded Delta Chat (`chatmail`), Reticulum, Stalwart, Iroh-adjacent tools, and OpenPGP in Rust. | **"Postboxd: Hardware-Bound Loopback JMAP/SMTP Bridge over an epoch-key group ratchet, Nostr & Iroh"** (RFC 9420 MLS via OpenMLS is an interop roadmap item) — Emphasize replacing centralized US cloud mail relays (SES/SendGrid/Gmail) for European devices, servers, and IoT fleets. |
| **2. OpenSats (General Grant / Nostr & Freedom Tech Wave)**<br>*(Rolling applications)* | **$25,000 – $100,000+** *(paid in BTC/fiat)* | Explicitly funds Nostr protocol extensions (`NIP-17`, `NIP-44`, `NIP-59`, `Marmot MLS`, `NIP-90` DVMs) and censorship-resistant infrastructure. | **"MIMP & Postboxd: Standardizing Nostr + Marmot MLS as a Drop-In SMTP/IMAP/MCP Replacement for Servers, Agents, and Hardware"** — Highlight bringing millions of Linux servers and AI agents onto Nostr relays. |
| **3. Sovereign Tech Agency (STA Fellowship / Sovereign Tech Fund — Germany/EU)** | **€50,000 – €300,000+** | Funds critical open-source digital infrastructure, cryptographic plumbing, and resilient machine-to-machine communication stacks. | Focus on **Serverless Fleet & Infrastructure Alerting / Control** without foreign cloud middlemen, built on W3C `did:key` / UCAN and an epoch-key group ratchet (RFC 9420 MLS via OpenMLS is roadmap). |
| **4. Open Technology Fund (OTF — Internet Freedom Fund / Information Controls Fellowship)** | **$50,000 – $200,000** | Funds censorship-resistant, metadata-private communication that survives internet shutdowns via local mesh/LoRa fallback. | Highlight the **Hybrid Nostr WAN + Reticulum/LXMF LoRa/LAN Mesh + SimpleX/Marmot Rotating Blinded Queue** architecture that keeps hospitals, microgrids, and journalists connected during blackouts. |
| **5. Protocol Labs / Filecoin Foundation Dev Grants & n0 (Iroh Ecosystem)** | **$10,000 – $50,000** | Funds real-world protocols built on **UCAN**, **`libp2p`**, and **`Iroh` (`iroh-blobs` / `iroh-net`)**. | **"Universal SMTP/JMAP-to-Iroh Attachment & UCAN Capability Bridge"** — Turning `Iroh` and `UCAN` into the default attachment and authorization layer for email and AI agents. |
| **6. Mozilla Builders / Linux Foundation AI & Data Fellowships** | **$15,000 – $100,000** | Focused on local, safe, open-source agentic infrastructure and defeating prompt injection in autonomous systems. | **"CaMeL-Enforced Agentic Postbox (`postboxd-mcp`)"** — The first email protocol with deterministic UCAN capability gating and Control/Data plane separation for AI agents. |

### 4-Milestone Grant Budget Template (€45,000 NLnet / OpenSats Structure)
1. **Milestone 1 (€10,000 — Core Wire & Ratchet Engine):** Spec + reference library implementing `did:key`, Hardware `P-256` enclave signing (TPM/Secure Enclave/ATECC608B; Windows CNG live today), the epoch-key group ratchet (`GroupEpochRatchet`; RFC 9420 MLS via OpenMLS is roadmap), and 16-bit Hashcash PoW stamps.
2. **Milestone 2 (€12,000 — Universal Loopback Bridge):** `127.0.0.1` SMTP/IMAP/JMAP + MCP server daemon (`postboxd`) tested against Thunderbird, Apple Mail, K-9 Mail, `msmtp`, and OpenCode/Claude MCP.
3. **Milestone 3 (€13,000 — Multi-Machine Orgs & Iroh Attachments):** Cryptographic org directory (`@org.mimp`), UCAN delegation trees, team epoch groups (Broadcast, Anycast work queue, Quorum sign-off), and `Iroh` BLAKE3 large-attachment streaming *(roadmap)*.
4. **Milestone 4 (€10,000 — External Security Audit & Packaging):** Independent cryptographic review, reproducible static binaries for Linux/Windows/macOS/ARM64, Android/iOS background service wrapper, and `.deb`/`.rpm`/Docker/Homebrew packages.
