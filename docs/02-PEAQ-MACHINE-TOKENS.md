# peaq Machine Tokens & RWA Economics in MIMP

A decentralized machine email protocol without an economic layer immediately collapses under two threats:
1. **Agentic Compute Exhaustion (Spam):** If reading an email triggers an on-device or edge LLM inference pass, an attacker can bankrupt or overheat a fleet by sending 100,000 spoofed emails.
2. **Authorization Ambiguity:** In a tokenized machine economy—where a single robot or solar array is co-owned by 200 fractional investors (`peaq Machine RWA Framework`), operated by a third-party maintenance crew, and hired by external customers—who has the right to ask the machine for what via email?

**peaq** *can* provide primitives for both problems, but it is an **OPTIONAL adapter**: the token-free core solves them with CPU Hashcash PoW / refundable Cashu postage and offline UCAN capabilities. This document describes the adapter economics; nothing in it is required to run `postboxd`. Primary identity is `did:key` + hardware P-256 (see `docs/01-PROTOCOL-SPEC-MIMP.md` §2).

---

## 1. The Three Token Primitives in the peaq Stack

| Token / Primitive | What It Represents on peaq | Role in Machine Email (MIMP) |
| :--- | :--- | :--- |
| **`$PEAQ` / `USDT` (peaq Pay / Tether WDK)** | Native network gas, staking, and machine-to-machine settlement currency. | **1. Anti-Spam Micro-Postage:** Refundable stake attached to cold emails.<br>**2. Service Settlement:** Attached to RFQ/Order emails to pay the machine for physical work. |
| **Machine NFT (`did:peaq` Twin)** | Unique on-chain non-fungible digital twin bound to the physical machine's `P-256` Secure Element key. | **Root Inbox Ownership:** Defines the canonical `#mimp-inbox` endpoint, revenue vault address, and operator delegation rules. |
| **Machine RWA Tokens (`$mRWA-<UNIT>`)** | Fractional, compliant ownership shares minted via the **peaq Machine RWA Framework** (deposited Machine NFT -> fractional ERC-20/RWA shares). | **Token-Gated Shareholder Inbox Access:** Holding `$mRWA` tokens carries cryptographic rights to email the machine for signed yield reports, telemetry audits, and governance votes. |

---

## 2. Mechanism 1: Slashable Micro-Postage (Zero-Middleman Spam Filter)

Traditional email relies on Google and Microsoft maintaining secret IP blacklists—which makes self-hosted or device-hosted email impossible. MIMP replaces IP reputation with **Proof-of-Postage**:

```
Unknown Sender Device                   Recipient Machine (mimpd Gatekeeper)
        |                                                |
        |  1. Locks 0.001 PEAQ in Postage Escrow         |
        |     (or attaches Cashu/x402 bearer token)      |
        |----------------------------------------------->|
        |  2. Sends NIP-59 Gift-Wrapped Email (kind:1401)|
        |     with ["postage", "<tx_or_token>", "0.001"] |
        |----------------------------------------------->|
        |                                                |-- Verifies P-256 sig & Postage BEFORE LLM
        |                                                |-- Passes to Agentic Triage
        |                                                |
        |   [BRANCH A: Valid RFQ / Legitimate Query]     |
        |<-----------------------------------------------|
        |  3A. Sends Reply (kind:1401) + Refunds Postage |
        |      (or credits postage toward service order) |
        |                                                |
        |   [BRANCH B: Spam / Prompt Injection Attempt]  |
        |                                                |-- SLASHES 0.001 PEAQ into Machine Vault!
        |                                                |-- Drops message; blacklists sender pubkey
```

### Why This Works Economically
- **Legitimate machines pay $0 net cost** for emailing each other because valid conversational handshakes auto-refund or credit the postage toward the transaction.
- **Spammers & prompt-injectors subsidize the target machine's owners:** Every rejected spam email forfeits its `PEAQ` postage directly into the machine's RWA yield vault, paying for the micro-joules of CPU used to verify and drop the packet.

---

## 3. Mechanism 2: Token-Gated Inbox Tiers via Machine RWA Tokens

Under the **peaq Machine RWA Framework**, a physical machine (e.g., a Kanaya AI vertical farm unit, a solar microgrid inverter, or an autonomous delivery rover) is tokenized into fractional RWA shares held by retail or institutional co-owners.

Instead of trusting a centralized company dashboard that can falsify numbers, **co-owners can email the physical machine directly** using MIMP. The machine's `mimpd` gatekeeper checks the sender's on-chain token balance and routes the email into one of four deterministic permission tiers:

| Tier | Cryptographic Credential Required | Allowed Email Intents (`application/mimp+json`) | Postage Required? |
| :--- | :--- | :--- | :--- |
| **Tier 0: Public / Customer** | Any valid Nostr `npub` + `P-256` signature | `service.rfq`, `energy.quote.request`, `capability.ping` | **Yes** (`0.001 PEAQ` refundable) |
| **Tier 1: Fractional RWA Co-Owner** | Wallet signature proving balance $\ge \theta$ of this machine's **`$mRWA` token** | `telemetry.audit.request`, `yield.statement.request`, `governance.vote.cast` | **No** (Exempt via RWA ownership) |
| **Tier 2: Appointed Operator** | Listed in `did:peaq` `#operators` + `P-256` hardware key | `maintenance.window.set`, `parameter.derate`, `diagnostics.deep_dump` | **No** |
| **Tier 3: Root Controller / Safety** | Root `controller` in `did:peaq` (Multi-sig / Hardware Enclave) | `firmware.manifest.stage`, `key.rotate`, `emergency.halt` | **No** |

### Example: Fractional Owner Auditing Their Machine by Email
1. An investor holding `250 $mSOLAR-09` tokens sends an email from their MIMP client to `inverter-09@did:peaq:5GrwvaEF...`:
   - **Subject:** `Audit Request: Q4 2026 kWh Generation & Revenue Split`
   - **Tag:** `["rwa_proof", "0x7A4c...MachineRWA_SOLAR09", "balance:250", "<wallet_sig>"]`
2. The inverter wakes up, unwraps the `NIP-59` envelope, verifies the on-chain `$mSOLAR-09` balance (zero postage needed), reads its local non-volatile energy counters, signs the report with its **on-board P-256 Secure Element**, and replies with a `kind: 1402` hardware-attested statement.
3. The investor receives a cryptographically unforgeable email directly from the silicon they co-own—with zero corporate middleman able to censor or doctor the report.

---

## 4. Mechanism 3: Inbox-to-Vault Revenue Routing & Machine Credit Rating

When a machine completes a commercial job negotiated over email (for example, `drone-04` emailing `inverter-09` to purchase `2.4 kWh` of charge for `0.38 USDT`):

1. **Email Thread as Legal & Cryptographic Contract:**
   - Message 1 (`RFQ`): Drone requests `2.4 kWh` at Pad-B.
   - Message 2 (`QUOTE`): Inverter replies with a binding quote (`0.38 USDT`) + payment escrow address.
   - Message 3 (`ESCROW_LOCKED`): Drone replies with the signed peaq transaction hash locking `0.38 USDT`.
   - Message 4 (`SETTLED_RECEIPT`, `kind: 1402`): After charging completes, the inverter sends a P-256 hardware-signed receipt proving `2.400 kWh` was delivered.
2. **Automatic RWA Yield Split:**
   - The `0.38 USDT` settled via the inbox flows directly into the inverter's **peaq Machine RWA Revenue Distributor Contract**:
     - `75%` streamed to `$mSOLAR-09` token holders.
     - `15%` locked in the machine's autonomous maintenance & battery-replacement treasury wallet.
     - `10%` paid to the local site operator.
3. **Machine Credit Rating (`peaqOS Qualify`):**
   - Because both the quote and the delivery receipt (`kind: 1402`) carry `P-256` hardware signatures and matching thread hashes, the machine's on-chain **Machine Credit Rating** updates automatically—allowing the machine to refinance itself or borrow working capital in Machine DeFi without human underwriters.
