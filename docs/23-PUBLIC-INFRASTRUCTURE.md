# How Machine Mail becomes public infrastructure

**Date:** 2026-12-19 · Companion to `13`, `20`, `21`, `22`.

## 1. The gates Machine Mail replaces

| Gate today | Who controls it | Machine Mail's replacement |
|---|---|---|
| Domain registration (ICANN/registrars) | Registrars, ICANN | Self-certifying `did:key` identity; `@<org>.mimp` is local; `.mimp.to` alias optional |
| SMTP relay + IP reputation (SPF/DKIM/DMARC, IP pools) | Cloud providers, blacklist operators | Signed envelopes over relays/mesh; reputation is local (TrustGrid) and portable |
| Mailbox hosting (Gmail/Outlook/AgentMail/SendGrid) | Cloud SaaS, KYC | The device is the mail server; loopback SMTP/IMAP/JMAP/MCP |
| Spam filtering (central blacklists) | Gmail/Microsoft/Cloudflare | Proof-of-work + Cashu postage bonds + UCAN capabilities + local content checks |
| Identity verification (phone/email OTP, KYC) | Platforms | Hardware-attested did:key + attestation VCs + key-transparency log |
| App distribution (stores) | Apple/Google | Optional; the daemon is a package |

## 2. What "public infrastructure" means (the bar)

Public infrastructure is not just open source. It needs:

1. **A stable, documented protocol** - `docs/08` NIP-MIMP plus NIP-44/59, did:key,
   UCAN, Cashu, Marmot; published as an RFC-style draft and registered as NIPs.
2. **A reference implementation** - `postboxd` (this repo), MIT/Apache-2.0, stdlib-only.
3. **Interoperability** - chatmail/Autocrypt for legacy mail, Marmot/MDK for MLS groups,
   Nostr relays, Cashu mints, Blossom/iroh blobs.
4. **Neutral trust infrastructure** - a public key-transparency log with witnesses
   (Sigsum/Tessera style), so no single party can show a split view.
5. **Abuse resistance that does not require surveillance** - the five layers in `docs/20`.
6. **Governance and funding** - open process, independent audit, grant support (OpenSats,
   NLnet, OTF, Spiral, Sovereign Tech Fund later).
7. **Adoption** - real users: self-hosters, robotics fleets, AI agent builders, NGOs.

## 3. The architecture that makes it a rail (combining everything)

```
identity:      hardware did:key (secp256k1 + P-256)  -> attestation VC -> KT Merkle log
interfaces:    127.0.0.1 SMTP :1025 | IMAP :1143 | JMAP :8080 | MCP stdio
envelopes:     NIP-59 sealed rumours + Double Ratchet (pairwise) / Marmot+OpenMLS (groups)
transports:    Nostr relays (real) | BLE mesh / LoRa LXMF / iroh / Blossom (framing + extras)
economics:     NIP-13 PoW + Cashu postage + refundable bonds + optional Lightning HODL
safety:        CaMeL split-plane firewall + UCAN + TrustGrid reputation
```

Every gate is replaced by a verifiable object the receiver holds: the address is a key,
the trust is a log proof, the cost is a postage bond, the safety is a capability.

## 4. Public-infrastructure roadmap (after v0.2.0)

1. Publish the protocol as a draft NIP / IETF-style document; open the repo publicly.
2. Stand up a public key-transparency log (witnessed) and an enrollment CA with a real
   (non-demo) root.
3. Run public relays + a postage mint integration; publish a testnet playbook.
4. Independent security audit (budget in grants).
5. Interop test suite against chatmail, Marmot/MDK, Cashu Nutshell, nostr relays.
6. Governance: maintainer + advisors, public roadmap, RFC process.

## 5. Honest status

Today Machine Mail is a tested research prototype (300+ tests, real MLS sidecar,
real Cashu mint interop) with a credible architecture and no users yet. The remaining
distance to "public infrastructure" is adoption, audit and neutral operations - not a
single missing feature.
