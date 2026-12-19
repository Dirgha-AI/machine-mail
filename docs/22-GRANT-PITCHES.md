# Grant Pitches (2027)

**Date:** 2026-12-19 · Companion to `15-RELEASE-AND-GRANT-PROPOSAL.md`.
Criteria were checked against funder pages on this date; re-verify before submitting.

## Core narrative (one paragraph, reusable)

Every machine - server, robot, phone, AI agent - needs an inbox, yet today an inbox
means renting one: a domain, DNS, KYC, a cloud relay, a per-message fee. Machine Mail
gives a device a self-certifying address derived from its own hardware keys, speaks
the mail interfaces existing software already uses, and carries sealed envelopes over
whatever link exists - internet relays, Bluetooth mesh, LoRa radio - with no
mandatory token and no central gatekeeper. It is a free rail for messages, made safe
by proof-of-work, refundable ecash postage, capabilities and a split-plane agent
firewall rather than by surveillance or blacklists. The work is open source
(MIT OR Apache-2.0), standards-based (NIP-44/59, MLS/Marmot, did:key, UCAN, Cashu),
and has a working tested prototype today.

## Pitch per funder

### OpenSats - Nostr Fund (best fit; January window)
- **Ask:** $25k-100k for 3-12 months.
- **Angle:** bring Nostr to every server and agent through standard mail interfaces;
  NIP-MIMP event kinds, Cashu postage plugins, hardware-bound keys.
- **Evidence:** public repo commits, 300+ tests, NIP-44/NIP-01 conformance.
- **Needs:** two reference letters, one-page proposal, 2-minute video.

### NLnet - Restack (deadline 3 Jan 2027, then odd months)
- **Ask:** EUR 5k-50k first grant.
- **Angle:** core-internet infrastructure for the open internet: sovereign mail for
  machines, decentralised transport, standards-based, no lock-in. European dimension
  must be explicit (EU partner/deployment or public-interest framing).
- **Avoid:** AI-agent framing (Restack excludes most AI projects); lead with the
  SMTP/IMAP/JMAP <-> Nostr bridge and privacy/anti-surveillance properties.

### Spiral (rolling)
- **Ask:** ~$100k for 12 months.
- **Angle:** open-source Bitcoin/Nostr machine payment rails: Cashu postage,
  Lightning HODL escrow (Abundance), hardware-attested identity; also fits their
  open-AI security interest (agent sandboxing, attestation).
- **Needs:** detailed proposal, prototype link, sub-1-minute video.

### HRF Bitcoin Development Fund (rolling)
- **Angle:** censorship-resistant machine mail for people under authoritarian
  regimes; offline mesh during shutdowns; Nostr/ecash focus.
- **Risk:** must name real beneficiaries, not "everyone".

### OTF Internet Freedom Fund (rolling)
- **Angle:** off-grid, censorship-resistant mail over BLE/LoRa during shutdowns,
  metadata-private queue tags, hardware-bound identity.
- **Risk:** OTF funds connectivity only around politically instigated shutdowns and
  rejects generic ICT4D; needs a specific at-risk user group and partners.

### Sovereign Tech Fund (later)
- **Why not now:** explicitly excludes prototypes and recently launched projects;
  needs community, history and named dependents.
- **When:** after public adoption and at least one downstream project.

## Application kit (what each needs)

1. Public repository with LICENSE, README, SECURITY.md, CI (done; repo currently private).
2. One-page proposal from `docs/07` (needs rewriting to the honest claims here).
3. Two reference letters from people who know the code.
4. Two-minute (OpenSats) / under-one-minute (Spiral) video: problem, demo, plan.
5. 90-day progress reports; never bill the same milestone to two funders.

## Honest risks

- Single author: address with a named collaborator/advisor.
- No independent audit: state it and budget for it in the proposal.
- Prototype depth: scope the ask to productionisation milestones that the prototype
  makes credible, not to "invent a new protocol".
- Web3 association can hurt at public-interest funders: keep the token-free core
  separate from any RWA/DEPIN adapter.
