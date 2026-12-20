# Reference verification log — 2026-12-21

The manuscript has 60 numbered references; every reference is cited in the body (checked
by `scripts/build_paper.mjs`). URLs were checked with HTTP GET from Machine A on
2026-12-21 using `check_urls.py`; the raw status list is `urls.json`. A few items were
checked by web search instead (noted below).

## HTTP 200 on 2026-12-21

- [1] W3C CCG did:key Method — https://w3c-ccg.github.io/did-key-spec/ (the older
  `did-method-key/` URL returned 404; the repository `w3c-ccg/did-method-key` redirects to
  `did-key-spec`, so the reference uses the spec URL)
- [2] W3C Verifiable Credentials Data Model 2.0 — https://www.w3.org/TR/vc-data-model/
- [3] UCAN — https://ucan.xyz
- [4] Nostr NIPs repository — https://github.com/nostr-protocol/nips (NIP-44, NIP-59,
  NIP-17, NIP-13 and NIP-98 pages also returned 200)
- [5] RFC 3501 IMAP4rev1 — https://www.rfc-editor.org/rfc/rfc3501
- [6] RFC 5321 SMTP — https://www.rfc-editor.org/rfc/rfc5321
- [7] RFC 5322 Internet Message Format — https://www.rfc-editor.org/rfc/rfc5322
- [8] RFC 2047 — https://www.rfc-editor.org/rfc/rfc2047
- [9] RFC 6154 — https://www.rfc-editor.org/rfc/rfc6154
- [10] RFC 6455 — https://www.rfc-editor.org/rfc/rfc6455
- [11] RFC 8620 JMAP — https://www.rfc-editor.org/rfc/rfc8620
- [12] RFC 8621 JMAP Mail — https://www.rfc-editor.org/rfc/rfc8621
- [13] RFC 9420 MLS — https://www.rfc-editor.org/rfc/rfc9420
- [14] RFC 9162 — https://www.rfc-editor.org/rfc/rfc9162
- [15] RFC 8032 EdDSA — https://www.rfc-editor.org/rfc/rfc8032
- [16] BIP-340 — https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki
- [17] The Double Ratchet Algorithm — https://signal.org/docs/specifications/doubleratchet/
- [18] Hashcash — http://www.hashcash.org/papers/hashcash.pdf
- [20] Cashu NUTs — https://github.com/cashubtc/nuts
- [21] Nutshell — https://github.com/cashubtc/nutshell
- [22] LND — https://github.com/lightningnetwork/lnd
- [23] CaMeL — https://arxiv.org/abs/2503.18813
- [24] Model Context Protocol — https://modelcontextprotocol.io
- [25] AP2 — https://github.com/google-agentic-commerce/AP2
- [26] x402 — https://github.com/x402-foundation/x402
- [27] OpenMLS — https://github.com/openmls/openmls
- [28] Marmot — https://github.com/marmot-protocol/marmot
- [29] MDK — https://github.com/marmot-protocol/mdk
- [30] Proton Mail Bridge — https://github.com/ProtonMail/proton-bridge
- [31] Nostr Mail Bridge — https://github.com/nogringo/nostr-mail-bridge
- [32] chatmail/core, chatmail/relay, Delta Chat — https://github.com/chatmail/core ;
  https://github.com/chatmail/relay ; https://delta.chat
- [33] Stalwart — https://github.com/stalwartlabs/stalwart
- [34] Mailpit, GreenMail — https://github.com/axllent/mailpit ;
  https://github.com/greenmail-mail-test/greenmail
- [35] Open-source Gmail-style webmail project — https://github.com/Mail-0/Zero
- [36] OpenAgentEmail — https://github.com/openagentemail/openagentemail (also checked by
  web search: Apache-2.0; nonce-fenced `UNTRUSTED EXTERNAL EMAIL`; approval records a
  decision only)
- [37] Hosted agent-email service — https://agentmail.to
- [38] mcp-email-server — https://github.com/Wh1isper/mcp-email-server
- [39] K-9 Mail / Thunderbird for Android — https://github.com/thunderbird/thunderbird-android
- [40] Thunderbird — https://www.thunderbird.net
- [41] Bitchat — https://github.com/permissionlesstech/bitchat
- [42] Reticulum, LXMF — https://github.com/markqvist/Reticulum ;
  https://github.com/markqvist/LXMF
- [43] Meshtastic — https://meshtastic.org
- [44] iroh — https://github.com/n0-computer/iroh
- [45] Blossom — https://github.com/hzrd149/blossom
- [46] Briar — https://briarproject.org
- [47] SimpleX — https://github.com/simplex-chat/simplex-chat
- [48] Cwtch — https://cwtch.im
- [49] XMTP — https://github.com/xmtp/libxmtp
- [50] Matrix — https://matrix.org
- [51] libsignal — https://github.com/signalapp/libsignal
- [54] Rythm — https://rythm.xyz (web search also confirmed: cover-charge email filtering
  for Gmail/Outlook, Cashu ecash over Lightning, non-custodial)
- [57] Abundance — https://github.com/Dirgha-AI/abundance-protocol
- [58] Phosphor Icons — https://github.com/phosphor-icons/core
- [59] Tailscale Serve — https://tailscale.com/kb/1242/tailscale-serve
- [60] OpenCode — https://github.com/sst/opencode

## Verified by web search only (not HTTP-fetched)

- [52] Kraut, Morris, Sunder, Telang, Filer, Cronin, *Markets for Attention: Will Postage
  for Email Help?*, ACM CSCW 2002, DOI 10.1145/587107.587108. The DOI resolver returned
  HTTP 403 to the script; the paper, venue and DOI were confirmed via web search. (The
  v0.5 draft attributed this title to Loder, Van Alstyne and Wash; the citation was
  corrected to the actual authors.)
- [53] Loder, Van Alstyne, Wash, *An Economic Response to Unsolicited Communication*,
  The B.E. Journal of Economic Analysis & Policy 6(1), 2006, DOI
  10.2202/1538-0637.1322. Confirmed via web search (EconPapers/IDEAS/De Gruyter).
- [55] Fortune, *Coinbase Buys Bitcoin Startup Earn.com, Hires CEO as Chief Technology
  Officer*, 16 April 2018. Found via web search (ZDNet, Fortune, Coinbase/Medium results
  confirm the April 2018 acquisition); the Fortune URL itself was not fetched.
- [56] BitBounce — https://bitbounce.com. Found in web search results (2017 email paywall
  with a recipient-set crypto fee and known-sender exemption); direct HTTPS fetch from
  this host failed with a network/TLS error, so the site is search-verified only.

## Verified without a URL check

- [19] D. Chaum, *Blind Signatures for Untraceable Payments*, CRYPTO '82, Plenum Press,
  1983, pp. 199-203 — classic paper, no URL cited.
- CentMail is mentioned in the text as a historical charity-stamp service without a
  numbered reference; it is described from the project's Paid Inbox research note
  (`docs/26-PAID-INBOX.md`).
