"""HTTP reachability check for paper reference URLs (no credentials, read-only GET/HEAD)."""
import json
import sys
import urllib.error
import urllib.request

URLS = [
    ("did:key spec", "https://w3c-ccg.github.io/did-method-key/"),
    ("UCAN", "https://ucan.xyz"),
    ("Nostr NIPs", "https://github.com/nostr-protocol/nips"),
    ("RFC 3501 IMAP4rev1", "https://www.rfc-editor.org/rfc/rfc3501"),
    ("RFC 5321 SMTP", "https://www.rfc-editor.org/rfc/rfc5321"),
    ("RFC 5322 IMF", "https://www.rfc-editor.org/rfc/rfc5322"),
    ("RFC 2047", "https://www.rfc-editor.org/rfc/rfc2047"),
    ("RFC 6154 special-use", "https://www.rfc-editor.org/rfc/rfc6154"),
    ("RFC 6455 WebSocket", "https://www.rfc-editor.org/rfc/rfc6455"),
    ("RFC 8620 JMAP core", "https://www.rfc-editor.org/rfc/rfc8620"),
    ("RFC 8621 JMAP mail", "https://www.rfc-editor.org/rfc/rfc8621"),
    ("RFC 9420 MLS", "https://www.rfc-editor.org/rfc/rfc9420"),
    ("RFC 9162 CT v2", "https://www.rfc-editor.org/rfc/rfc9162"),
    ("RFC 8032 Ed25519", "https://www.rfc-editor.org/rfc/rfc8032"),
    ("BIP-340", "https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki"),
    ("CaMeL arXiv", "https://arxiv.org/abs/2503.18813"),
    ("Double Ratchet spec", "https://signal.org/docs/specifications/doubleratchet/"),
    ("Hashcash", "http://www.hashcash.org/papers/hashcash.pdf"),
    ("Cashu NUTs", "https://github.com/cashubtc/nuts"),
    ("MCP spec", "https://modelcontextprotocol.io"),
    ("AP2", "https://github.com/google-agentic-commerce/AP2"),
    ("x402", "https://github.com/x402-foundation/x402"),
    ("OpenMLS", "https://github.com/openmls/openmls"),
    ("Marmot", "https://github.com/marmot-protocol/marmot"),
    ("MDK", "https://github.com/marmot-protocol/mdk"),
    ("Proton Mail Bridge", "https://github.com/ProtonMail/proton-bridge"),
    ("Nostr Mail Bridge", "https://github.com/nogringo/nostr-mail-bridge"),
    ("chatmail core", "https://github.com/chatmail/core"),
    ("chatmail relay", "https://github.com/chatmail/relay"),
    ("Delta Chat", "https://delta.chat"),
    ("Stalwart", "https://github.com/stalwartlabs/stalwart"),
    ("Mailpit", "https://github.com/axllent/mailpit"),
    ("GreenMail", "https://github.com/greenmail-mail-test/greenmail"),
    ("open-source webmail project (ref 35)", "https://github.com/Mail-0/Zero"),
    ("OpenAgentEmail", "https://github.com/openagentemail/openagentemail"),
    ("hosted agent-email service (ref 37)", "https://agentmail.to"),
    ("mcp-email-server", "https://github.com/Wh1isper/mcp-email-server"),
    ("Bitchat", "https://github.com/permissionlesstech/bitchat"),
    ("Reticulum", "https://github.com/markqvist/Reticulum"),
    ("LXMF", "https://github.com/markqvist/LXMF"),
    ("Meshtastic", "https://meshtastic.org"),
    ("iroh", "https://github.com/n0-computer/iroh"),
    ("Blossom", "https://github.com/hzrd149/blossom"),
    ("Briar", "https://briarproject.org"),
    ("SimpleX", "https://github.com/simplex-chat/simplex-chat"),
    ("Cwtch", "https://cwtch.im"),
    ("XMTP", "https://github.com/xmtp/libxmtp"),
    ("Matrix", "https://matrix.org"),
    ("libsignal", "https://github.com/signalapp/libsignal"),
    ("K-9 / Thunderbird Android", "https://github.com/thunderbird/thunderbird-android"),
    ("Thunderbird", "https://www.thunderbird.net"),
    ("LND", "https://github.com/lightningnetwork/lnd"),
    ("NIP-44 vectors", "https://github.com/nostr-protocol/nips/blob/master/44.md"),
    ("NIP-59", "https://github.com/nostr-protocol/nips/blob/master/59.md"),
    ("NIP-17", "https://github.com/nostr-protocol/nips/blob/master/17.md"),
    ("NIP-13", "https://github.com/nostr-protocol/nips/blob/master/13.md"),
    ("NIP-98", "https://github.com/nostr-protocol/nips/blob/master/98.md"),
    ("Abundance", "https://github.com/Dirgha-AI/abundance-protocol"),
    ("Tailscale Serve", "https://tailscale.com/kb/1242/tailscale-serve"),
    ("Nutshell cashu mint", "https://github.com/cashubtc/nutshell"),
    ("Phosphor Icons", "https://github.com/phosphor-icons/core"),
    ("OpenCode", "https://github.com/sst/opencode"),
    ("BIP-39? no", "https://example.invalid/"),
]


def check(url: str):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (research-ref-check)"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, r.geturl()
    except urllib.error.HTTPError as e:
        return e.code, url
    except Exception as e:  # noqa: BLE001
        return f"ERR:{type(e).__name__}", url


if __name__ == "__main__":
    out = []
    for name, url in URLS:
        if "example.invalid" in url:
            continue
        status, final = check(url)
        out.append({"name": name, "url": url, "status": status, "final": final})
        print(f"{status}\t{name}\t{url}", flush=True)
    with open(sys.argv[1], "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
