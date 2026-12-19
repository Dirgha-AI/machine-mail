"""CLI entrypoint: `python -m inbox serve [--host 127.0.0.1] [--port 8090]`."""
from __future__ import annotations

import argparse

from .server import serve


def main() -> None:
    parser = argparse.ArgumentParser(prog="inbox", description="Inbox - agent mail console for machines")
    sub = parser.add_subparsers(dest="cmd")
    p_serve = sub.add_parser("serve", help="Run the Inbox web console")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8090)
    p_serve.add_argument("--db", default=None, help="SQLite path for durable state (default: in-memory demo)")
    p_serve.add_argument("--imap-port", type=int, default=1143, help="IMAP4rev1 gateway port (0 disables)")
    p_serve.add_argument("--smtp-port", type=int, default=1025, help="SMTP gateway port (0 disables)")
    p_serve.add_argument("--no-mailgw", action="store_true", help="Disable the IMAP/SMTP gateway")
    sub.add_parser("mcp", help="Run the Inbox MCP server over stdio")
    p_nostr = sub.add_parser("nostr-sync", help="Bridge Inbox threads over Nostr relays (NIP-59 gift wraps)")
    p_nostr.add_argument("--relays", default="wss://relay.primal.net,wss://relay.ditto.pub",
                         help="Comma-separated relay URLs (ws://, wss:// or tcp://)")
    p_nostr.add_argument("--priv-hex", default=None,
                         help="Nostr private key (64 hex chars); alternative: env INBOX_NOSTR_PRIV_HEX")
    p_nostr.add_argument("--once", action="store_true", help="Pull once, print a JSON summary and exit")
    p_nostr.add_argument("--interval", type=float, default=15.0, help="Seconds between pulls when not --once")
    p_nostr.add_argument("--db", default=None, help="SQLite path for durable state (default: in-memory demo)")
    args = parser.parse_args()
    if args.cmd in (None, "serve"):
        serve(args.host, args.port, db_path=getattr(args, "db", None),
              imap_port=0 if args.no_mailgw else args.imap_port,
              smtp_port=0 if args.no_mailgw else args.smtp_port)
    elif args.cmd == "mcp":
        from .mcp import serve_stdio

        serve_stdio()
    elif args.cmd == "nostr-sync":
        from .nostr_sync import nostr_sync_main

        raise SystemExit(nostr_sync_main(args))
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
