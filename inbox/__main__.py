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
    args = parser.parse_args()
    if args.cmd in (None, "serve"):
        serve(args.host, args.port, db_path=getattr(args, "db", None),
              imap_port=0 if args.no_mailgw else args.imap_port,
              smtp_port=0 if args.no_mailgw else args.smtp_port)
    elif args.cmd == "mcp":
        from .mcp import serve_stdio

        serve_stdio()
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
