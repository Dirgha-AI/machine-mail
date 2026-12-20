"""CLI entrypoint: `python -m inbox serve [--host 127.0.0.1] [--port 8090]`."""
from __future__ import annotations

import argparse
import json
import os
import time

from .server import serve


def _app_password_store(db: str | None):
    from .mailauth import AppPasswordStore
    from .persistence import SqlitePersistence

    return AppPasswordStore(SqlitePersistence(db) if db else None)


def _cmd_app_password(args: argparse.Namespace) -> int:
    store = _app_password_store(getattr(args, "db", None))
    if args.ap_cmd == "create":
        scopes = [s.strip() for s in args.scope.split(",") if s.strip()]
        record, secret = store.create(
            args.user, label=args.label, scopes=scopes, ttl_days=args.ttl_days
        )
        expires = (
            time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(record.expires_at))
            if record.expires_at
            else "never"
        )
        print("App password created (the secret is shown once):")
        print(f"  id:      {record.id}")
        print(f"  user:    {record.username}")
        print(f"  label:   {record.label or '-'}")
        print(f"  scopes:  {', '.join(record.scopes)}")
        print(f"  expires: {expires}")
        print(f"  secret:  {secret}")
        if not getattr(args, "db", None):
            print("  note:    no --db given, so this password is not persisted")
        return 0
    if args.ap_cmd == "list":
        rows = store.list(args.user)
        if args.json:
            print(json.dumps(rows, indent=2))
            return 0
        if not rows:
            print("No app passwords.")
            return 0
        now = time.time()
        for row in rows:
            state = "revoked" if row["revoked_at"] else (
                "expired" if row["expires_at"] and row["expires_at"] <= now else "active"
            )
            print(
                f"{row['id']}  {state:8s}  {row['username']}  "
                f"[{', '.join(row['scopes'])}]  {row['label'] or '-'}"
            )
        return 0
    if args.ap_cmd == "revoke":
        ok = store.revoke(args.id)
        print("revoked" if ok else "not found (or already revoked)")
        return 0 if ok else 1
    return 2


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
    p_serve.add_argument("--tls-cert", default=None, help="PEM certificate for the mail gateway (enables STARTTLS)")
    p_serve.add_argument("--tls-key", default=None, help="PEM private key for the mail gateway")
    p_serve.add_argument("--implicit-tls", action="store_true", help="Use implicit TLS instead of STARTTLS")
    p_serve.add_argument("--allow-cleartext-mailgw", action="store_true",
                         help="DEV ONLY: allow the mail gateway without TLS")
    p_serve.add_argument("--mailgw-dev-login", action="store_true",
                         help="DEV ONLY: mail gateway accepts any non-empty password")
    p_ap = sub.add_parser("app-password", help="Manage per-device mail app passwords")
    ap_sub = p_ap.add_subparsers(dest="ap_cmd")
    p_create = ap_sub.add_parser("create", help="Create an app password (secret shown once)")
    p_create.add_argument("--user", required=True, help="Mailbox address, e.g. laptop@dirgha.mail")
    p_create.add_argument("--label", default="", help="Device label, e.g. 'K-9 on Pixel'")
    p_create.add_argument("--scope", default="imap,smtp", help="Comma-separated scopes (imap,smtp)")
    p_create.add_argument("--ttl-days", type=int, default=None, help="Expiry in days (default: never)")
    p_create.add_argument("--db", default=None, help="SQLite path (must match serve --db)")
    p_list = ap_sub.add_parser("list", help="List app passwords (metadata only)")
    p_list.add_argument("--user", default=None)
    p_list.add_argument("--db", default=None)
    p_list.add_argument("--json", action="store_true")
    p_revoke = ap_sub.add_parser("revoke", help="Revoke an app password by id")
    p_revoke.add_argument("id")
    p_revoke.add_argument("--db", default=None)
    p_k9 = sub.add_parser(
        "k9-setup",
        help="One-command K-9 Mail / Thunderbird setup card for the TLS IMAP/SMTP gateway",
        description=(
            "Prepare a scoped app password, a throwaway self-signed TLS certificate and "
            "bind-probed IMAP/SMTP ports, then print a copy-paste K-9 Mail manual setup card "
            "and the matching `serve` command."
        ),
    )
    p_k9.add_argument("--user", default="phone@dirgha.mail",
                      help="Mailbox identity for the app password (default: phone@dirgha.mail)")
    p_k9.add_argument("--label", default="K-9 Mail (demo)", help="App password label")
    p_k9.add_argument("--host", default="0.0.0.0",
                      help="Gateway bind host (default: 0.0.0.0 so a phone on the LAN can connect)")
    p_k9.add_argument("--advertise-host", default=None,
                      help="Host/IP to print on the card (default: detected LAN IP, or 127.0.0.1 for loopback --host)")
    p_k9.add_argument("--db", default="inbox-k9-demo.db",
                      help="SQLite path shared with `serve --db` (default: inbox-k9-demo.db)")
    p_k9.add_argument("--cert", default="inbox-k9-cert.pem",
                      help="Self-signed certificate PEM (generated if missing)")
    p_k9.add_argument("--key", default="inbox-k9-key.pem",
                      help="Private key PEM (generated if missing)")
    p_k9.add_argument("--imap-port", type=int, default=None,
                      help="Preferred IMAP port; falls back to safe high ports (1143, 11430, 14660) if blocked")
    p_k9.add_argument("--smtp-port", type=int, default=None,
                      help="Preferred SMTP port; falls back to safe high ports (1025, 14670, 15870) if blocked")
    p_k9.add_argument("--starttls", action="store_true",
                      help="Use STARTTLS instead of implicit TLS (default: implicit TLS / IMAPS)")
    p_k9.add_argument("--ttl-days", type=float, default=7.0,
                      help="App password lifetime in days (default: 7)")
    p_k9.add_argument("--rotate", action="store_true",
                      help="Create a fresh app password instead of reusing the saved demo one")
    p_k9.add_argument("--web-port", type=int, default=8090,
                      help="Web console port printed in the serve command (default: 8090)")
    p_k9.add_argument("--self-check", action="store_true",
                      help="Start both TLS gateways briefly and verify TLS + app-password login on each")
    p_mcp = sub.add_parser("mcp", help="Run the Inbox MCP server over stdio")
    p_mcp.add_argument(
        "--api",
        default=None,
        metavar="URL",
        help="Bridge MCP tools to a live `inbox serve` HTTP API, e.g. http://127.0.0.1:8090 "
        "(default: in-memory demo store; env INBOX_API_URL is used when --api is absent)",
    )
    p_mcp.add_argument(
        "--db",
        default=None,
        help="SQLite path for the local store when --api is not set (default: in-memory demo)",
    )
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
              smtp_port=0 if args.no_mailgw else args.smtp_port,
              tls_cert=args.tls_cert, tls_key=args.tls_key,
              implicit_tls=args.implicit_tls,
              allow_cleartext=args.allow_cleartext_mailgw,
              dev_login=args.mailgw_dev_login)
    elif args.cmd == "app-password":
        raise SystemExit(_cmd_app_password(args))
    elif args.cmd == "k9-setup":
        from .k9_setup import run_k9_setup

        raise SystemExit(run_k9_setup(args))
    elif args.cmd == "mcp":
        from .mcp import serve_stdio

        api_url = args.api or os.environ.get("INBOX_API_URL") or None
        serve_stdio(api_url=api_url, db_path=args.db)
    elif args.cmd == "nostr-sync":
        from .nostr_sync import nostr_sync_main

        raise SystemExit(nostr_sync_main(args))
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
