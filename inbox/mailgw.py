"""Minimal IMAP4rev1 + SMTP gateway over the Inbox store (stdlib only).

Lets any standard mail client (Thunderbird, K-9 Mail / Thunderbird for Android,
`imaplib`, `smtplib`) read the Inbox threads and send new messages into the
compose path. This is a LAN/loopback development gateway: LOGIN accepts any
non-empty user/pass, so bind it to 127.0.0.1 or a trusted LAN only (put TLS and
real auth in front for anything wider).
"""
from __future__ import annotations

import email
import email.policy
import socketserver
import threading
from typing import Any

from .store import InboxStore

# ---------------------------------------------------------------------------
# IMAP4rev1 (subset sufficient for imaplib / Thunderbird / K-9)
# ---------------------------------------------------------------------------


def _imap_list(store: InboxStore) -> list[dict[str, Any]]:
    """Messages exposed as INBOX: the latest message of each non-deleted thread."""
    out: list[dict[str, Any]] = []
    for t in store.threads:
        if t.get("deleted"):
            continue
        msgs = t.get("messages") or []
        if not msgs:
            continue
        m = msgs[-1]
        out.append({"thread": t, "msg": m, "starred": bool(t.get("starred"))})
    return out


def _rfc822(entry: dict[str, Any]) -> bytes:
    t, m = entry["thread"], entry["msg"]
    headers = [
        f"From: {m.get('from', 'unknown@acme.mimp')}",
        f"To: operator@acme.mimp",
        f"Subject: {t.get('subject', '')}",
        f"Date: Thu, 01 Jan 2026 00:00:00 +0000",
        f"Message-ID: <{m.get('id', 'msg')}@acme.mimp>",
        "MIME-Version: 1.0",
        "Content-Type: text/plain; charset=utf-8",
    ]
    body = (m.get("human_markdown") or "").replace("\r\n", "\n").replace("\n", "\r\n")
    return ("\r\n".join(headers) + "\r\n\r\n" + body + "\r\n").encode("utf-8")


class _IMAPHandler(socketserver.StreamRequestHandler):
    timeout = 60  # idle/slow clients cannot hold a handler thread forever

    def handle(self) -> None:  # noqa: C901 - protocol loop
        store: InboxStore = self.server.store  # type: ignore[attr-defined]
        self.wfile.write(b"* OK Dirgha Inbox IMAP4rev1 ready\r\n")
        self.wfile.flush()
        authed = False
        selected = False
        try:
            while True:
                raw = self.rfile.readline(65536)
                if not raw:
                    return
                line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                if not line:
                    continue
                parts = line.split(" ", 2)
                tag = parts[0]
                cmd = (parts[1] if len(parts) > 1 else "").upper()
                rest = parts[2] if len(parts) > 2 else ""
                if cmd == "CAPABILITY":
                    self.wfile.write(b"* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\n")
                    self._ok(tag, "CAPABILITY completed")
                elif cmd == "NOOP":
                    self._ok(tag, "NOOP completed")
                elif cmd == "LOGOUT":
                    self.wfile.write(b"* BYE Dirgha Inbox signing off\r\n")
                    self._ok(tag, "LOGOUT completed")
                    return
                elif cmd == "LOGIN":
                    creds = rest.split(" ")
                    if len(creds) >= 2 and creds[0].strip('"') and creds[1].strip('"'):
                        authed = True
                        self._ok(tag, "LOGIN completed")
                    else:
                        self._no(tag, "LOGIN failed: credentials required")
                elif not authed:
                    self._no(tag, "authenticate first")
                elif cmd == "LIST":
                    self.wfile.write(b'* LIST (\\HasNoChildren) "/" "INBOX"\r\n')
                    self._ok(tag, "LIST completed")
                elif cmd in ("SELECT", "EXAMINE"):
                    selected = True
                    entries = _imap_list(store)
                    self.wfile.write(f"* {len(entries)} EXISTS\r\n".encode())
                    self.wfile.write(b"* 0 RECENT\r\n")
                    self.wfile.write(b"* FLAGS (\\Seen \\Answered \\Flagged \\Deleted \\Draft)\r\n")
                    self.wfile.write(b"* OK [UIDVALIDITY 1] UIDs valid\r\n")
                    self.wfile.write(f"* OK [UIDNEXT {len(entries) + 1}] Predicted next UID\r\n".encode())
                    self.wfile_ok = self._ok(tag, f"[READ-WRITE] {cmd} completed")
                elif cmd == "CLOSE":
                    selected = False
                    self._ok(tag, "CLOSE completed")
                elif cmd == "UID":
                    sub, _, args = rest.partition(" ")
                    sub = sub.upper()
                    if sub == "SEARCH":
                        entries = _imap_list(store)
                        ids = " ".join(str(i + 1) for i in range(len(entries)))
                        self.wfile.write(f"* SEARCH {ids}\r\n".encode())
                        self._ok(tag, "UID SEARCH completed")
                    elif sub == "FETCH":
                        self._uid_fetch(tag, rest, store, uid_mode=True)
                    elif sub == "STORE":
                        self._store_flags(tag, rest, store, uid_mode=True)
                    else:
                        self._ok(tag, f"UID {sub} completed")
                elif cmd == "FETCH":
                    self._uid_fetch(tag, rest, store, uid_mode=False)
                elif cmd == "SEARCH":
                    entries = _imap_list(store)
                    ids = " ".join(str(i + 1) for i in range(len(entries)))
                    self.wfile.write(f"* SEARCH {ids}\r\n".encode())
                    self._ok(tag, "SEARCH completed")
                elif cmd == "STORE":
                    self._store_flags(tag, rest, store, uid_mode=False)
                elif cmd == "EXPUNGE":
                    self._ok(tag, "EXPUNGE completed")
                else:
                    self._ok(tag, f"{cmd or 'NOOP'} completed")
        except (BrokenPipeError, ConnectionResetError, OSError):
            return

    # ---- helpers ---------------------------------------------------------
    def _ok(self, tag: str, text: str) -> None:
        self.wfile.write(f"{tag} OK {text}\r\n".encode())
        self.wfile.flush()

    def _no(self, tag: str, text: str) -> None:
        self.wfile.write(f"{tag} NO {text}\r\n".encode())
        self.wfile.flush()

    def _select_indices(self, spec: str, total: int, uid_mode: bool) -> list[int]:
        if spec == "":
            return []
        if spec == "*":
            return list(range(1, total + 1))
        if ":" in spec:
            a, _, b = spec.partition(":")
            start = total if a == "*" else int(a) if a.isdigit() else 1
            end = total if b == "*" else int(b) if b.isdigit() else 1
            lo, hi = sorted((start, end))
            return [i for i in range(max(1, lo), min(total, hi) + 1)]
        return [int(spec)] if spec.isdigit() and 1 <= int(spec) <= total else []

    def _uid_fetch(self, tag: str, rest: str, store: InboxStore, uid_mode: bool) -> None:
        # rest looks like "1:* (UID FLAGS RFC822)" or "1 (BODY[])"
        args = rest.split(" ", 1)
        if len(args) == 1 and not uid_mode:
            # FETCH <seq> <items>
            spec, items = args[0], "(RFC822)"
        elif uid_mode and len(args) >= 2:
            # called from UID FETCH: rest = "<sub> <spec> <items>"
            sub, _, after = rest.partition(" ")
            a2 = after.split(" ", 1)
            spec = a2[0]
            items = a2[1] if len(a2) > 1 else "(RFC822)"
        else:
            spec = args[0]
            items = args[1] if len(args) > 1 else "(RFC822)"
        entries = _imap_list(store)
        total = len(entries)
        items_u = items.upper()
        for i in self._select_indices(spec, total, uid_mode):
            e = entries[i - 1]
            flags = "\\Seen" + (" \\Flagged" if e["starred"] else "")
            body = _rfc822(e)
            if "RFC822" in items_u or "BODY" in items_u:
                head = f"* {i} FETCH (UID {i} FLAGS ({flags}) RFC822 {{{len(body)}}}\r\n".encode()
                self.wfile.write(head + body + b")\r\n")
            else:
                self.wfile.write(f"* {i} FETCH (UID {i} FLAGS ({flags}))\r\n".encode())
        self.wfile.flush()
        self._ok(tag, "UID FETCH completed" if uid_mode else "FETCH completed")

    def _store_flags(self, tag: str, rest: str, store: InboxStore, uid_mode: bool) -> None:
        # "<spec> <+FLAGS|-FLAGS> (\Flagged)" or for UID: "<sub> <spec> <op> (flags)"
        if uid_mode:
            _, _, after = rest.partition(" ")
            spec, _, flags = after.partition(" ")
        else:
            spec, _, flags = rest.partition(" ")
        entries = _imap_list(store)
        for i in self._select_indices(spec, len(entries), uid_mode):
            if "\\Flagged" in flags:
                store.set_star(entries[i - 1]["thread"]["id"], "+FLAGS" in flags.upper() or "-FLAGS" not in flags.upper())
        self.wfile.flush()
        self._ok(tag, "STORE completed")


# ---------------------------------------------------------------------------
# SMTP (submit into Inbox compose)
# ---------------------------------------------------------------------------


class _SMTPHandler(socketserver.StreamRequestHandler):
    timeout = 60  # idle/slow clients cannot hold a handler thread forever

    def handle(self) -> None:
        store: InboxStore = self.server.store  # type: ignore[attr-defined]
        self.wfile.write(b"220 Dirgha Inbox SMTP ready\r\n")
        self.wfile.flush()
        mail_from = ""
        rcpt_to: list[str] = []
        try:
            while True:
                raw = self.rfile.readline(65536)
                if not raw:
                    return
                line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                upper = line.upper()
                if upper.startswith("EHLO") or upper.startswith("HELO"):
                    self.wfile.write(b"250-dirgha-inbox\r\n250-SIZE 10485760\r\n250 OK\r\n")
                    self.wfile.flush()
                elif upper.startswith("MAIL FROM:"):
                    mail_from = line.split(":", 1)[1].strip().strip("<>")
                    rcpt_to = []
                    self.wfile.write(b"250 OK\r\n")
                    self.wfile.flush()
                elif upper.startswith("RCPT TO:"):
                    rcpt_to.append(line.split(":", 1)[1].strip().strip("<>"))
                    self.wfile.write(b"250 OK\r\n")
                    self.wfile.flush()
                elif upper == "DATA":
                    self.wfile.write(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                    self.wfile.flush()
                    data_lines: list[bytes] = []
                    while True:
                        dl = self.rfile.readline(65536)
                        if not dl:
                            return
                        if dl in (b".\r\n", b".\n"):
                            break
                        if dl.startswith(b".."):
                            dl = dl[1:]
                        data_lines.append(dl)
                    raw_msg = b"".join(data_lines)
                    try:
                        parsed = email.message_from_bytes(raw_msg, policy=email.policy.default)
                        subject = str(parsed.get("Subject", "(no subject)"))
                        to_addr = rcpt_to[0] if rcpt_to else "operator@acme.mimp"
                        body = parsed.get_body(preferencelist=("plain",)) if hasattr(parsed, "get_body") else None
                        text = body.get_content() if body is not None else str(parsed.get_payload())
                        store.compose(mail_from or "operator@acme.mimp", to_addr, subject, text or "")
                        self.wfile.write(b"250 2.0.0 OK queued in Inbox\r\n")
                    except Exception as exc:  # noqa: BLE001
                        self.wfile.write(f"554 rejected: {exc}\r\n".encode())
                    self.wfile.flush()
                elif upper == "RSET":
                    mail_from, rcpt_to = "", []
                    self.wfile.write(b"250 OK\r\n")
                    self.wfile.flush()
                elif upper == "NOOP":
                    self.wfile.write(b"250 OK\r\n")
                    self.wfile.flush()
                elif upper == "QUIT":
                    self.wfile.write(b"221 Bye\r\n")
                    self.wfile.flush()
                    return
                else:
                    self.wfile.write(b"250 OK\r\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            return


class _TCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class IMAPGateway:
    def __init__(self, store: InboxStore, host: str = "127.0.0.1", port: int = 1143) -> None:
        self._server = _TCPServer((host, port), _IMAPHandler)
        self._server.store = store  # type: ignore[attr-defined]
        self.host, self.port = self._server.server_address
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def start(self) -> tuple[str, int]:
        self._thread.start()
        return self.host, self.port

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()


class SMTPGateway:
    def __init__(self, store: InboxStore, host: str = "127.0.0.1", port: int = 1025) -> None:
        self._server = _TCPServer((host, port), _SMTPHandler)
        self._server.store = store  # type: ignore[attr-defined]
        self.host, self.port = self._server.server_address
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def start(self) -> tuple[str, int]:
        self._thread.start()
        return self.host, self.port

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
