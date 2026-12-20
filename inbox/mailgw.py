"""IMAP4rev1 + SMTP gateway over the Inbox store (stdlib only).

Lets standard mail clients (Thunderbird, K-9 Mail / Thunderbird for Android,
`imaplib`, `smtplib`) read Inbox threads and submit new messages.

Security model
--------------
* **TLS before credentials.** Credentials are only accepted on a TLS
  connection (STARTTLS, the default, or implicit TLS). A cleartext gateway
  must be opted into explicitly (``allow_cleartext=True``) and is meant for
  loopback development only.
* **App passwords.** Authentication goes through ``inbox.mailauth``:
  per-device secrets stored as salted PBKDF2 hashes, scoped to ``imap`` /
  ``smtp``, optionally expiring and revocable, with failure lockout.
* **SASL over TLS only.** ``AUTH=PLAIN`` / ``AUTH=LOGIN`` (IMAP) and
  ``AUTH PLAIN`` / ``AUTH LOGIN`` (SMTP) are advertised and accepted only
  once the connection is protected.

The TLS context and the authenticator are injectable, so deployments can
supply their own certificate material or credential backend without changing
the gateway.
"""
from __future__ import annotations

import base64
import email
import email.policy
import socketserver
import ssl
import threading
from dataclasses import dataclass
from typing import Any, Callable, Protocol

from .store import InboxStore

MAX_MESSAGE_BYTES = 10 * 1024 * 1024
MAX_LITERAL_BYTES = 8 * 1024 * 1024


class Authenticator(Protocol):
    def authenticate(self, username: str, secret: str, scope: str) -> bool: ...


@dataclass(frozen=True)
class TLSConfig:
    """Certificate + TLS mode for the mail gateway.

    ``mode`` is ``starttls`` (default), ``implicit`` or ``none``. A mode other
    than ``none`` needs certificate material unless an ``SSLContext`` is
    injected into the gateway.
    """

    mode: str = "starttls"
    certfile: str | None = None
    keyfile: str | None = None
    min_version: ssl.TLSVersion = ssl.TLSVersion.TLSv1_2

    def validate(self, *, allow_cleartext: bool = False, context_injected: bool = False) -> "TLSConfig":
        if self.mode not in ("starttls", "implicit", "none"):
            raise ValueError(f"unknown TLS mode {self.mode!r} (starttls|implicit|none)")
        if self.mode == "none":
            if not allow_cleartext:
                raise ValueError(
                    "mail gateway refuses cleartext credentials; "
                    "pass allow_cleartext=True only for a loopback dev gateway"
                )
            return self
        if not context_injected and not (self.certfile and self.keyfile):
            raise ValueError(f"TLS mode {self.mode!r} requires certfile and keyfile")
        return self

    @property
    def enabled(self) -> bool:
        return self.mode in ("starttls", "implicit")

    def context(self) -> ssl.SSLContext | None:
        if not self.enabled:
            return None
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = self.min_version
        ctx.load_cert_chain(self.certfile, self.keyfile)
        return ctx


# ---------------------------------------------------------------------------
# Shared handler plumbing: implicit TLS + STARTTLS upgrade
# ---------------------------------------------------------------------------


class _MailHandler(socketserver.StreamRequestHandler):
    timeout = 60  # idle/slow clients cannot hold a handler thread forever
    tls_established = False

    def setup(self) -> None:
        ctx = getattr(self.server, "tls_context", None)
        if getattr(self.server, "tls_mode", "none") == "implicit" and ctx is not None:
            self.request = ctx.wrap_socket(self.request, server_side=True)
        super().setup()
        self.tls_established = bool(
            getattr(self.server, "tls_mode", "none") == "implicit" and ctx is not None
        )

    def finish(self) -> None:
        # After a STARTTLS upgrade the server's handle refers to the original
        # (detached) socket, so close the live socket here or the TLS fd leaks.
        try:
            super().finish()
        finally:
            try:
                self.request.close()
            except OSError:
                pass

    # ---- policy helpers --------------------------------------------------
    def _auth_available(self) -> bool:
        if getattr(self.server, "authenticator", None) is None:
            return False
        return self.tls_established or bool(getattr(self.server, "allow_cleartext", False))

    def _start_tls(self) -> bool:
        """Upgrade the live connection (STARTTLS). Returns False on failure."""
        ctx = getattr(self.server, "tls_context", None)
        if ctx is None or self.tls_established:
            return False
        try:
            self.wfile.flush()
            self.request = ctx.wrap_socket(self.request, server_side=True)
            self.connection = self.request
            self.rfile = self.request.makefile("rb", self.rbufsize)
            self.wfile = self.request.makefile("wb", self.wbufsize)
        except (ssl.SSLError, OSError):
            return False
        self.tls_established = True
        return True

    def _authenticate(self, username: str, secret: str, scope: str) -> str:
        """Return ``ok``, ``bad`` or ``locked`` (checked before the hash cost)."""
        auth = getattr(self.server, "authenticator", None)
        if auth is None:
            return "bad"
        locked_for = getattr(auth, "locked_for", None)
        if locked_for is not None and locked_for(scope, username) > 0:
            return "locked"
        return "ok" if auth.authenticate(username, secret, scope) else "bad"


def _split_args(text: str) -> list[str]:
    """Split an IMAP argument string, honouring double quotes and escapes."""
    out: list[str] = []
    cur: list[str] = []
    quoted = False
    i = 0
    while i < len(text):
        ch = text[i]
        if quoted:
            if ch == "\\" and i + 1 < len(text):
                i += 1
                cur.append(text[i])
            elif ch == '"':
                quoted = False
            else:
                cur.append(ch)
        elif ch == '"':
            quoted = True
        elif ch == " ":
            if cur:
                out.append("".join(cur))
                cur = []
        else:
            cur.append(ch)
        i += 1
    if cur:
        out.append("".join(cur))
    return out


def _b64decode(text: str) -> bytes | None:
    try:
        return base64.b64decode(text.strip(), validate=True)
    except Exception:  # noqa: BLE001 - any malformed response is a client error
        return None


def _parse_plain(payload: bytes) -> tuple[str, str] | None:
    parts = payload.split(b"\x00")
    if len(parts) == 2:
        user, secret = parts
    elif len(parts) == 3:
        _authzid, user, secret = parts
    else:
        return None
    try:
        return user.decode("utf-8"), secret.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _message_parts(raw: bytes) -> tuple[str, str, str, str]:
    """Parse a RFC 5322 message into (from, to, subject, plain text)."""
    parsed = email.message_from_bytes(raw, policy=email.policy.default)
    sender = str(parsed.get("From", "")) or "operator@acme.mimp"
    to_addr = str(parsed.get("To", "")) or "operator@acme.mimp"
    subject = str(parsed.get("Subject", "(no subject)"))
    body = parsed.get_body(preferencelist=("plain",)) if hasattr(parsed, "get_body") else None
    text = body.get_content() if body is not None else str(parsed.get_payload())
    return sender, to_addr, subject, text or ""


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


class _IMAPHandler(_MailHandler):
    def handle(self) -> None:  # noqa: C901 - protocol loop
        store: InboxStore = self.server.store  # type: ignore[attr-defined]
        self.wfile.write(b"* OK Dirgha Inbox IMAP4rev1 ready\r\n")
        self.wfile.flush()
        authed = False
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
                    self._capability(tag)
                elif cmd == "NOOP":
                    self._ok(tag, "NOOP completed")
                elif cmd == "LOGOUT":
                    self.wfile.write(b"* BYE Dirgha Inbox signing off\r\n")
                    self._ok(tag, "LOGOUT completed")
                    return
                elif cmd == "STARTTLS":
                    if self.tls_established:
                        self._no(tag, "STARTTLS already active")
                    elif getattr(self.server, "tls_context", None) is None:
                        self._no(tag, "STARTTLS not available")
                    else:
                        self.wfile.write(f"{tag} OK Begin TLS negotiation now\r\n".encode())
                        self.wfile.flush()
                        if not self._start_tls():
                            return
                        authed = False
                elif cmd == "LOGIN":
                    if authed:
                        self._ok(tag, "LOGIN completed")
                        continue
                    creds = _split_args(rest)
                    if len(creds) < 2:
                        self._no(tag, "LOGIN failed: credentials required")
                    elif not self._auth_available():
                        if getattr(self.server, "authenticator", None) is None:
                            self._no(tag, "authentication not configured")
                        else:
                            self._no(tag, "[PRIVACYREQUIRED] LOGIN requires TLS")
                    else:
                        result = self._authenticate(creds[0], creds[1], "imap")
                        if result == "ok":
                            authed = True
                            self._ok(tag, "LOGIN completed")
                        elif result == "locked":
                            self._no(tag, "[UNAVAILABLE] too many failed attempts; try later")
                        else:
                            self._no(tag, "[AUTHENTICATIONFAILED] invalid credentials")
                elif cmd == "AUTHENTICATE":
                    if authed:
                        self._ok(tag, "AUTHENTICATE completed")
                        continue
                    if not self._auth_available():
                        if getattr(self.server, "authenticator", None) is None:
                            self._no(tag, "authentication not configured")
                        else:
                            self._no(tag, "[PRIVACYREQUIRED] AUTHENTICATE requires TLS")
                    else:
                        result = self._imap_authenticate(rest)
                        if result == "ok":
                            authed = True
                            self._ok(tag, "AUTHENTICATE completed")
                        elif result == "cancel":
                            self._bad(tag, "AUTHENTICATE cancelled")
                        elif result == "locked":
                            self._no(tag, "[UNAVAILABLE] too many failed attempts; try later")
                        elif result == "bad":
                            self._no(tag, "[AUTHENTICATIONFAILED] invalid credentials")
                        else:
                            self._bad(tag, "malformed AUTHENTICATE response")
                elif not authed:
                    self._no(tag, "authenticate first")
                elif cmd == "IDLE":
                    self.wfile.write(b"+ idling\r\n")
                    self.wfile.flush()
                    idle_line = self.rfile.readline(65536)
                    if idle_line.strip().upper() == b"DONE":
                        self._ok(tag, "IDLE terminated")
                    else:
                        self._bad(tag, "expected DONE")
                elif cmd == "APPEND":
                    self._append(tag, rest, store)
                elif cmd == "LIST":
                    self.wfile.write(b'* LIST (\\HasNoChildren) "/" "INBOX"\r\n')
                    self._ok(tag, "LIST completed")
                elif cmd in ("SELECT", "EXAMINE"):
                    entries = _imap_list(store)
                    self.wfile.write(f"* {len(entries)} EXISTS\r\n".encode())
                    self.wfile.write(b"* 0 RECENT\r\n")
                    self.wfile.write(b"* FLAGS (\\Seen \\Answered \\Flagged \\Deleted \\Draft)\r\n")
                    self.wfile.write(b"* OK [UIDVALIDITY 1] UIDs valid\r\n")
                    self.wfile.write(f"* OK [UIDNEXT {len(entries) + 1}] Predicted next UID\r\n".encode())
                    self._ok(tag, f"[READ-WRITE] {cmd} completed")
                elif cmd == "CLOSE":
                    self._ok(tag, "CLOSE completed")
                elif cmd == "UID":
                    sub, _, _args = rest.partition(" ")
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
    def _capability(self, tag: str) -> None:
        caps = ["IMAP4rev1"]
        if self._auth_available():
            caps += ["AUTH=PLAIN", "AUTH=LOGIN"]
        elif getattr(self.server, "tls_context", None) is not None:
            caps += ["STARTTLS", "LOGINDISABLED"]
        self.wfile.write(f"* CAPABILITY {' '.join(caps)}\r\n".encode())
        self._ok(tag, "CAPABILITY completed")

    def _read_continuation(self) -> str | None:
        """Read a client continuation line; ``None`` means the client cancelled."""
        line = self.rfile.readline(65536)
        if not line:
            return None
        text = line.decode("utf-8", errors="replace").rstrip("\r\n")
        return None if text.strip() == "*" else text

    def _imap_authenticate(self, rest: str) -> str:
        """Run SASL PLAIN/LOGIN; returns ok|bad|locked|cancel|malformed."""
        parts = rest.split(" ", 1)
        mech = parts[0].upper() if parts else ""
        initial = parts[1].strip() if len(parts) > 1 else ""
        if mech == "PLAIN":
            if not initial:
                self.wfile.write(b"+ \r\n")
                self.wfile.flush()
                initial = self._read_continuation()
                if initial is None:
                    return "cancel"
            payload = _b64decode(initial)
            parsed = _parse_plain(payload) if payload is not None else None
            if parsed is None:
                return "malformed"
            return self._authenticate(parsed[0], parsed[1], "imap")
        if mech == "LOGIN":
            user_b64 = initial or None
            if user_b64 is None:
                self.wfile.write(b"+ VXNlcm5hbWU6\r\n")
                self.wfile.flush()
                user_b64 = self._read_continuation()
                if user_b64 is None:
                    return "cancel"
            self.wfile.write(b"+ UGFzc3dvcmQ6\r\n")
            self.wfile.flush()
            secret_b64 = self._read_continuation()
            if secret_b64 is None:
                return "cancel"
            user_raw, secret_raw = _b64decode(user_b64), _b64decode(secret_b64)
            if user_raw is None or secret_raw is None:
                return "malformed"
            try:
                return self._authenticate(
                    user_raw.decode("utf-8"), secret_raw.decode("utf-8"), "imap"
                )
            except UnicodeDecodeError:
                return "malformed"
        return "malformed"

    def _append(self, tag: str, rest: str, store: InboxStore) -> None:
        size_txt, brace, tail = rest.rpartition("{")
        if not brace or not tail.endswith("}") or not size_txt:
            self._bad(tag, "APPEND expects a message literal")
            return
        try:
            size = int(tail[:-1])
        except ValueError:
            self._bad(tag, "APPEND literal size is not a number")
            return
        if size < 0 or size > MAX_LITERAL_BYTES:
            self._no(tag, "[TOOBIG] APPEND literal too large")
            return
        self.wfile.write(b"+ Ready for literal data\r\n")
        self.wfile.flush()
        data = self.rfile.read(size)
        self.rfile.readline(2)  # trailing CRLF after the literal
        try:
            sender, to_addr, subject, text = _message_parts(data)
            store.compose(sender, to_addr, subject, text)
        except Exception as exc:  # noqa: BLE001 - malformed message is a client error
            self._no(tag, f"APPEND failed: {exc}")
            return
        self._ok(tag, "APPEND completed")

    def _ok(self, tag: str, text: str) -> None:
        self.wfile.write(f"{tag} OK {text}\r\n".encode())
        self.wfile.flush()

    def _no(self, tag: str, text: str) -> None:
        self.wfile.write(f"{tag} NO {text}\r\n".encode())
        self.wfile.flush()

    def _bad(self, tag: str, text: str) -> None:
        self.wfile.write(f"{tag} BAD {text}\r\n".encode())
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
            spec, items = args[0], "(RFC822)"
        elif uid_mode and len(args) >= 2:
            # called from UID FETCH: rest = "<sub> <spec> <items>"
            _sub, _, after = rest.partition(" ")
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
            _sub, _, after = rest.partition(" ")
            spec, _, flags = after.partition(" ")
        else:
            spec, _, flags = rest.partition(" ")
        entries = _imap_list(store)
        for i in self._select_indices(spec, len(entries), uid_mode):
            if "\\Flagged" in flags:
                store.set_star(
                    entries[i - 1]["thread"]["id"],
                    "+FLAGS" in flags.upper() or "-FLAGS" not in flags.upper(),
                )
        self.wfile.flush()
        self._ok(tag, "STORE completed")


# ---------------------------------------------------------------------------
# SMTP submission
# ---------------------------------------------------------------------------


class _SMTPHandler(_MailHandler):
    def handle(self) -> None:
        store: InboxStore = self.server.store  # type: ignore[attr-defined]
        self.authenticated = False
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
                    self._ehlo(esmtp=upper.startswith("EHLO"))
                elif upper == "STARTTLS":
                    if self.tls_established:
                        self.wfile.write(b"503 5.5.1 TLS already active\r\n")
                        self.wfile.flush()
                    elif getattr(self.server, "tls_context", None) is None:
                        self.wfile.write(b"454 4.7.0 TLS not available\r\n")
                        self.wfile.flush()
                    else:
                        self.wfile.write(b"220 2.0.0 Ready to start TLS\r\n")
                        self.wfile.flush()
                        if not self._start_tls():
                            return
                        # RFC 3207: discard all knowledge from the plaintext session.
                        mail_from, rcpt_to = "", []
                        self.authenticated = False
                elif upper.startswith("AUTH"):
                    self._smtp_auth(line)
                elif upper.startswith("MAIL FROM:"):
                    if getattr(self.server, "require_auth", False) and not self.authenticated:
                        self.wfile.write(b"530 5.7.0 Authentication required\r\n")
                        self.wfile.flush()
                        continue
                    mail_from = line.split(":", 1)[1].strip().strip("<>")
                    rcpt_to = []
                    self.wfile.write(b"250 OK\r\n")
                    self.wfile.flush()
                elif upper.startswith("RCPT TO:"):
                    rcpt_to.append(line.split(":", 1)[1].strip().strip("<>"))
                    self.wfile.write(b"250 OK\r\n")
                    self.wfile.flush()
                elif upper == "DATA":
                    if getattr(self.server, "require_auth", False) and not self.authenticated:
                        self.wfile.write(b"530 5.7.0 Authentication required\r\n")
                        self.wfile.flush()
                        continue
                    self._data(store, mail_from, rcpt_to)
                    mail_from, rcpt_to = "", []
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
                    self.wfile.write(b"502 5.5.2 Command not recognized\r\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            return

    # ---- helpers ---------------------------------------------------------
    def _ehlo(self, *, esmtp: bool) -> None:
        if not esmtp:
            self.wfile.write(b"250 dirgha-inbox\r\n")
            self.wfile.flush()
            return
        lines = ["dirgha-inbox", f"SIZE {MAX_MESSAGE_BYTES}", "8BITMIME"]
        if not self.tls_established and getattr(self.server, "tls_context", None) is not None:
            lines.append("STARTTLS")
        if self._auth_available():
            lines.append("AUTH PLAIN LOGIN")
        lines.append("OK")
        for i, text in enumerate(lines):
            sep = "250-" if i < len(lines) - 1 else "250 "
            self.wfile.write(f"{sep}{text}\r\n".encode())
        self.wfile.flush()

    def _smtp_auth(self, line: str) -> None:
        if self.authenticated:
            self.wfile.write(b"503 5.5.1 Already authenticated\r\n")
            self.wfile.flush()
            return
        if not self._auth_available():
            if getattr(self.server, "authenticator", None) is None:
                self.wfile.write(b"502 5.5.1 Authentication not configured\r\n")
            else:
                self.wfile.write(b"530 5.7.0 Must issue a STARTTLS command first\r\n")
            self.wfile.flush()
            return
        parts = line.split()
        mech = parts[1].upper() if len(parts) > 1 else ""
        initial = parts[2] if len(parts) > 2 else ""
        user = secret = ""
        if mech == "PLAIN":
            if not initial:
                self.wfile.write(b"334 \r\n")
                self.wfile.flush()
                initial = self._smtp_continuation()
                if initial is None:
                    return
            payload = _b64decode(initial)
            parsed = _parse_plain(payload) if payload is not None else None
            if parsed is None:
                self.wfile.write(b"501 5.5.2 Cannot decode response\r\n")
                self.wfile.flush()
                return
            user, secret = parsed
        elif mech == "LOGIN":
            user_b64 = initial or None
            if user_b64 is None:
                self.wfile.write(b"334 VXNlcm5hbWU6\r\n")
                self.wfile.flush()
                user_b64 = self._smtp_continuation()
                if user_b64 is None:
                    return
            self.wfile.write(b"334 UGFzc3dvcmQ6\r\n")
            self.wfile.flush()
            secret_b64 = self._smtp_continuation()
            if secret_b64 is None:
                return
            user_raw, secret_raw = _b64decode(user_b64), _b64decode(secret_b64)
            if user_raw is None or secret_raw is None:
                self.wfile.write(b"501 5.5.2 Cannot decode response\r\n")
                self.wfile.flush()
                return
            try:
                user, secret = user_raw.decode("utf-8"), secret_raw.decode("utf-8")
            except UnicodeDecodeError:
                self.wfile.write(b"501 5.5.2 Cannot decode response\r\n")
                self.wfile.flush()
                return
        else:
            self.wfile.write(b"504 5.5.4 Unrecognized authentication type\r\n")
            self.wfile.flush()
            return
        result = self._authenticate(user, secret, "smtp")
        if result == "ok":
            self.authenticated = True
            self.wfile.write(b"235 2.7.0 Authentication successful\r\n")
        elif result == "locked":
            self.wfile.write(b"454 4.7.0 Too many failed attempts, try again later\r\n")
        else:
            self.wfile.write(b"535 5.7.8 Authentication credentials invalid\r\n")
        self.wfile.flush()

    def _smtp_continuation(self) -> str | None:
        raw = self.rfile.readline(65536)
        if not raw:
            return None
        text = raw.decode("utf-8", errors="replace").rstrip("\r\n")
        if text.strip() == "*":
            self.wfile.write(b"501 5.7.0 Authentication cancelled\r\n")
            self.wfile.flush()
            return None
        return text

    def _data(self, store: InboxStore, mail_from: str, rcpt_to: list[str]) -> None:
        self.wfile.write(b"354 End data with <CR><LF>.<CR><LF>\r\n")
        self.wfile.flush()
        data_lines: list[bytes] = []
        total = 0
        while True:
            dl = self.rfile.readline(65536)
            if not dl:
                return
            if dl in (b".\r\n", b".\n"):
                break
            if dl.startswith(b".."):
                dl = dl[1:]
            total += len(dl)
            if total > MAX_MESSAGE_BYTES:
                # Drain until the terminator so the session stays in sync.
                while dl not in (b".\r\n", b".\n"):
                    dl = self.rfile.readline(65536)
                    if not dl:
                        return
                self.wfile.write(b"552 5.3.4 Message too big\r\n")
                self.wfile.flush()
                return
            data_lines.append(dl)
        raw_msg = b"".join(data_lines)
        try:
            sender, to_addr, subject, text = _message_parts(raw_msg)
            if rcpt_to:
                to_addr = rcpt_to[0]
            if mail_from:
                sender = mail_from
            store.compose(sender, to_addr, subject, text)
            self.wfile.write(b"250 2.0.0 OK queued in Inbox\r\n")
        except Exception as exc:  # noqa: BLE001 - malformed message is a client error
            self.wfile.write(f"554 rejected: {exc}\r\n".encode())
        self.wfile.flush()


# ---------------------------------------------------------------------------
# Servers
# ---------------------------------------------------------------------------


class _TCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class _Gateway:
    handler: Callable[..., _MailHandler]

    def __init__(
        self,
        store: InboxStore,
        host: str,
        port: int,
        *,
        tls: TLSConfig | None = None,
        auth: Authenticator | None = None,
        allow_cleartext: bool = False,
        tls_context: ssl.SSLContext | None = None,
        require_auth: bool | None = None,
    ) -> None:
        cfg = tls or TLSConfig(mode="none")
        cfg.validate(allow_cleartext=allow_cleartext, context_injected=tls_context is not None)
        ctx = tls_context if tls_context is not None else cfg.context()
        self._server = _TCPServer((host, port), self.handler)
        srv = self._server
        srv.store = store  # type: ignore[attr-defined]
        srv.tls_mode = cfg.mode  # type: ignore[attr-defined]
        srv.tls_context = ctx  # type: ignore[attr-defined]
        srv.allow_cleartext = bool(allow_cleartext)  # type: ignore[attr-defined]
        srv.authenticator = auth  # type: ignore[attr-defined]
        srv.require_auth = (auth is not None) if require_auth is None else bool(require_auth)  # type: ignore[attr-defined]
        self.tls_mode = cfg.mode
        self.allow_cleartext = bool(allow_cleartext)
        self.host, self.port = self._server.server_address
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def start(self) -> tuple[str, int]:
        self._thread.start()
        return self.host, self.port

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()


class IMAPGateway(_Gateway):
    handler = _IMAPHandler

    def __init__(self, store: InboxStore, host: str = "127.0.0.1", port: int = 1143, **kwargs: Any) -> None:
        super().__init__(store, host, port, **kwargs)


class SMTPGateway(_Gateway):
    handler = _SMTPHandler

    def __init__(self, store: InboxStore, host: str = "127.0.0.1", port: int = 1025, **kwargs: Any) -> None:
        super().__init__(store, host, port, **kwargs)
