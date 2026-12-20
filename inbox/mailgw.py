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
import datetime
import email
import email.parser
import email.policy
import html as html_lib
import re
import select
import socketserver
import ssl
import threading
import time
from dataclasses import dataclass
from email.utils import formatdate, getaddresses, parseaddr
from typing import Any, Callable, Protocol

from .store import InboxStore

MAX_MESSAGE_BYTES = 10 * 1024 * 1024
MAX_LITERAL_BYTES = 8 * 1024 * 1024

#: How often an IDLE handler re-checks the store for new mail (seconds).
IDLE_POLL_SECONDS = 0.4
#: Upper bound on a single IDLE; the client is told the IDLE ended (RFC 2177
#: asks clients to re-issue IDLE at least every 29 minutes).
IDLE_MAX_SECONDS = 30 * 60

#: Bump when the UID allocation layout changes so clients (K-9) invalidate caches.
IMAP_UIDVALIDITY = 2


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


def _addr_spec(msg: email.message.Message, name: str) -> str:
    """Decoded addr-spec (``user@host``) from a header such as ``From``/``To``."""
    value = msg.get(name)
    if value is None:
        return ""
    _display, addr = parseaddr(str(value))
    return (addr or "").strip()


def _strip_html(text: str) -> str:
    """Minimal tag strip for HTML-only bodies (stdlib ``html`` unescape)."""
    text = re.sub(r"(?is)<(script|style)\b[^>]*>.*?</\1>", " ", text)
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    text = html_lib.unescape(text)
    return re.sub(r"[ \t]+", " ", text).strip()


def _extract_body(parsed: email.message.Message) -> str:
    """Decoded text body: charset + quoted-printable/base64 handled by stdlib."""
    try:
        part = parsed.get_body(preferencelist=("plain", "html"))
    except Exception:  # noqa: BLE001 - malformed MIME falls back to raw payload
        part = None
    if part is not None:
        try:
            content = part.get_content()
        except Exception:  # noqa: BLE001 - unknown charset / bad CTE
            payload = part.get_payload(decode=True) or b""
            charset = part.get_content_charset() or "utf-8"
            try:
                content = payload.decode(charset, errors="replace")
            except LookupError:
                content = payload.decode("utf-8", errors="replace")
        if isinstance(content, bytes):
            charset = part.get_content_charset() or "utf-8"
            try:
                content = content.decode(charset, errors="replace")
            except LookupError:
                content = content.decode("utf-8", errors="replace")
        if (part.get_content_subtype() or "").lower() == "html":
            content = _strip_html(content)
        return content or ""
    payload = parsed.get_payload(decode=True) if hasattr(parsed, "get_payload") else None
    if isinstance(payload, bytes):
        charset = parsed.get_content_charset() or "utf-8"
        try:
            return payload.decode(charset, errors="replace")
        except LookupError:
            return payload.decode("utf-8", errors="replace")
    raw = parsed.get_payload() if hasattr(parsed, "get_payload") else ""
    return raw if isinstance(raw, str) else ""


def _message_parts(raw: bytes) -> tuple[str, str, str, str]:
    """Parse an RFC 5322 message into (from addr-spec, to addr-spec, subject, text).

    Only the message itself is parsed here (never SMTP envelope lines). Missing
    From/To headers yield empty strings; callers apply their own fallbacks.
    """
    parsed = email.parser.BytesParser(policy=email.policy.default).parsebytes(raw)
    sender = _addr_spec(parsed, "From")
    to_addr = _addr_spec(parsed, "To")
    subject_header = parsed.get("Subject")
    subject = _unfold(str(subject_header)) if subject_header is not None else ""
    if not subject:
        subject = "(no subject)"
    return sender, to_addr, subject, _extract_body(parsed)


def _smtp_path(argument: str) -> str:
    """Extract the bare address from an SMTP MAIL FROM / RCPT TO argument.

    Strips ESMTP parameters (``BODY=8BITMIME``, ``SMTPUTF8``, ``SIZE=...``)
    and angle brackets: ``<a@b> BODY=8BITMIME`` -> ``a@b``.
    """
    text = (argument or "").strip()
    if text.startswith("<"):
        end = text.find(">")
        if end != -1:
            return text[1:end].strip()
    token = text.split(None, 1)[0] if text else ""
    return token.strip("<>")


# ---------------------------------------------------------------------------
# IMAP4rev1 (subset sufficient for imaplib / Thunderbird / K-9)
# ---------------------------------------------------------------------------

_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
           "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def _canonical_mailbox(name: str | None) -> str | None:
    """Map a client-supplied mailbox name to ``INBOX`` / ``Sent`` (or None)."""
    if name is None:
        return None
    low = name.strip().strip('"').lower()
    if low == "inbox":
        return "INBOX"
    if low == "sent":
        return "Sent"
    return None


def _imap_list(store: InboxStore, mailbox: str = "INBOX") -> list[dict[str, Any]]:
    """Every message exposed for a mailbox, one IMAP entry per message.

    INBOX shows every message of non-deleted threads that are not sent copies;
    the Sent mailbox (RFC 6154 ``\\Sent``) shows messages of threads in folder
    "sent". Entries are flattened in deterministic chronological order
    (message timestamp, then stable tie-breakers), so a reply appended to an
    existing thread lands at the end with a new UID instead of being hidden
    behind the thread's old UID."""
    canonical = _canonical_mailbox(mailbox)
    if canonical is None:
        return []
    rows: list[tuple[tuple[int, int, int], dict[str, Any]]] = []
    # Snapshot the thread list: IDLE re-reads it from another thread every
    # tick, so never iterate a list another thread is mutating.
    for ti, t in enumerate(list(store.threads)):
        if t.get("deleted"):
            continue
        is_sent = str(t.get("folder") or "inbox").lower() == "sent"
        if (canonical == "Sent") != is_sent:
            continue
        for mi, m in enumerate(t.get("messages") or []):
            entry = {"thread": t, "msg": m, "starred": bool(t.get("starred"))}
            # New threads are inserted at index 0; -ti puts older equal-time
            # threads first, and mi keeps in-thread message order.
            rows.append(((_entry_timestamp(entry), -ti, mi), entry))
    rows.sort(key=lambda item: item[0])
    return [entry for _key, entry in rows]


def _entry_timestamp(entry: dict[str, Any]) -> int:
    """UNIX timestamp of an exposed message (message, else thread created_at)."""
    for raw in (entry["msg"].get("created_at"), entry["thread"].get("created_at")):
        try:
            return int(raw)
        except (TypeError, ValueError):
            continue
    return 0


def _imap_internaldate(entry: dict[str, Any]) -> str:
    """RFC 3501 date-time, e.g. ``04-Nov-2022 22:57:24 +0000`` (fixed English)."""
    tm = time.gmtime(_entry_timestamp(entry))
    return (
        f"{tm.tm_mday:02d}-{_MONTHS[tm.tm_mon - 1]}-{tm.tm_year:04d} "
        f"{tm.tm_hour:02d}:{tm.tm_min:02d}:{tm.tm_sec:02d} +0000"
    )


def _rfc822(entry: dict[str, Any]) -> bytes:
    t, m = entry["thread"], entry["msg"]
    from_addr = m.get("from") or t.get("from") or "unknown@dirgha.mail"
    to_addr = m.get("to") or t.get("to") or "laptop@dirgha.mail"
    headers = [
        f"From: {from_addr}",
        f"To: {to_addr}",
        f"Subject: {t.get('subject', '')}",
        f"Date: {formatdate(_entry_timestamp(entry), usegmt=True)}",
        f"Message-ID: <{m.get('id', 'msg')}@dirgha.mail>",
        "MIME-Version: 1.0",
        "Content-Type: text/plain; charset=utf-8",
    ]
    body = (m.get("human_markdown") or "").replace("\r\n", "\n").replace("\n", "\r\n")
    return ("\r\n".join(headers) + "\r\n\r\n" + body + "\r\n").encode("utf-8")


# ---- IMAP string/envelope helpers (all output is bytes: wire-exact) ------


def _imap_quote(text: str | None) -> bytes:
    """Quoted IMAP string (UTF-8, backslash/quote escaped); NIL for empty."""
    if text is None or text == "":
        return b"NIL"
    escaped = text.replace("\\", "\\\\").replace('"', '\\"')
    return b'"' + escaped.encode("utf-8") + b'"'


def _unfold(text: str) -> str:
    """Unfold an RFC 5322 header value into one whitespace-normalised line."""
    return re.sub(r"\s+", " ", text or "").strip()


def _header_str(msg: email.message.Message, name: str) -> str:
    values = msg.get_all(name)
    if not values:
        return ""
    return _unfold(" ".join(str(v) for v in values))


def _address_list(msg: email.message.Message, name: str) -> bytes:
    """``((name adl mailbox host)...)`` address list, or NIL when absent."""
    values = msg.get_all(name)
    if not values:
        return b"NIL"
    pairs = getaddresses([str(v) for v in values])
    items: list[bytes] = []
    for display_name, addr in pairs:
        addr = addr.strip()
        if not addr and not display_name:
            continue
        if "@" in addr:
            mailbox, host = addr.rsplit("@", 1)
        else:
            mailbox, host = addr, ""
        items.append(
            b"(" + _imap_quote(display_name) + b" NIL "
            + _imap_quote(mailbox) + b" " + _imap_quote(host) + b")"
        )
    if not items:
        return b"NIL"
    return b"(" + b" ".join(items) + b")"


def _envelope(entry: dict[str, Any], raw: bytes) -> bytes:
    """Standard 10-field ENVELOPE built from the rendered RFC 5322 message."""
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    from_addrs = _address_list(msg, "From")
    sender = _address_list(msg, "Sender") if msg.get("Sender") else from_addrs
    reply_to = _address_list(msg, "Reply-To") if msg.get("Reply-To") else from_addrs
    fields = [
        _imap_quote(_header_str(msg, "Date")),
        _imap_quote(_header_str(msg, "Subject")),
        from_addrs,
        sender,
        reply_to,
        _address_list(msg, "To"),
        _address_list(msg, "Cc"),
        _address_list(msg, "Bcc"),
        _imap_quote(_header_str(msg, "In-Reply-To")),
        _imap_quote(_header_str(msg, "Message-ID")),
    ]
    return b"(" + b" ".join(fields) + b")"


def _bodystructure(entry: dict[str, Any], raw: bytes) -> bytes:
    """Minimal single-part BODYSTRUCTURE for the rendered text body."""
    _head, _sep, body = raw.partition(b"\r\n\r\n")
    size = len(body)
    lines = body.count(b"\n")
    return (
        b'("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" '
        + str(size).encode("ascii") + b" " + str(lines).encode("ascii") + b")"
    )


def _header_block(head: bytes) -> bytes:
    return head + b"\r\n\r\n" if head else b"\r\n"


def _match_header_lines(head: bytes, field: str) -> list[bytes]:
    """All (folded) header lines in ``head`` whose field name matches, case-blind."""
    want = field.strip().encode("utf-8", "replace") + b":"
    lines = head.split(b"\r\n")
    out: list[bytes] = []
    i = 0
    while i < len(lines):
        if lines[i][: len(want)].upper() == want.upper():
            out.append(lines[i])
            i += 1
            while i < len(lines) and lines[i][:1] in (b" ", b"\t"):
                out.append(lines[i])
                i += 1
            continue
        i += 1
    return out


def _header_fields_block(head: bytes, fields: list[str], exclude: bool = False) -> bytes:
    """Header lines for ``fields`` (requested order, repeats honoured) + blank line."""
    out: list[bytes] = []
    if exclude:
        keep = {
            line
            for f in fields
            for line in _match_header_lines(head, f)
        }
        for line in head.split(b"\r\n"):
            if line and line not in keep:
                out.append(line)
    else:
        for f in fields:
            out.extend(_match_header_lines(head, f))
    return b"\r\n".join(out) + b"\r\n\r\n" if out else b"\r\n"


def _parse_field_list(section: str) -> list[str]:
    """Field names from ``HEADER.FIELDS (FROM TO ...)`` section text."""
    inner = section.partition("(")[2].partition(")")[0]
    return [f.strip().strip('"') for f in inner.split() if f.strip().strip('"')]


# ---- FETCH item parsing ---------------------------------------------------


def _tokenize_fetch_items(text: str) -> list[str]:
    """Split a FETCH item list at top level, honouring (...) and [...]."""
    s = (text or "").strip()
    if s.startswith("("):
        depth = 0
        end = -1
        for i, ch in enumerate(s):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    end = i
                    break
        if end == len(s) - 1:
            s = s[1:end]
    tokens: list[str] = []
    cur: list[str] = []
    bracket = paren = 0
    for ch in s:
        if ch == "[":
            bracket += 1
        elif ch == "]":
            bracket = max(0, bracket - 1)
        elif ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        if ch == " " and bracket == 0 and paren == 0:
            if cur:
                tokens.append("".join(cur).strip("()"))
                cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip("()")
    if tail:
        tokens.append(tail)
    return [t for t in tokens if t]


def _parse_partial(tail: str) -> tuple[int, int | None] | None:
    """``<start.count>`` / ``<start>`` partial fetch suffix -> (start, count)."""
    if not tail.startswith("<") or not tail.endswith(">"):
        return None
    inner = tail[1:-1]
    if "." in inner:
        a, _, b = inner.partition(".")
        return (int(a) if a.isdigit() else 0, int(b) if b.isdigit() else None)
    return (int(inner) if inner.isdigit() else 0, None)


def _parse_fetch_item(token: str) -> dict[str, Any] | None:
    u = token.upper()
    simple = {
        "UID": "uid",
        "FLAGS": "flags",
        "INTERNALDATE": "internaldate",
        "RFC822.SIZE": "size",
        "ENVELOPE": "envelope",
        "BODYSTRUCTURE": "bodystructure",
    }
    if u in simple:
        return {"kind": simple[u]}
    if u == "RFC822":
        return {"kind": "literal", "section": "full", "label": b"RFC822", "fields": None, "partial": None}
    if u == "RFC822.HEADER":
        return {"kind": "literal", "section": "header", "label": b"RFC822.HEADER", "fields": None, "partial": None}
    if u == "RFC822.TEXT":
        return {"kind": "literal", "section": "text", "label": b"RFC822.TEXT", "fields": None, "partial": None}
    if u.startswith("BODY") and "[" in token:
        core, _, rest = token.partition("[")
        section, _, tail = rest.partition("]")
        core_u, section_u = core.upper(), section.strip().upper()
        if core_u not in ("BODY", "BODY.PEEK"):
            return None
        # RFC 3501: the response label never carries .PEEK (K-9 looks up "BODY").
        label = "BODY[" + section.strip() + "]"
        partial = _parse_partial(tail)
        if partial is not None:
            label += f"<{partial[0]}>"
        if section_u == "":
            sec = "full"
        elif section_u == "HEADER":
            sec = "header"
        elif section_u == "TEXT":
            sec = "text"
        elif section_u.startswith("HEADER.FIELDS.NOT"):
            sec = "headerfieldsnot"
        elif section_u.startswith("HEADER.FIELDS"):
            sec = "headerfields"
        elif re.fullmatch(r"[0-9]+(\.[0-9]+)*", section_u):
            sec = "text"  # single-part text body: MIME part == the body
        else:
            return None
        fields = _parse_field_list(section) if sec in ("headerfields", "headerfieldsnot") else None
        return {"kind": "literal", "section": sec, "label": label.encode("utf-8"), "fields": fields, "partial": partial}
    return None


def _parse_fetch_items(items: str) -> list[dict[str, Any]]:
    tokens = _tokenize_fetch_items(items)
    if not tokens:
        tokens = ["RFC822"]  # bare `FETCH n` keeps the historical default
    specs: list[dict[str, Any]] = []
    for tok in tokens:
        spec = _parse_fetch_item(tok)
        if spec is not None:
            specs.append(spec)
    return specs


def _fetch_response(seq: int, entry: dict[str, Any], specs: list[dict[str, Any]]) -> bytes | None:
    """One ``* n FETCH (...)`` response with only the requested items, in order."""
    raw = _rfc822(entry)
    head, _sep, body = raw.partition(b"\r\n\r\n")
    parts: list[bytes] = []
    for spec in specs:
        kind = spec["kind"]
        if kind == "uid":
            parts.append(b"UID " + str(seq).encode("ascii"))
        elif kind == "flags":
            flags = b"\\Seen" + (b" \\Flagged" if entry["starred"] else b"")
            parts.append(b"FLAGS (" + flags + b")")
        elif kind == "internaldate":
            parts.append(b'INTERNALDATE "' + _imap_internaldate(entry).encode("ascii") + b'"')
        elif kind == "size":
            parts.append(b"RFC822.SIZE " + str(len(raw)).encode("ascii"))
        elif kind == "envelope":
            parts.append(b"ENVELOPE " + _envelope(entry, raw))
        elif kind == "bodystructure":
            parts.append(b"BODYSTRUCTURE " + _bodystructure(entry, raw))
        else:  # literal
            section = spec["section"]
            if section == "full":
                data = raw
            elif section == "header":
                data = _header_block(head)
            elif section == "headerfields":
                data = _header_fields_block(head, spec["fields"] or [])
            elif section == "headerfieldsnot":
                data = _header_fields_block(head, spec["fields"] or [], exclude=True)
            else:  # "text"
                data = body
            start, count = spec["partial"] or (0, None)
            if start:
                data = data[start:]
            if count is not None:
                data = data[:count]
            parts.append(spec["label"] + b" {" + str(len(data)).encode("ascii") + b"}\r\n" + data)
    if not parts:
        return None
    return b"* " + str(seq).encode("ascii") + b" FETCH (" + b" ".join(parts) + b")\r\n"


# ---------------------------------------------------------------------------
# IMAP SEARCH criteria (RFC 3501 subset, evaluated over the selected view)
# ---------------------------------------------------------------------------
#
# Matching is per *view entry*, so UIDs are the 1-based positions in the
# selected mailbox: ``SEARCH`` replies with sequence numbers, ``UID SEARCH``
# with the same numbers as UIDs (the gateway maps one message to one UID).
#
# Documented flag semantics: the store has no per-message seen state and every
# message is reported as ``\Seen`` by FETCH, so ``SEEN`` matches every message
# and ``UNSEEN`` matches none. Starred threads are exposed as ``\Flagged``, so
# FLAGGED/UNFLAGGED follow the thread's star.

_SEARCH_STRING_FIELDS = {"FROM": "from", "TO": "to", "SUBJECT": "subject",
                         "BODY": "body", "TEXT": "text"}
_SEARCH_DATE_OPS = {"SINCE": "since", "BEFORE": "before", "ON": "on"}
_SEARCH_SIZE_OPS = {"LARGER": "larger", "SMALLER": "smaller"}


def _search_date(text: str) -> datetime.date:
    """Parse ``dd-Mon-yyyy`` (RFC 3501) or ``yyyy-mm-dd`` into a date."""
    value = (text or "").strip().strip('"')
    m = re.fullmatch(r"(\d{1,2})-([A-Za-z]{3})-(\d{4})", value)
    if m:
        day, mon, year = m.groups()
        try:
            month = [name.lower() for name in _MONTHS].index(mon.lower()) + 1
        except ValueError:
            raise ValueError(f"invalid search date {text!r}") from None
        return datetime.date(int(year), month, int(day))
    m = re.fullmatch(r"(\d{4})-(\d{1,2})-(\d{1,2})", value)
    if m:
        year, month, day = (int(part) for part in m.groups())
        return datetime.date(year, month, day)
    raise ValueError(f"invalid search date {text!r}")


def _search_tokens(text: str, read_literal: Callable[[int], str] | None = None) -> list[str]:
    """Split SEARCH criteria into atoms, keeping ``(``/``)`` as own tokens.

    Quoted strings honour backslash escapes and become one argument (an empty
    quoted string is an empty argument). ``{n}`` / ``{n+}`` non-synchronising
    literals are read through ``read_literal`` and replaced by their content.
    """
    tokens: list[str] = []
    cur: list[str] = []
    has = False
    quoted = False
    i = 0

    def flush() -> None:
        nonlocal has
        if has:
            tokens.append("".join(cur))
            cur.clear()
            has = False

    while i < len(text):
        ch = text[i]
        if quoted:
            if ch == "\\" and i + 1 < len(text):
                i += 1
                cur.append(text[i])
            elif ch == '"':
                quoted = False
                # A quoted string is a whole argument, even when empty.
                tokens.append("".join(cur))
                cur = []
                has = False
            else:
                cur.append(ch)
            i += 1
            continue
        if ch == '"':
            flush()
            quoted = True
            i += 1
            continue
        if ch in "()":
            flush()
            tokens.append(ch)
            i += 1
            continue
        if ch == " ":
            flush()
            i += 1
            continue
        cur.append(ch)
        has = True
        i += 1
    if quoted:
        raise ValueError("unterminated quoted string in search criteria")
    flush()
    resolved: list[str] = []
    for token in tokens:
        literal = re.fullmatch(r"\{(\d+)\+?\}", token)
        if literal is None:
            resolved.append(token)
            continue
        if read_literal is None:
            raise ValueError("literal in search criteria cannot be read here")
        resolved.append(read_literal(int(literal.group(1))))
    return resolved


class _SearchParser:
    """Recursive-descent parser for SEARCH criteria -> boolean node tree."""

    def __init__(self, tokens: list[str]) -> None:
        self.tokens = tokens
        self.pos = 0

    def parse(self) -> tuple[Any, ...]:
        if not self.tokens:
            return ("all",)  # bare SEARCH keeps the historical "everything"
        node = self._key_list(inside_group=False)
        if self.pos != len(self.tokens):
            raise ValueError("unexpected trailing search argument")
        return node

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _next(self, what: str) -> str:
        token = self._peek()
        if token is None:
            raise ValueError(f"missing {what} in search criteria")
        self.pos += 1
        return token

    def _key_list(self, *, inside_group: bool) -> tuple[Any, ...]:
        nodes: list[tuple[Any, ...]] = []
        first = True
        while True:
            token = self._peek()
            if token is None or token == ")":
                break
            if first and token.upper() == "CHARSET":
                # RFC 3501: CHARSET may only open the criteria list; the
                # gateway always compares UTF-8 text, so the name is ignored.
                self.pos += 1
                self._next("charset name")
                first = False
                continue
            nodes.append(self._key())
            first = False
        if not nodes:
            raise ValueError("empty search criteria")
        return ("and", nodes)

    def _key(self) -> tuple[Any, ...]:
        """One criterion, either a key or a parenthesised (AND) group."""
        if self._peek() == "(":
            self.pos += 1
            node = self._key_list(inside_group=True)
            if self._peek() != ")":
                raise ValueError("unbalanced parentheses in search criteria")
            self.pos += 1
            return node
        return self._parse_key()

    def _parse_key(self) -> tuple[Any, ...]:
        token = self._next("criterion")
        word = token.upper()
        if word == "ALL":
            return ("all",)
        if word == "SEEN":
            return ("seen",)
        if word == "UNSEEN":
            return ("unseen",)
        if word == "FLAGGED":
            return ("flagged",)
        if word == "UNFLAGGED":
            return ("unflagged",)
        if word in _SEARCH_STRING_FIELDS:
            value = self._next(f"{word} argument")
            return ("string", _SEARCH_STRING_FIELDS[word], value)
        if word == "HEADER":
            field = self._next("HEADER field name")
            value = self._next("HEADER value")
            return ("header", field, value)
        if word in _SEARCH_DATE_OPS:
            return ("date", _SEARCH_DATE_OPS[word], _search_date(self._next(f"{word} date")))
        if word in _SEARCH_SIZE_OPS:
            size = self._next(f"{word} octet count")
            if not size.isdigit():
                raise ValueError(f"invalid {word} size {size!r}")
            return ("size", _SEARCH_SIZE_OPS[word], int(size))
        if word == "UID":
            spec = self._next("UID set")
            if not re.fullmatch(r"[0-9,:*]+", spec):
                raise ValueError(f"invalid UID set {spec!r}")
            return ("uid", spec)
        if word == "NOT":
            return ("not", self._key())
        if word == "OR":
            return ("or", self._key(), self._key())
        raise ValueError(f"unsupported search key {token!r}")


class _SearchTarget:
    """Lazily rendered message used by SEARCH evaluation (one per entry)."""

    __slots__ = ("entry", "uid", "_raw", "_parsed", "_text", "_body")

    def __init__(self, entry: dict[str, Any], uid: int) -> None:
        self.entry = entry
        self.uid = uid
        self._raw: bytes | None = None
        self._parsed: email.message.Message | None = None
        self._text: str | None = None
        self._body: str | None = None

    @property
    def raw(self) -> bytes:
        if self._raw is None:
            self._raw = _rfc822(self.entry)
        return self._raw

    @property
    def parsed(self) -> email.message.Message:
        if self._parsed is None:
            self._parsed = email.message_from_bytes(self.raw, policy=email.policy.default)
        return self._parsed

    @property
    def text(self) -> str:
        if self._text is None:
            self._text = self.raw.decode("utf-8", errors="replace")
        return self._text

    @property
    def body(self) -> str:
        if self._body is None:
            self._body = self.text.partition("\r\n\r\n")[2]
        return self._body

    @property
    def date(self) -> datetime.date:
        tm = time.gmtime(_entry_timestamp(self.entry))
        return datetime.date(tm.tm_year, tm.tm_mon, tm.tm_mday)


def _uid_set_matches(spec: str, uid: int, total: int) -> bool:
    """True when ``uid`` is in an IMAP set (``1,3:5,7:*``); ``*`` = highest."""
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if ":" in part:
            low_text, _, high_text = part.partition(":")
            low = total if low_text == "*" else int(low_text) if low_text.isdigit() else None
            high = total if high_text == "*" else int(high_text) if high_text.isdigit() else None
            if low is None or high is None:
                continue
            start, end = sorted((low, high))
            if start <= uid <= end:
                return True
        elif part == "*":
            if uid == total:
                return True
        elif part.isdigit() and int(part) == uid:
            return True
    return False


def _search_match(node: tuple[Any, ...], target: _SearchTarget, total: int) -> bool:
    """Evaluate a parsed SEARCH criterion for one entry."""
    kind = node[0]
    if kind == "and":
        return all(_search_match(child, target, total) for child in node[1])
    if kind == "all":
        return True
    if kind == "seen":
        return True  # every message is reported \Seen by FETCH (see module note)
    if kind == "unseen":
        return False
    if kind == "flagged":
        return bool(target.entry["starred"])
    if kind == "unflagged":
        return not target.entry["starred"]
    if kind == "not":
        return not _search_match(node[1], target, total)
    if kind == "or":
        return (
            _search_match(node[1], target, total)
            or _search_match(node[2], target, total)
        )
    if kind == "string":
        field, value = node[1], str(node[2]).lower()
        if field == "body":
            haystack = target.body
        elif field == "text":
            haystack = target.text
        else:  # from / to / subject read the rendered header
            haystack = _header_str(target.parsed, field.capitalize())
        return value in haystack.lower()
    if kind == "header":
        return str(node[2]).lower() in _header_str(target.parsed, str(node[1])).lower()
    if kind == "date":
        op, when = node[1], node[2]
        if op == "since":
            return target.date >= when
        if op == "before":
            return target.date < when
        return target.date == when
    if kind == "size":
        size = len(target.raw)
        return size > node[2] if node[1] == "larger" else size < node[2]
    if kind == "uid":
        return _uid_set_matches(str(node[1]), target.uid, total)
    return False


class _IMAPHandler(_MailHandler):
    def handle(self) -> None:  # noqa: C901 - protocol loop
        store: InboxStore = self.server.store  # type: ignore[attr-defined]
        self._mailbox = "INBOX"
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
                elif cmd == "ID":
                    # RFC 2971: optional client identification; NIL = "nothing to disclose".
                    self.wfile.write(b"* ID NIL\r\n")
                    self._ok(tag, "ID completed")
                elif cmd == "NAMESPACE":
                    # RFC 2342: personal namespace is the empty prefix with "/" delimiter.
                    self.wfile.write(b'* NAMESPACE (("" "/")) NIL NIL\r\n')
                    self._ok(tag, "NAMESPACE completed")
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
                        self._mailbox = "INBOX"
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
                    self._idle(tag, store)
                elif cmd == "APPEND":
                    self._append(tag, rest, store)
                elif cmd == "LIST":
                    # RFC 3501 shaped LIST lines; RFC 6154 special-use flag
                    # lets K-9 auto-detect the Sent mailbox.
                    self.wfile.write(b'* LIST (\\HasNoChildren) "/" "INBOX"\r\n')
                    self.wfile.write(b'* LIST (\\HasNoChildren \\Sent) "/" "Sent"\r\n')
                    self._ok(tag, "LIST completed")
                elif cmd in ("SELECT", "EXAMINE"):
                    self._select(tag, cmd, rest, store)
                elif cmd == "STATUS":
                    self._status(tag, rest, store)
                elif cmd == "CLOSE":
                    self._mailbox = "INBOX"
                    self._ok(tag, "CLOSE completed")
                elif cmd == "UID":
                    sub, _, _args = rest.partition(" ")
                    sub = sub.upper()
                    if sub == "SEARCH":
                        self._search(tag, _args, store, uid_mode=True)
                    elif sub == "FETCH":
                        self._uid_fetch(tag, rest, store, uid_mode=True)
                    elif sub == "STORE":
                        self._store_flags(tag, rest, store, uid_mode=True)
                    else:
                        self._ok(tag, f"UID {sub} completed")
                elif cmd == "FETCH":
                    self._uid_fetch(tag, rest, store, uid_mode=False)
                elif cmd == "SEARCH":
                    self._search(tag, rest, store, uid_mode=False)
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
        caps = ["IMAP4rev1", "ID", "NAMESPACE", "IDLE", "SPECIAL-USE"]
        if self._auth_available():
            caps += ["AUTH=PLAIN", "AUTH=LOGIN"]
        elif getattr(self.server, "tls_context", None) is not None:
            caps += ["STARTTLS", "LOGINDISABLED"]
        self.wfile.write(f"* CAPABILITY {' '.join(caps)}\r\n".encode())
        self._ok(tag, "CAPABILITY completed")

    def _select(self, tag: str, cmd: str, rest: str, store: InboxStore) -> None:
        """RFC 3501 SELECT/EXAMINE for INBOX or Sent (case- and quote-insensitive)."""
        args = _split_args(rest)
        if not args:
            self._bad(tag, f"{cmd} requires a mailbox")
            return
        mailbox = _canonical_mailbox(args[0])
        if mailbox is None:
            self._no(tag, "[NONEXISTENT] unknown mailbox")
            return
        self._mailbox = mailbox
        entries = _imap_list(store, mailbox)
        self.wfile.write(f"* {len(entries)} EXISTS\r\n".encode())
        self.wfile.write(b"* 0 RECENT\r\n")
        self.wfile.write(b"* FLAGS (\\Seen \\Answered \\Flagged \\Deleted \\Draft)\r\n")
        self.wfile.write(
            b"* OK [PERMANENTFLAGS (\\Seen \\Answered \\Flagged \\Deleted \\Draft)] "
            b"Flags permitted\r\n"
        )
        if entries:
            self.wfile.write(b"* OK [UNSEEN 1] First unseen\r\n")
        self.wfile.write(f"* OK [UIDVALIDITY {IMAP_UIDVALIDITY}] UIDs valid\r\n".encode())
        self.wfile.write(f"* OK [UIDNEXT {len(entries) + 1}] Predicted next UID\r\n".encode())
        self._ok(tag, f"[READ-WRITE] {cmd} completed")

    def _status(self, tag: str, rest: str, store: InboxStore) -> None:
        """RFC 3501 STATUS: only the requested items, in the requested order."""
        text = rest.strip()
        if text.startswith('"'):
            i = 1
            while i < len(text):
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == '"':
                    break
                i += 1
            mailbox = text[1:i].replace('\\"', '"').replace("\\\\", "\\")
            items_txt = text[i + 1 :].strip()
        else:
            mailbox, _, items_txt = text.partition(" ")
            items_txt = items_txt.strip()
        if items_txt.startswith("(") and items_txt.endswith(")"):
            items_txt = items_txt[1:-1]
        requested = [tok.upper() for tok in items_txt.split() if tok]
        if not requested:
            self._bad(tag, "STATUS requires an item list")
            return
        canonical = _canonical_mailbox(mailbox)
        if canonical is None:
            self._no(tag, "[NONEXISTENT] unknown mailbox")
            return
        entries = _imap_list(store, canonical)
        n = len(entries)
        values = {
            "MESSAGES": n,
            "RECENT": 0,
            "UIDNEXT": n + 1,
            "UIDVALIDITY": IMAP_UIDVALIDITY,
            "UNSEEN": n,
        }
        parts = [f"{item} {values[item]}" for item in requested if item in values]
        if not parts:
            self._bad(tag, "STATUS: no supported items requested")
            return
        quoted = '"' + canonical.replace("\\", "\\\\").replace('"', '\\"') + '"'
        self.wfile.write(f"* STATUS {quoted} ({' '.join(parts)})\r\n".encode("utf-8"))
        self.wfile.flush()
        self._ok(tag, "STATUS completed")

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
        if not brace or not tail.endswith("}"):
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
        # RFC 3501: APPEND mailbox [flags] [date-time] literal. The mailbox
        # is the first token before the literal; omitted mailbox -> INBOX.
        args = _split_args(size_txt)
        mailbox = _canonical_mailbox(args[0]) if args and not args[0].startswith("(") else "INBOX"
        self.wfile.write(b"+ Ready for literal data\r\n")
        self.wfile.flush()
        data = self.rfile.read(size)
        self.rfile.readline(2)  # trailing CRLF after the literal
        if mailbox is None:
            # Literal consumed so the session stays in sync, then refused.
            self._no(tag, "[NONEXISTENT] unknown mailbox")
            return
        folder = "sent" if mailbox == "Sent" else "inbox"
        try:
            sender, to_addr, subject, text = _message_parts(data)
            sender = sender or f"laptop@{store.org}"
            to_addr = to_addr or f"laptop@{store.org}"
            code, payload = store.compose(sender, to_addr, subject, text, folder=folder)
            if code != 200:
                self._no(tag, f"APPEND failed: {payload.get('error', 'rejected')}")
                return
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

    # ---- SEARCH ----------------------------------------------------------
    def _read_search_literal(self, size: int) -> str:
        """Read a ``{n}`` literal argument of a SEARCH command from the client.

        Unlike APPEND this term is only used for matching, so a literal bigger
        than ``MAX_LITERAL_BYTES`` is refused outright (the connection may then
        desync; clients are not expected to send multi-MB search terms).
        """
        if size < 0 or size > MAX_LITERAL_BYTES:
            raise ValueError("search literal too large")
        data = self.rfile.read(size)
        if len(data) != size:
            raise ValueError("truncated search literal")
        self.rfile.readline(2)  # CRLF that closes the literal
        return data.decode("utf-8", errors="replace")

    def _search(self, tag: str, rest: str, store: InboxStore, uid_mode: bool) -> None:
        """RFC 3501 SEARCH over the selected mailbox view.

        ``SEARCH`` replies with sequence numbers, ``UID SEARCH`` with the same
        numbers as UIDs. Malformed criteria are a tagged BAD, never a crash.
        """
        try:
            tokens = _search_tokens(rest.strip(), self._read_search_literal)
            criteria = _SearchParser(tokens).parse()
        except ValueError:
            self._bad(tag, "invalid search criteria")
            return
        entries = _imap_list(store, self._mailbox)
        total = len(entries)
        ids: list[str] = []
        for uid, entry in enumerate(entries, start=1):
            try:
                matched = _search_match(criteria, _SearchTarget(entry, uid), total)
            except Exception:  # noqa: BLE001 - one odd message must not kill SEARCH
                matched = False
            if matched:
                ids.append(str(uid))
        reply = "* SEARCH" + (" " + " ".join(ids) if ids else "") + "\r\n"
        self.wfile.write(reply.encode("ascii"))
        self._ok(tag, "UID SEARCH completed" if uid_mode else "SEARCH completed")

    # ---- IDLE ------------------------------------------------------------
    def _idle_buffered(self) -> bool:
        """True when the reader already holds bytes the socket won't signal."""
        peek = getattr(self.rfile, "peek", None)
        sock = self.connection
        if peek is None or sock is None:
            return False
        try:
            previous = sock.gettimeout()
        except (OSError, ValueError):
            return False
        try:
            sock.settimeout(0.0)  # non-blocking: peek must never block the tick
            try:
                return bool(peek(1))
            finally:
                # Restore the handler's own socket timeout (the peek must not
                # kill the 60 s slow-client guard for later commands).
                sock.settimeout(previous)
        except (BlockingIOError, InterruptedError):
            return False
        except (OSError, ValueError, AttributeError):
            return False

    def _idle_read(self, timeout: float) -> bytes | None:
        """One line of client input during IDLE; ``None`` when nothing arrived."""
        if not self._idle_buffered():
            try:
                ready, _, _ = select.select([self.connection], [], [], timeout)
            except (OSError, ValueError):
                return b""
            if not ready:
                return None
        line = self.rfile.readline(65536)
        return line if line else b""

    def _idle(self, tag: str, store: InboxStore) -> None:
        """RFC 2177 IDLE with server push of ``* n EXISTS`` on new mail.

        The loop polls with a short ``select`` so a quiet IDLE never blocks on
        a socket read: the handler's 60 s socket timeout therefore does not
        kill a long idle (only ``IDLE_MAX_SECONDS`` ends it). Only an *increase*
        over the count seen when IDLE started is pushed, so a client that idles
        on a quiet mailbox sees no spurious EXISTS.
        """
        def baseline_count() -> int:
            try:
                return len(_imap_list(store, self._mailbox))
            except Exception:  # noqa: BLE001 - never let a store hiccup kill IDLE
                return -1

        baseline = baseline_count()
        if baseline < 0:
            baseline = 0
        self.wfile.write(b"+ idling\r\n")
        self.wfile.flush()
        deadline = time.monotonic() + IDLE_MAX_SECONDS
        while True:
            if time.monotonic() >= deadline:
                self._ok(tag, "IDLE terminated")
                return
            line = self._idle_read(IDLE_POLL_SECONDS)
            if line is None:
                count = baseline_count()
                if count > baseline:
                    baseline = count
                    self.wfile.write(f"* {count} EXISTS\r\n".encode("ascii"))
                    self.wfile.flush()
                elif count >= 0 and count != baseline:
                    # Messages left the view (e.g. a thread was trashed): adopt
                    # the new count without pushing a line, so a later arrival
                    # still reports the right EXISTS.
                    baseline = count
                continue
            if not line:
                return  # client closed the connection
            if line.strip().upper() == b"DONE":
                self._ok(tag, "IDLE terminated")
                return
            self._bad(tag, "expected DONE")
            return

    def _select_indices(self, spec: str, total: int, uid_mode: bool) -> list[int]:
        spec = (spec or "").strip()
        if spec == "":
            return []
        out: list[int] = []
        seen: set[int] = set()
        for part in spec.split(","):
            part = part.strip()
            if not part:
                continue
            if part == "*":
                indices = list(range(1, total + 1))
            elif ":" in part:
                a, _, b = part.partition(":")
                start = total if a == "*" else int(a) if a.isdigit() else 1
                end = total if b == "*" else int(b) if b.isdigit() else 1
                lo, hi = sorted((start, end))
                indices = [i for i in range(max(1, lo), min(total, hi) + 1)]
            else:
                indices = [int(part)] if part.isdigit() and 1 <= int(part) <= total else []
            for i in indices:
                if i not in seen:
                    seen.add(i)
                    out.append(i)
        return out

    def _uid_fetch(self, tag: str, rest: str, store: InboxStore, uid_mode: bool) -> None:
        # rest looks like "FETCH 1:* (UID FLAGS RFC822)" (UID mode)
        # or "1:* (UID FLAGS RFC822)" (non-UID FETCH).
        if uid_mode:
            _sub, _, after = rest.partition(" ")
            spec, _, items = after.partition(" ")
        else:
            spec, _, items = rest.partition(" ")
        specs = _parse_fetch_items(items)
        entries = _imap_list(store, self._mailbox)
        total = len(entries)
        for i in self._select_indices(spec, total, uid_mode):
            chunk = _fetch_response(i, entries[i - 1], specs)
            if chunk:
                self.wfile.write(chunk)
        self.wfile.flush()
        self._ok(tag, "UID FETCH completed" if uid_mode else "FETCH completed")

    def _store_flags(self, tag: str, rest: str, store: InboxStore, uid_mode: bool) -> None:
        # "<spec> <+FLAGS|-FLAGS> (\Flagged)" or for UID: "<sub> <spec> <op> (flags)"
        if uid_mode:
            _sub, _, after = rest.partition(" ")
            spec, _, flags = after.partition(" ")
        else:
            spec, _, flags = rest.partition(" ")
        entries = _imap_list(store, self._mailbox)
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
                    mail_from = _smtp_path(line.split(":", 1)[1])
                    rcpt_to = []
                    self.wfile.write(b"250 OK\r\n")
                    self.wfile.flush()
                elif upper.startswith("RCPT TO:"):
                    rcpt_to.append(_smtp_path(line.split(":", 1)[1]))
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
            # Header values win; the SMTP envelope is only a fallback when
            # the RFC 5322 message omits From/To. Envelope lines are never
            # parsed as message headers.
            if not sender:
                sender = mail_from or f"laptop@{store.org}"
            if not to_addr:
                to_addr = (rcpt_to[0] if rcpt_to else "") or f"laptop@{store.org}"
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
