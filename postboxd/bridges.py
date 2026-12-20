"""
Step 6: Real 127.0.0.1 Loopback Bridges (TCP SMTP Server, JMAP/HTTP API & MCP JSON-RPC Server)
===============================================================================================
Provides:
  - LoopbackSMTPServer: Real TCP SMTP listener on 127.0.0.1 accepting connections from
    Python `smtplib.SMTP`, Thunderbird, Apple Mail, or POSIX `mailx`. Parses RFC 5322 MIME,
    extracts binary attachments into encrypted content-addressed Iroh blobs, signs with the
    sender's P-256 Hardware Enclave, and dispatches over the MIMP mesh.
  - LoopbackJMAPServer: Real HTTP server on 127.0.0.1 serving `/jmap` (RFC 8620) and
    `/api/v1/status` & `/api/v1/inbox`.
  - PostboxMCPServer: Model Context Protocol (MCP) JSON-RPC 2.0 server for AI coding/ops agents.
"""

from __future__ import annotations

import base64
import email
import json
import re
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from .abundance_escrow import AbundanceEscrowEngine
from .nostr_ws_client import PublicNostrWSClient
from .ratelimit import TokenBucketLimiter
from .qr_onboarding import InviteTokenManager
from .teams import PostboxNode, ServerlessOrgMesh
from .web_console import WEB_CONSOLE_HTML

# Hardening limits for the loopback bridges. HTTP bodies are rejected from their
# Content-Length before any payload is read, so an oversized request never has to
# be buffered in memory.
MAX_JSON_REQUEST_BYTES = 1 * 1024 * 1024
MAX_BLOB_REQUEST_BYTES = 64 * 1024 * 1024
_BLOSSOM_HASH_RE = re.compile(r"^(?:blake3:)?[0-9a-f]{64}$")

MAX_SMTP_MESSAGE_BYTES = 10 * 1024 * 1024
MAX_SMTP_RECIPIENTS = 100
SMTP_SOCKET_TIMEOUT_SECONDS = 60


def parse_rfc5322_into_mimp(
    raw_mime: str,
    mesh: ServerlessOrgMesh,
) -> dict[str, Any]:
    """
    Parses a standard RFC 5322 MIME email string, strips binary attachments into the
    sender's encrypted content-addressed Iroh blob store, and dispatches via MIMP.
    """
    msg = email.message_from_string(raw_mime)
    from_addr = email.utils.parseaddr(msg.get("From", ""))[1] or msg.get("From", "").strip()
    to_addr = email.utils.parseaddr(msg.get("To", ""))[1] or msg.get("To", "").strip()
    subject = msg.get("Subject", "(no subject)").strip()
    intent = msg.get("X-MIMP-Intent", "text.message").strip()
    thread_id = msg.get("References", msg.get("Message-ID", "")).strip("<> ") or None
    reply_to = msg.get("In-Reply-To", "").strip("<> ")

    sender_node = mesh.resolve_address(from_addr)
    human_parts: list[str] = []
    typed_intent: dict[str, Any] = {}
    extra_tags: list[list[str]] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            ctype = part.get_content_type()
            payload_bytes = part.get_payload(decode=True) or b""
            if ctype in ("text/plain", "text/markdown"):
                human_parts.append(payload_bytes.decode("utf-8", errors="replace").strip())
            elif ctype == "application/mimp+json":
                typed_intent = json.loads(payload_bytes.decode("utf-8"))
            else:
                fname = part.get_filename() or "attachment.bin"
                att_tag = mesh.upload_encrypted_blob(
                    sender_addr=from_addr,
                    raw_bytes=payload_bytes,
                    mime_type=ctype,
                    filename=fname,
                )
                extra_tags.append(att_tag)
    else:
        payload_bytes = msg.get_payload(decode=True)
        if payload_bytes is not None:
            human_parts.append(payload_bytes.decode("utf-8", errors="replace").strip())
        else:
            human_parts.append(str(msg.get_payload()).strip())

    header_json = msg.get("X-MIMP-Payload")
    if header_json and not typed_intent:
        typed_intent = json.loads(header_json)

    return mesh.dispatch_email(
        sender_addr=from_addr,
        to_addr=to_addr,
        subject=subject,
        intent=intent,
        human_markdown="\n\n".join(human_parts),
        typed_intent=typed_intent,
        thread_id=thread_id,
        reply_to=reply_to,
        extra_tags=extra_tags,
    )


# ---------------------------------------------------------------------------
# 1. Real 127.0.0.1 TCP SMTP Server (RFC 5321)
# ---------------------------------------------------------------------------

class _SMTPHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        mesh: ServerlessOrgMesh = self.server.mesh  # type: ignore[attr-defined]
        # Bound how long an idle or slow-loris connection can hold a worker thread.
        self.connection.settimeout(SMTP_SOCKET_TIMEOUT_SECONDS)
        self.wfile.write(b"220 postboxd.local ESMTP MIMP-Loopback-Bridge ready\r\n")
        data_mode = False
        data_lines: list[str] = []
        message_bytes = 0
        oversize = False
        rcpt_count = 0

        try:
            while True:
                # Bounded readline: a single endless line can never buffer more than
                # the message limit before it is classified as oversized.
                raw_line = self.rfile.readline(MAX_SMTP_MESSAGE_BYTES + 1)
                if not raw_line:
                    break
                line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")

                if data_mode:
                    message_bytes += len(raw_line)
                    if message_bytes > MAX_SMTP_MESSAGE_BYTES:
                        oversize = True
                        data_lines.clear()
                    if oversize:
                        if raw_line in (b".\r\n", b".\n", b"."):
                            self.wfile.write(
                                b"552 5.3.4 Message size exceeds fixed maximum message size\r\n"
                            )
                            break
                        continue
                    if line == ".":
                        data_mode = False
                        raw_mime = "\n".join(
                            l[1:] if l.startswith("..") else l for l in data_lines
                        )
                        data_lines.clear()
                        message_bytes = 0
                        try:
                            res = parse_rfc5322_into_mimp(raw_mime, mesh)
                            self.server.last_dispatch_result = res  # type: ignore[attr-defined]
                            self.wfile.write(f"250 2.0.0 OK MIMP {res.get('status', 'OK')}\r\n".encode("utf-8"))
                        except Exception as exc:
                            self.wfile.write(f"554 5.7.1 MIMP Rejected: {exc}\r\n".encode("utf-8"))
                    else:
                        data_lines.append(line)
                    continue

                upper = line.upper()
                if upper.startswith("EHLO") or upper.startswith("HELO"):
                    self.wfile.write(
                        f"250-postboxd.local\r\n250-8BITMIME\r\n250 SIZE {MAX_SMTP_MESSAGE_BYTES}\r\n".encode("utf-8")
                    )
                elif upper.startswith("MAIL FROM:"):
                    rcpt_count = 0
                    self.wfile.write(b"250 2.1.0 OK\r\n")
                elif upper.startswith("RCPT TO:"):
                    if rcpt_count >= MAX_SMTP_RECIPIENTS:
                        self.wfile.write(b"452 4.5.3 Too many recipients\r\n")
                    else:
                        rcpt_count += 1
                        self.wfile.write(b"250 2.1.5 OK\r\n")
                elif upper == "DATA":
                    data_mode = True
                    data_lines.clear()
                    message_bytes = 0
                    oversize = False
                    self.wfile.write(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                elif upper == "NOOP":
                    self.wfile.write(b"250 2.0.0 OK\r\n")
                elif upper == "RSET":
                    data_lines.clear()
                    message_bytes = 0
                    oversize = False
                    rcpt_count = 0
                    self.wfile.write(b"250 2.0.0 OK\r\n")
                elif upper == "QUIT":
                    self.wfile.write(b"221 2.0.0 Bye\r\n")
                    break
                else:
                    self.wfile.write(b"250 OK\r\n")
        except OSError:
            # Socket timeout (60s), client disconnect or reset: end this connection quietly.
            pass


class _ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True
    limiter: TokenBucketLimiter | None = None

    def verify_request(self, request: Any, client_address: Any) -> bool:
        # L0 admission control: per-IP token bucket before a handler thread is spawned.
        if self.limiter is not None and not self.limiter.allow(str(client_address[0])):
            return False
        return super().verify_request(request, client_address)


class _ThreadedHTTPServer(ThreadingHTTPServer):
    limiter: TokenBucketLimiter | None = None

    def verify_request(self, request: Any, client_address: Any) -> bool:
        if self.limiter is not None and not self.limiter.allow(str(client_address[0])):
            return False
        return super().verify_request(request, client_address)


class LoopbackSMTPServer:
    """Runs a real TCP SMTP server on 127.0.0.1:<port> in a background daemon thread."""

    def __init__(
        self,
        mesh: ServerlessOrgMesh,
        host: str = "127.0.0.1",
        port: int = 0,
        limiter: TokenBucketLimiter | None = None,
    ) -> None:
        self.mesh = mesh
        self._server = _ThreadedTCPServer((host, port), _SMTPHandler)
        self._server.limiter = limiter if limiter is not None else TokenBucketLimiter(rate=10.0, burst=50.0)
        self._server.mesh = mesh  # type: ignore[attr-defined]
        self._server.last_dispatch_result = None  # type: ignore[attr-defined]
        self.host, self.port = self._server.server_address
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def last_dispatch_result(self) -> dict[str, Any] | None:
        return self._server.last_dispatch_result  # type: ignore[attr-defined]

    def start(self) -> tuple[str, int]:
        self._started = True
        self._thread.start()
        return self.host, self.port

    def stop(self) -> None:
        # shutdown() blocks forever if serve_forever() was never started.
        if getattr(self, "_started", False):
            self._server.shutdown()
        self._server.server_close()


# ---------------------------------------------------------------------------
# 1B. Real 127.0.0.1 TCP IMAP4rev1 Server (RFC 3501)
# ---------------------------------------------------------------------------

def format_mimp_row_as_rfc5322(row: dict[str, Any]) -> bytes:
    """Formats a stored SQLite MIMP message row back into standard RFC 5322 MIME bytes for IMAP clients."""
    p256_tag = row.get("p256_sig_tag", [])
    sig_val = p256_tag[1] if len(p256_tag) > 1 else ""
    hw_val = p256_tag[3] if len(p256_tag) > 3 else ""
    lines = [
        f"From: {row['sender_addr']}",
        f"To: {row['recipient_addr']}",
        f"Subject: {row['subject']}",
        f"Message-ID: <{row['rumor_id']}@mimp>",
        f"X-MIMP-Kind: {row['kind']}",
        f"X-MIMP-Intent: {row['intent']}",
        f"X-MIMP-P256-Sig: {sig_val}; hw={hw_val}",
        f"X-MIMP-Payload: {json.dumps(row.get('typed_intent', {}))}",
        "Content-Type: text/plain; charset=utf-8",
        "",
        row.get("human_markdown", ""),
        "",
    ]
    return "\r\n".join(lines).encode("utf-8")


class _IMAPHandler(socketserver.StreamRequestHandler):
    def _parse_seq_set(self, seq_str: str, total: int) -> list[int]:
        if total <= 0:
            return []
        indices: list[int] = []
        for part in seq_str.split(","):
            part = part.strip()
            if not part:
                continue
            if ":" in part:
                a_s, b_s = part.split(":", 1)
                start = total if a_s == "*" else max(1, int(a_s))
                end = total if b_s == "*" else min(total, int(b_s))
                if start <= end:
                    indices.extend(range(start, end + 1))
                else:
                    indices.extend(range(end, start + 1))
            else:
                val = total if part == "*" else int(part)
                if 1 <= val <= total:
                    indices.append(val)
        return indices

    def _parse_store_args(self, raw_args: str) -> tuple[str, str, list[str]]:
        parts = raw_args.strip().split(" ", 2)
        seq_part = parts[0] if len(parts) > 0 else "1"
        mode_part = parts[1] if len(parts) > 1 else "+FLAGS"
        flags_raw = parts[2] if len(parts) > 2 else "(\\Seen)"
        flags_clean = flags_raw.strip("() ")
        flags_list = [f.strip() for f in flags_clean.split() if f.strip()]
        return seq_part, mode_part, flags_list

    def handle(self) -> None:
        mesh: ServerlessOrgMesh = self.server.mesh  # type: ignore[attr-defined]
        self.wfile.write(b"* OK [CAPABILITY IMAP4rev1 UIDPLUS IDLE CHILDREN] postboxd.local IMAP4rev1 Loopback Ready\r\n")
        current_addr = next(iter(mesh.nodes.keys()), "")
        current_box = "inbox"

        while True:
            raw = self.rfile.readline()
            if not raw:
                break
            line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            if not line:
                continue
            parts = line.split(" ", 2)
            tag = parts[0]
            cmd = parts[1].upper() if len(parts) > 1 else ""
            arg_str = parts[2] if len(parts) > 2 else ""

            if cmd == "CAPABILITY":
                self.wfile.write(
                    f"* CAPABILITY IMAP4rev1 UIDPLUS IDLE CHILDREN\r\n{tag} OK CAPABILITY completed\r\n".encode("utf-8")
                )
            elif cmd == "LOGIN":
                tokens = arg_str.split(" ")
                raw_user = tokens[0].strip('"')
                passwd = tokens[1].strip('"') if len(tokens) > 1 else ""
                candidate_addr = raw_user if "@" in raw_user else f"{raw_user}@{mesh.org_domain}"
                auth_map: dict[str, str] = getattr(mesh, "imap_passwords", {})
                if candidate_addr in auth_map and auth_map[candidate_addr] != passwd:
                    self.wfile.write(f"{tag} NO [AUTHENTICATIONFAILED] Invalid credentials\r\n".encode("utf-8"))
                    continue
                if candidate_addr in mesh.nodes:
                    current_addr = candidate_addr
                elif raw_user in mesh.nodes:
                    current_addr = raw_user
                else:
                    self.wfile.write(f"{tag} NO [AUTHENTICATIONFAILED] Unknown mailbox {raw_user}\r\n".encode("utf-8"))
                    continue
                self.wfile.write(f"{tag} OK LOGIN completed for {current_addr}\r\n".encode("utf-8"))
            elif cmd == "LIST":
                self.wfile.write(
                    f'* LIST (\\HasNoChildren) "/" "INBOX"\r\n'
                    f'* LIST (\\HasNoChildren) "/" "Sent"\r\n'
                    f"{tag} OK LIST completed\r\n".encode("utf-8")
                )
            elif cmd == "LSUB":
                self.wfile.write(
                    f'* LSUB (\\HasNoChildren) "/" "INBOX"\r\n'
                    f'* LSUB (\\HasNoChildren) "/" "Sent"\r\n'
                    f"{tag} OK LSUB completed\r\n".encode("utf-8")
                )
            elif cmd == "STATUS":
                node = mesh.resolve_address(current_addr)
                folder = arg_str.split(" ", 1)[0].strip('"')
                box = "outbox" if folder.lower() in ("sent", "outbox") else "inbox"
                msgs = node.storage.list_messages(box)
                unseen = sum(1 for m in msgs if "\\Seen" not in m.get("flags", []))
                self.wfile.write(
                    f'* STATUS "{folder}" (MESSAGES {len(msgs)} RECENT 0 UNSEEN {unseen} UIDNEXT {len(msgs) + 1} UIDVALIDITY 1)\r\n'
                    f"{tag} OK STATUS completed\r\n".encode("utf-8")
                )
            elif cmd in ("SELECT", "EXAMINE"):
                folder = arg_str.strip('" ')
                current_box = "outbox" if folder.lower() in ("sent", "outbox") else "inbox"
                node = mesh.resolve_address(current_addr)
                msgs = list(reversed(node.storage.list_messages(current_box)))
                self.wfile.write(
                    f"* {len(msgs)} EXISTS\r\n"
                    f"* 0 RECENT\r\n"
                    f"* OK [UIDVALIDITY 1] UIDs valid\r\n"
                    f"* OK [UIDNEXT {len(msgs) + 1}] Predicted next UID\r\n"
                    f"* FLAGS (\\Seen \\Answered \\Flagged \\Deleted \\Draft)\r\n"
                    f"{tag} OK [READ-WRITE] {cmd} completed\r\n".encode("utf-8")
                )
            elif cmd == "SEARCH":
                node = mesh.resolve_address(current_addr)
                msgs = list(reversed(node.storage.list_messages(current_box)))
                crit = arg_str.upper()
                matched_nums: list[int] = []
                for idx, m in enumerate(msgs, start=1):
                    fls = m.get("flags", [])
                    if "UNSEEN" in crit and "\\Seen" in fls:
                        continue
                    if "SEEN" in crit and "UNSEEN" not in crit and "\\Seen" not in fls:
                        continue
                    if "FLAGGED" in crit and "\\Flagged" not in fls:
                        continue
                    matched_nums.append(idx)
                seq_nums = " ".join(str(i) for i in matched_nums)
                self.wfile.write(f"* SEARCH {seq_nums}\r\n{tag} OK SEARCH completed\r\n".encode("utf-8"))
            elif cmd == "FETCH":
                node = mesh.resolve_address(current_addr)
                msgs = list(reversed(node.storage.list_messages(current_box)))
                f_parts = arg_str.split(" ", 1)
                is_peek = "PEEK" in arg_str.upper()
                for seq_num in self._parse_seq_set(f_parts[0], len(msgs)):
                    m_row = msgs[seq_num - 1]
                    if not is_peek:
                        cur_flags = node.storage.update_message_flags(m_row["rumor_id"], ["\\Seen"], "+FLAGS")
                    else:
                        cur_flags = m_row.get("flags", [])
                    flags_str = " ".join(cur_flags)
                    rfc822_bytes = format_mimp_row_as_rfc5322(m_row)
                    header = (
                        f"* {seq_num} FETCH (UID {seq_num} FLAGS ({flags_str}) RFC822 {{{len(rfc822_bytes)}}}\r\n".encode("utf-8")
                    )
                    self.wfile.write(header + rfc822_bytes + b")\r\n")
                self.wfile.write(f"{tag} OK FETCH completed\r\n".encode("utf-8"))
            elif cmd == "UID":
                uid_parts = arg_str.split(" ", 1)
                sub_cmd = uid_parts[0].upper() if uid_parts else ""
                sub_args = uid_parts[1] if len(uid_parts) > 1 else ""
                node = mesh.resolve_address(current_addr)
                msgs = list(reversed(node.storage.list_messages(current_box)))
                if sub_cmd == "SEARCH":
                    crit = sub_args.upper()
                    matched_uids: list[int] = []
                    for idx, m in enumerate(msgs, start=1):
                        fls = m.get("flags", [])
                        if "UNSEEN" in crit and "\\Seen" in fls:
                            continue
                        if "SEEN" in crit and "UNSEEN" not in crit and "\\Seen" not in fls:
                            continue
                        matched_uids.append(idx)
                    uids = " ".join(str(i) for i in matched_uids)
                    self.wfile.write(f"* SEARCH {uids}\r\n{tag} OK UID SEARCH completed\r\n".encode("utf-8"))
                elif sub_cmd == "FETCH":
                    seq_token = sub_args.split(" ", 1)[0]
                    is_peek = "PEEK" in sub_args.upper()
                    for uid_num in self._parse_seq_set(seq_token, len(msgs)):
                        m_row = msgs[uid_num - 1]
                        if not is_peek:
                            cur_flags = node.storage.update_message_flags(m_row["rumor_id"], ["\\Seen"], "+FLAGS")
                        else:
                            cur_flags = m_row.get("flags", [])
                        flags_str = " ".join(cur_flags)
                        rfc822_bytes = format_mimp_row_as_rfc5322(m_row)
                        header = (
                            f"* {uid_num} FETCH (UID {uid_num} FLAGS ({flags_str}) RFC822 {{{len(rfc822_bytes)}}}\r\n".encode(
                                "utf-8"
                            )
                        )
                        self.wfile.write(header + rfc822_bytes + b")\r\n")
                    self.wfile.write(f"{tag} OK UID FETCH completed\r\n".encode("utf-8"))
                elif sub_cmd == "STORE":
                    seq_part, mode_part, fl_list = self._parse_store_args(sub_args)
                    for uid_num in self._parse_seq_set(seq_part, len(msgs)):
                        m_row = msgs[uid_num - 1]
                        updated = node.storage.update_message_flags(m_row["rumor_id"], fl_list, mode_part)
                        self.wfile.write(
                            f"* {uid_num} FETCH (UID {uid_num} FLAGS ({' '.join(updated)}))\r\n".encode("utf-8")
                        )
                    self.wfile.write(f"{tag} OK UID STORE completed\r\n".encode("utf-8"))
                else:
                    self.wfile.write(f"{tag} OK UID {sub_cmd} completed\r\n".encode("utf-8"))
            elif cmd == "STORE":
                node = mesh.resolve_address(current_addr)
                msgs = list(reversed(node.storage.list_messages(current_box)))
                seq_part, mode_part, fl_list = self._parse_store_args(arg_str)
                for seq_num in self._parse_seq_set(seq_part, len(msgs)):
                    m_row = msgs[seq_num - 1]
                    updated = node.storage.update_message_flags(m_row["rumor_id"], fl_list, mode_part)
                    self.wfile.write(
                        f"* {seq_num} FETCH (FLAGS ({' '.join(updated)}))\r\n".encode("utf-8")
                    )
                self.wfile.write(f"{tag} OK STORE completed\r\n".encode("utf-8"))
            elif cmd in ("EXPUNGE", "CLOSE"):
                node = mesh.resolve_address(current_addr)
                expunged = node.storage.expunge_deleted_messages(current_box)
                for idx in range(1, len(expunged) + 1):
                    self.wfile.write(f"* {idx} EXPUNGE\r\n".encode("utf-8"))
                self.wfile.write(f"{tag} OK {cmd} completed\r\n".encode("utf-8"))
            elif cmd in ("NOOP", "CHECK"):
                self.wfile.write(f"{tag} OK {cmd} completed\r\n".encode("utf-8"))
            elif cmd == "LOGOUT":
                self.wfile.write(f"* BYE postboxd IMAP4rev1 logging out\r\n{tag} OK LOGOUT completed\r\n".encode("utf-8"))
                break
            else:
                self.wfile.write(f"{tag} OK {cmd} completed\r\n".encode("utf-8"))


class LoopbackIMAPServer:
    """Runs a real TCP IMAP4rev1 server on 127.0.0.1:<port> compatible with Python imaplib.IMAP4."""

    def __init__(
        self,
        mesh: ServerlessOrgMesh,
        host: str = "127.0.0.1",
        port: int = 0,
        limiter: TokenBucketLimiter | None = None,
    ) -> None:
        self.mesh = mesh
        self._server = _ThreadedTCPServer((host, port), _IMAPHandler)
        self._server.limiter = limiter if limiter is not None else TokenBucketLimiter(rate=10.0, burst=50.0)
        self._server.mesh = mesh  # type: ignore[attr-defined]
        self.host, self.port = self._server.server_address
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def start(self) -> tuple[str, int]:
        self._started = True
        self._thread.start()
        return self.host, self.port

    def stop(self) -> None:
        # shutdown() blocks forever if serve_forever() was never started.
        if getattr(self, "_started", False):
            self._server.shutdown()
        self._server.server_close()


# ---------------------------------------------------------------------------
# 2. Real 127.0.0.1 JMAP (RFC 8620) & REST HTTP Server
# ---------------------------------------------------------------------------

class LoopbackJMAPServer:
    """Runs an HTTP JMAP & REST server on 127.0.0.1:<port>."""

    def __init__(
        self,
        mesh: ServerlessOrgMesh,
        host: str = "127.0.0.1",
        port: int = 0,
        limiter: TokenBucketLimiter | None = None,
    ) -> None:
        self.mesh = mesh

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                pass  # Keep test output clean

            def _send_json(self, code: int, payload: Any) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _read_body(self, limit: int) -> bytes | None:
                """
                Reads at most `limit` bytes of request body. Returns None (after sending a
                JSON error) when the body is absent, malformed or larger than the limit;
                the Content-Length header is checked before anything is read into memory.
                """
                if self.headers.get("Transfer-Encoding"):
                    self._send_json(411, {"error": "Length Required: Transfer-Encoding is not supported"})
                    return None
                raw_len = self.headers.get("Content-Length")
                if raw_len is None:
                    return b""
                try:
                    length = int(raw_len)
                except (TypeError, ValueError):
                    self._send_json(400, {"error": "Invalid Content-Length header"})
                    return None
                if length < 0:
                    self._send_json(400, {"error": "Invalid Content-Length header"})
                    return None
                if length > limit:
                    self._send_json(413, {
                        "error": f"Request body too large: {length} bytes exceeds the {limit} byte limit",
                        "limit_bytes": limit,
                    })
                    return None
                return self.rfile.read(length)

            def do_GET(self) -> None:
                parsed = urlparse(self.path)
                if parsed.path in ("/", "/index.html"):
                    html_bytes = WEB_CONSOLE_HTML.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(html_bytes)))
                    self.end_headers()
                    self.wfile.write(html_bytes)
                    return

                if parsed.path == "/join":
                    if mesh.invite_manager is None:
                        mesh.invite_manager = InviteTokenManager(mesh=mesh, http_port=self.server.server_port)
                    qs = parse_qs(parsed.query)
                    token_id = qs.get("t", qs.get("token", [""]))[0]
                    join_html = mesh.invite_manager.render_join_page_html(token_id).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(join_html)))
                    self.end_headers()
                    self.wfile.write(join_html)
                    return

                if parsed.path == "/api/v1/status":
                    ok, count, root = mesh.audit_storage.verify_merkle_audit_chain()
                    daemon_info = (
                        mesh.relay_daemon.status_summary()
                        if getattr(mesh, "relay_daemon", None) is not None
                        else {"running": False}
                    )
                    self._send_json(200, {
                        "org_domain": mesh.org_domain,
                        "nodes": [
                            {
                                "address": n.address,
                                "did_key": n.did_key,
                                "enclave": n.hal.enclave_profile,
                                "role": n.role,
                            }
                            for n in mesh.nodes.values()
                        ],
                        "teams": [
                            {"address": t.address, "mode": t.mode, "epoch": t.epoch, "members": t.members}
                            for t in mesh.teams.values()
                        ],
                        "merkle_audit_chain": {"valid": ok, "entries": count, "merkle_root": root},
                        "relay_daemon": daemon_info,
                    })
                    return

                if parsed.path == "/api/v1/relay/daemon_status":
                    daemon_info = (
                        mesh.relay_daemon.status_summary()
                        if getattr(mesh, "relay_daemon", None) is not None
                        else {"running": False}
                    )
                    self._send_json(200, daemon_info)
                    return

                if parsed.path in ("/api/v1/inbox", "/api/v1/mailbox"):
                    qs = parse_qs(parsed.query)
                    addr = qs.get("address", [""])[0]
                    box = qs.get("box", ["inbox"])[0]
                    node = mesh.resolve_address(addr)
                    msgs = node.storage.list_messages(box)
                    self._send_json(200, {"address": addr, "box": box, "inbox": msgs, "messages": msgs})
                    return

                if parsed.path == "/api/v1/legacy/status":
                    gw = mesh.legacy_gateway
                    if gw is None:
                        self._send_json(200, {"enabled": False})
                        return
                    self._send_json(200, {
                        "enabled": True,
                        "bridge_public_domain": gw.bridge_public_domain,
                        "dkim_selector": gw.dkim_selector,
                        "dns_txt_records": gw.dns_txt_records(),
                        "outbound_spool": gw.outbound_spool[:25],
                        "inbound_quarantine_log": gw.inbound_quarantine_log[:25],
                    })
                    return

                if parsed.path == "/api/v1/abundance/tasks":
                    if mesh.abundance_escrow is None:
                        mesh.abundance_escrow = AbundanceEscrowEngine(mesh=mesh)
                    self._send_json(200, mesh.abundance_escrow.status_summary())
                    return

                if parsed.path == "/api/v1/trustgrid/status":
                    self._send_json(200, mesh.trust_grid.ledger_summary())
                    return

                if parsed.path == "/.well-known/mimp-agent.json":
                    from .agent_email_sdk import build_agent_identity_card

                    qs = parse_qs(parsed.query)
                    addr = qs.get("address", [""])[0]
                    if addr:
                        self._send_json(200, build_agent_identity_card(mesh, addr))
                    else:
                        self._send_json(200, {
                            "org_domain": mesh.org_domain,
                            "agents": [build_agent_identity_card(mesh, a) for a in mesh.nodes],
                        })
                    return

                if parsed.path == "/.well-known/agent-card.json":
                    from .a2a_card import A2A_MEDIA_TYPE, build_inbox_agent_card

                    host = self.headers.get("Host") or (
                        f"{self.server.server_address[0]}:{self.server.server_address[1]}"
                    )
                    body = json.dumps(build_inbox_agent_card(f"http://{host}"), sort_keys=True).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", A2A_MEDIA_TYPE)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if parsed.path == "/api/v1/search":
                    qs = parse_qs(parsed.query)
                    addr = qs.get("address", [next(iter(mesh.nodes.keys()), "")])[0]
                    query = qs.get("q", qs.get("query", [""]))[0]
                    box = qs.get("box", ["inbox"])[0]
                    node = mesh.resolve_address(addr)
                    results = node.storage.search_messages(query=query, box=box)
                    self._send_json(200, {
                        "address": addr,
                        "query": query,
                        "box": box,
                        "count": len(results),
                        "results": results,
                    })
                    return

                if parsed.path == "/api/v1/bitchat/status":
                    ble = mesh.bitchat_mesh
                    self._send_json(200, {
                        "protocol": "Bitchat v2.0 BLE GATT Multi-Hop & Courier Mesh",
                        "mtu_bytes": 500,
                        "header_bytes": 94,
                        "max_hops": 7,
                        "peers": [
                            {
                                "address": addr,
                                "peer_id_8b": ad.peer_id_hex,
                                "neighbors": sorted(ble.adjacency.get(addr, set())),
                                "relayed_fragments": ad.relayed_fragments,
                                "delivered_ble_messages": ad.delivered_ble_messages,
                                "courier_spool_depth": len(ad.courier_spool),
                            }
                            for addr, ad in ble.adapters.items()
                        ],
                    })
                    return

                if parsed.path == "/api/v1/commercial/status":
                    self._send_json(200, mesh.commercial_cloud.summary())
                    return

                if parsed.path == "/api/v1/depin/status":
                    if mesh.abundance_escrow is None:
                        mesh.abundance_escrow = AbundanceEscrowEngine(mesh=mesh)
                    self._send_json(200, mesh.depin_economy.status_summary())
                    return

                if parsed.path == "/api/v1/depin/credit_rating":
                    qs = parse_qs(parsed.query)
                    addr = qs.get("address", [next(iter(mesh.nodes.keys()), "")])[0]
                    if mesh.abundance_escrow is None:
                        mesh.abundance_escrow = AbundanceEscrowEngine(mesh=mesh)
                    self._send_json(200, mesh.depin_economy.compute_machine_credit_rating(addr))
                    return

                if parsed.path.startswith("/blossom/"):
                    raw_segment = unquote(parsed.path[len("/blossom/"):])
                    # Only canonical content hashes may reach storage: reject traversal,
                    # path separators and anything that is not 64 lowercase hex (with an
                    # optional blake3: prefix). The segment is never used as a path.
                    if (
                        ".." in raw_segment
                        or "/" in raw_segment
                        or "\\" in raw_segment
                        or _BLOSSOM_HASH_RE.fullmatch(raw_segment) is None
                    ):
                        self._send_json(400, {"error": "Invalid Blossom content hash"})
                        return
                    content_hash = (
                        raw_segment if raw_segment.startswith("blake3:") else f"blake3:{raw_segment}"
                    )
                    rec = mesh.audit_storage.get_blob_record(content_hash)
                    if rec is None:
                        for node in mesh.nodes.values():
                            rec = node.storage.get_blob_record(content_hash)
                            if rec is not None:
                                break
                    if rec is None:
                        self._send_json(404, {"error": f"Blossom blob not found: {content_hash}"})
                        return
                    self._send_json(200, rec)
                    return

                if parsed.path.startswith("/api/v1/blob/"):
                    raw_hash = unquote(parsed.path[len("/api/v1/blob/"):]).strip("/")
                    qs = parse_qs(parsed.query)
                    key_hex = qs.get("key", [""])[0]
                    fmt = qs.get("format", ["raw"])[0]
                    if not raw_hash or not key_hex:
                        self._send_json(400, {"error": "Missing blob hash or AEAD key parameter (?key=...)"})
                        return
                    try:
                        decrypted_bytes, meta = mesh.fetch_decrypted_blob(raw_hash, key_hex)
                    except KeyError as exc:
                        self._send_json(404, {"error": str(exc)})
                        return
                    except ValueError as exc:
                        self._send_json(403, {"error": f"AEAD Decryption Refused: {exc}"})
                        return

                    filename = qs.get("filename", [meta.get("filename", "attachment.bin")])[0]
                    mime_type = meta.get("mime_type", "application/octet-stream")
                    if fmt == "json":
                        self._send_json(200, {
                            "status": "DECRYPTED",
                            "content_hash": meta["content_hash"],
                            "mime_type": mime_type,
                            "filename": filename,
                            "size_bytes": len(decrypted_bytes),
                            "data_base64": base64.b64encode(decrypted_bytes).decode("ascii"),
                        })
                        return

                    self.send_response(200)
                    self.send_header("Content-Type", mime_type)
                    self.send_header("Content-Length", str(len(decrypted_bytes)))
                    safe_name = filename.replace('"', "")
                    self.send_header("Content-Disposition", f'attachment; filename="{safe_name}"')
                    self.end_headers()
                    self.wfile.write(decrypted_bytes)
                    return

                self._send_json(404, {"error": "Not found"})

            def do_PUT(self) -> None:
                parsed = urlparse(self.path)
                if parsed.path == "/upload":
                    from .crypto_hal import sha256_hex

                    body = self._read_body(MAX_BLOB_REQUEST_BYTES)
                    if body is None:
                        return
                    try:
                        rec = json.loads(body.decode("utf-8"))
                    except (json.JSONDecodeError, UnicodeDecodeError):
                        self._send_json(400, {"error": "Invalid JSON body"})
                        return
                    content_hash = rec.get("content_hash", "")
                    enc_json = rec.get("encrypted_json", "")
                    expected = f"blake3:{sha256_hex(enc_json)}"
                    if content_hash != expected:
                        self._send_json(400, {"error": f"Blossom hash mismatch: {content_hash} != {expected}"})
                        return
                    mesh.audit_storage.replicate_blob_record(rec)
                    self._send_json(200, {
                        "status": "BLOSSOM_UPLOADED",
                        "sha256": content_hash,
                        "size": int(rec.get("size_bytes", 0)),
                        "url": f"/blossom/{content_hash}",
                    })
                    return
                self._send_json(404, {"error": "Not found"})

            def do_POST(self) -> None:
                parsed = urlparse(self.path)
                limit = (
                    MAX_BLOB_REQUEST_BYTES
                    if parsed.path == "/api/v1/blob/upload"
                    else MAX_JSON_REQUEST_BYTES
                )
                body = self._read_body(limit)
                if body is None:
                    return
                try:
                    req = json.loads(body.decode("utf-8"))
                except (json.JSONDecodeError, UnicodeDecodeError):
                    self._send_json(400, {"error": "Invalid JSON body"})
                    return
                if self.path == "/jmap":
                    method_calls = req.get("methodCalls", [])
                    responses = []
                    for call in method_calls:
                        name, args, call_id = call[0], call[1], call[2]
                        if name == "Email/query":
                            node = mesh.resolve_address(args["accountId"])
                            msgs = node.storage.list_messages("inbox")
                            responses.append(["Email/query", {"ids": [m["rumor_id"] for m in msgs]}, call_id])
                        elif name == "Email/get":
                            node = mesh.resolve_address(args["accountId"])
                            msgs = node.storage.list_messages("inbox")
                            responses.append(["Email/get", {"list": msgs}, call_id])
                        elif name == "Email/send":
                            outcome = mesh.dispatch_email(
                                sender_addr=args["from"],
                                to_addr=args["to"],
                                subject=args["subject"],
                                intent=args.get("intent", "text.message"),
                                human_markdown=args.get("body", ""),
                                typed_intent=args.get("typed_intent", {}),
                                extra_tags=args.get("attachments"),
                            )
                            responses.append(["Email/send", outcome, call_id])
                    self._send_json(200, {"methodResponses": responses})
                    return

                if self.path == "/api/v1/blob/upload":
                    sender_addr = req.get("sender") or next(iter(mesh.nodes.keys()))
                    filename = req.get("filename", "attachment.bin")
                    mime_type = req.get("mime_type", "application/octet-stream")
                    if "data_base64" in req:
                        raw_bytes = base64.b64decode(req["data_base64"])
                    else:
                        raw_bytes = str(req.get("data_utf8", "")).encode("utf-8")
                    att_tag = mesh.upload_encrypted_blob(
                        sender_addr=sender_addr,
                        raw_bytes=raw_bytes,
                        mime_type=mime_type,
                        filename=filename,
                    )
                    self._send_json(200, {
                        "status": "BLOB_ENCRYPTED_AND_PINNED",
                        "attachment_tag": att_tag,
                        "content_hash": att_tag[1],
                        "mime_type": att_tag[2],
                        "size_bytes": int(att_tag[3]),
                        "iroh_uri": att_tag[4],
                        "aead_key_hex": att_tag[5],
                        "filename": att_tag[6],
                        "download_url": f"/api/v1/blob/{att_tag[1]}?key={att_tag[5]}&filename={att_tag[6]}",
                    })
                    return

                if self.path == "/api/v1/dispatch":
                    outcome = mesh.dispatch_email(
                        sender_addr=req["from"],
                        to_addr=req["to"],
                        subject=req["subject"],
                        intent=req.get("intent", "text.message"),
                        human_markdown=req.get("human_markdown", ""),
                        typed_intent=req.get("typed_intent", {}),
                        extra_tags=req.get("attachments"),
                    )
                    self._send_json(200, outcome)
                    return

                if self.path == "/api/v1/team/enroll":
                    new_node = PostboxNode(
                        handle=req["handle"],
                        org_domain=mesh.org_domain,
                        enclave_profile=req.get("enclave", "TPM2.0"),
                        role=req.get("role", "server"),
                    )
                    mesh.register_node(new_node)
                    # Add to ops-alerts broadcast team automatically if present
                    ops_addr = f"ops-alerts@{mesh.org_domain}"
                    if ops_addr in mesh.teams:
                        t = mesh.teams[ops_addr]
                        if new_node.address not in t.members:
                            t.members.append(new_node.address)
                            new_node.group_epoch_keys[ops_addr] = t.epoch_key
                    mesh.save_to_disk()
                    self._send_json(200, {
                        "status": "ENROLLED",
                        "address": new_node.address,
                        "did_key": new_node.did_key,
                        "enclave": new_node.hal.enclave_profile,
                    })
                    return

                if self.path == "/api/v1/team/revoke":
                    rev = mesh.revoke_member(req["team"], req["member"])
                    self._send_json(200, rev)
                    return

                if self.path == "/api/v1/relay/sync":
                    relay_url = req.get("relay_url", "ws://127.0.0.1:7777")
                    sender_addr = req.get("sender") or next(iter(mesh.nodes.keys()))
                    sender_node = mesh.resolve_address(sender_addr)
                    _, gift_wrap = sender_node.hal.build_and_wrap_nip59(
                        recipient_nostr_pub=sender_node.hal.nostr_pub_hex,
                        to_address=sender_addr,
                        subject="Relay Sync Heartbeat",
                        intent="server.health.ping",
                        human_markdown="Encrypted NIP-59 Gift Wrap heartbeat.",
                        typed_intent={"sync": True},
                        thread_id="th-sync",
                        ucan=sender_node.org_ucan,
                    )
                    ws_client = PublicNostrWSClient(relay_url, timeout=2.5)
                    ws_res = ws_client.publish_event(gift_wrap)
                    self._send_json(200, {
                        "gift_wrap_id": gift_wrap["id"],
                        "ephemeral_pubkey": gift_wrap["pubkey"],
                        "relay_result": ws_res,
                    })
                    return

                if self.path == "/api/v1/legacy/inbound":
                    gw = mesh.legacy_gateway
                    if gw is None:
                        self._send_json(400, {"error": "LegacySMTPGateway not attached"})
                        return
                    outcome = gw.receive_inbound_from_legacy(
                        external_from_addr=req["from"],
                        target_mimp_or_bridge_addr=req["to"],
                        subject=req["subject"],
                        body_text=req.get("body", ""),
                        dkim_passed=bool(req.get("dkim_passed", True)),
                    )
                    self._send_json(200, outcome)
                    return

                if self.path == "/api/v1/invite/create":
                    if mesh.invite_manager is None:
                        mesh.invite_manager = InviteTokenManager(mesh=mesh, http_port=self.server.server_port)
                    inv = mesh.invite_manager.create_invite(
                        suggested_handle=req.get("handle", "mobile-device"),
                        role=req.get("role", "admin"),
                        enclave=req.get("enclave", "AndroidStrongBox"),
                        ttl_seconds=int(req.get("ttl_seconds", 600)),
                        issuer_addr=req.get("issuer"),
                    )
                    self._send_json(200, inv)
                    return

                if self.path == "/api/v1/invite/redeem":
                    if mesh.invite_manager is None:
                        mesh.invite_manager = InviteTokenManager(mesh=mesh, http_port=self.server.server_port)
                    try:
                        res = mesh.invite_manager.redeem_invite(
                            token_id=req["token_id"],
                            handle_override=req.get("handle"),
                            enclave_override=req.get("enclave"),
                            client_webcrypto_p256_pub=req.get("client_webcrypto_p256_pub"),
                        )
                        self._send_json(200, res)
                    except (KeyError, PermissionError) as exc:
                        self._send_json(400, {"status": "REJECTED", "error": str(exc)})
                    return

                if self.path == "/api/v1/abundance/create_hodl_job":
                    if mesh.abundance_escrow is None:
                        mesh.abundance_escrow = AbundanceEscrowEngine(mesh=mesh)
                    task = mesh.abundance_escrow.create_hodl_job(
                        requester_addr=req.get("from") or next(iter(mesh.nodes.keys())),
                        target_addr=req.get("to", f"work-queue@{mesh.org_domain}"),
                        subject=req.get("subject", "Abundance Compute Job"),
                        task_type=req.get("task_type", "ml_inference"),
                        amount_sats=int(req.get("amount_sats", 1000)),
                        prompt_markdown=req.get("prompt_markdown", "Execute compute job under HODL escrow."),
                        spec=req.get("spec", {}),
                    )
                    self._send_json(200, task)
                    return

                if self.path == "/api/v1/abundance/settle":
                    if mesh.abundance_escrow is None:
                        mesh.abundance_escrow = AbundanceEscrowEngine(mesh=mesh)
                    try:
                        settled = mesh.abundance_escrow.settle_hodl_job(
                            task_id=req["task_id"],
                            worker_addr=req.get("worker"),
                            result_summary=req.get("result_summary", "Verified execution completed."),
                            result_metrics=req.get("result_metrics"),
                        )
                        self._send_json(200, settled)
                    except (KeyError, PermissionError, ValueError) as exc:
                        self._send_json(400, {"status": "REJECTED", "error": str(exc)})
                    return

                if self.path == "/api/v1/trustgrid/evaluate":
                    res = mesh.trust_grid.evaluate_and_classify_email(
                        sender_addr=req["from"],
                        sender_did=req.get("sender_did", "did:key:z6MkExternal"),
                        recipient_addr=req["to"],
                        subject=req.get("subject", ""),
                        intent=req.get("intent", "text.message"),
                        human_markdown=req.get("human_markdown", ""),
                        typed_intent=req.get("typed_intent", {}),
                        hardware_attested=bool(req.get("hardware_attested", True)),
                        camel_blocked=bool(req.get("camel_blocked", False)),
                        camel_reason=req.get("camel_reason", ""),
                        slashed_sats=int(req.get("slashed_sats", 0)),
                    )
                    self._send_json(200, res)
                    return

                if self.path == "/api/v1/trustgrid/alias/create":
                    alias = mesh.trust_grid.create_stealth_alias(
                        real_address=req["address"],
                        label=req.get("label", "vendor"),
                    )
                    self._send_json(200, {"alias": alias, "target": req["address"]})
                    return

                if self.path == "/api/v1/trustgrid/alias/burn":
                    res = mesh.trust_grid.burn_stealth_alias(req["alias"])
                    self._send_json(200, res)
                    return

                if self.path == "/api/v1/webhooks/register":
                    sub = mesh.webhook_registry.register(
                        target_address=req.get("address", "*"),
                        callback_url=req["callback_url"],
                        events=req.get("events"),
                    )
                    self._send_json(200, sub)
                    return

                if self.path == "/api/v1/attachments/extract":
                    from .agent_email_sdk import AttachmentStructuredExtractor

                    raw_b = (
                        base64.b64decode(req["data_base64"])
                        if "data_base64" in req
                        else str(req.get("text", "")).encode("utf-8")
                    )
                    extracted = AttachmentStructuredExtractor.extract(
                        raw_bytes=raw_b,
                        filename=req.get("filename", "attachment.txt"),
                        mime_type=req.get("mime_type", "text/plain"),
                    )
                    self._send_json(200, extracted)
                    return

                if self.path == "/api/v1/bitchat/connect":
                    mesh.bitchat_mesh.connect_ble_proximity(req["peer_a"], req["peer_b"])
                    self._send_json(200, {
                        "status": "BLE_PROXIMITY_LINKED",
                        "peer_a": req["peer_a"],
                        "peer_b": req["peer_b"],
                    })
                    return

                if self.path == "/api/v1/bitchat/send":
                    res = mesh.bitchat_mesh.send_over_ble_mesh(
                        sender_addr=req["from"],
                        recipient_addr=req["to"],
                        subject=req.get("subject", "BLE Mesh Message"),
                        intent=req.get("intent", "server.health.ping"),
                        human_markdown=req.get("human_markdown", ""),
                        typed_intent=req.get("typed_intent", {}),
                        max_hops=int(req.get("max_hops", 7)),
                    )
                    self._send_json(200, res)
                    return

                if self.path == "/api/v1/bitchat/courier_sync":
                    flushed = mesh.bitchat_mesh.sync_courier_encounter(
                        courier_addr=req["courier"],
                        encountered_addr=req["encountered"],
                    )
                    self._send_json(200, {"flushed_count": len(flushed), "delivered": flushed})
                    return

                if self.path == "/api/v1/commercial/enroll_oem":
                    res = mesh.commercial_cloud.enroll_oem_silicon_chip(
                        mimp_address=req["address"],
                        oem_vendor=req.get("oem_vendor", "Dirgha Robotics OEM"),
                        chip_model=req.get("chip_model", "ATECC608B-PLATINUM"),
                    )
                    self._send_json(200, res)
                    return

                if self.path == "/api/v1/commercial/topup_postage":
                    res = mesh.commercial_cloud.topup_enterprise_postage(
                        org_or_address=req.get("account", mesh.org_domain),
                        fiat_usd=float(req.get("fiat_usd", 10.0)),
                    )
                    self._send_json(200, res)
                    return

                if self.path == "/api/v1/commercial/compliance_bundle":
                    res = mesh.commercial_cloud.export_compliance_bundle(
                        framework=req.get("framework", "EU-CRA-AND-SOC2"),
                    )
                    self._send_json(200, res)
                    return

                if self.path == "/api/v1/privacy/configure":
                    node = mesh.resolve_address(req["address"])
                    res = node.configure_privacy_profile(
                        mode=req.get("privacy_mode", "STEALTH_BLINDED"),
                        strict_ucan_only=req.get("strict_ucan_only"),
                        pad_bucket_bytes=req.get("pad_bucket_bytes"),
                    )
                    self._send_json(200, res)
                    return

                if self.path == "/api/v1/depin/rwa/create_vault":
                    res = mesh.depin_economy.create_machine_rwa_vault(
                        machine_address=req["machine_address"],
                        rwa_ticker=req.get("rwa_ticker"),
                        operator_address=req.get("operator_address"),
                        total_shares=int(req.get("total_shares", 10_000)),
                        initial_allocations=req.get("initial_allocations"),
                    )
                    self._send_json(200, res)
                    return

                if self.path == "/api/v1/depin/rwa/verify_tier":
                    res = mesh.depin_economy.verify_rwa_shareholder_tier(
                        machine_address=req["machine_address"],
                        sender_address=req["sender_address"],
                        requested_intent=req.get("intent", "yield.statement.request"),
                    )
                    self._send_json(200, res)
                    return

                if self.path == "/api/v1/depin/service/register":
                    res = mesh.depin_economy.register_depin_service(
                        provider_address=req["provider_address"],
                        service_category=req.get("service_category", "solar_energy_kwh"),
                        unit_name=req.get("unit_name", "kWh"),
                        price_sats_per_unit=int(req.get("price_sats_per_unit", 250)),
                        max_capacity_units=float(req.get("max_capacity_units", 50.0)),
                        location_grid_ref=req.get("location_grid_ref", "IN-DL-MICROGRID-04"),
                    )
                    self._send_json(200, res)
                    return

                if self.path == "/api/v1/depin/order/execute":
                    if mesh.abundance_escrow is None:
                        mesh.abundance_escrow = AbundanceEscrowEngine(mesh=mesh)
                    res = mesh.depin_economy.execute_depin_m2m_order(
                        consumer_address=req["consumer_address"],
                        listing_id=req["listing_id"],
                        quantity_units=float(req.get("quantity_units", 1.0)),
                    )
                    self._send_json(200, res)
                    return

                self._send_json(404, {"error": "Unknown endpoint"})

        self._server = _ThreadedHTTPServer((host, port), Handler)
        self._server.limiter = limiter if limiter is not None else TokenBucketLimiter(rate=20.0, burst=100.0)
        self.host, self.port = self._server.server_address
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def start(self) -> tuple[str, int]:
        self._started = True
        self._thread.start()
        return self.host, self.port

    def stop(self) -> None:
        # shutdown() blocks forever if serve_forever() was never started.
        if getattr(self, "_started", False):
            self._server.shutdown()
        self._server.server_close()


# ---------------------------------------------------------------------------
# 3. Model Context Protocol (MCP) JSON-RPC 2.0 Server for AI Agents
# ---------------------------------------------------------------------------

class PostboxMCPServer:
    """
    Model Context Protocol (MCP) JSON-RPC 2.0 handler allowing local AI coding/ops agents
    (OpenCode, Claude Code, Cursor) to send, read, co-sign, and audit hardware-signed emails.
    """

    def __init__(self, mesh: ServerlessOrgMesh) -> None:
        self.mesh = mesh

    def handle_jsonrpc(self, request: dict[str, Any]) -> dict[str, Any]:
        req_id = request.get("id", 1)
        method = request.get("method", "")
        params = request.get("params", {})

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": [
                        {
                            "name": "postbox_send_email",
                            "description": "Send a hardware-signed MIMP email to a device or team inbox.",
                        },
                        {
                            "name": "postbox_read_inbox",
                            "description": "Read decrypted, P-256 hardware-verified messages from a node's inbox.",
                        },
                        {
                            "name": "postbox_verify_audit_chain",
                            "description": "Verify the cryptographic Merkle audit log of all hardware receipts.",
                        },
                        {
                            "name": "postbox_search_messages",
                            "description": "Search decrypted inbox/outbox threads using SQLite FTS5 & ranked semantic matching.",
                        },
                        {
                            "name": "postbox_trustgrid_evaluate",
                            "description": "Evaluate sender safety score, Gmail RETVec Unicode smuggling, and Proton PrivacyShield.",
                        },
                        {
                            "name": "postbox_bitchat_ble_send",
                            "description": "Route a hardware-signed MIMP email over the Bitchat v2.0 7-hop Bluetooth LE mesh.",
                        },
                        {
                            "name": "postbox_get_agent_card",
                            "description": "Fetch a device or agent's /.well-known/mimp-agent.json cryptographic identity card.",
                        },
                    ]
                },
            }

        if method == "tools/call":
            tool_name = params.get("name")
            args = params.get("arguments", {})
            if tool_name == "postbox_send_email":
                res = self.mesh.dispatch_email(
                    sender_addr=args["from"],
                    to_addr=args["to"],
                    subject=args["subject"],
                    intent=args.get("intent", "text.message"),
                    human_markdown=args.get("human_markdown", ""),
                    typed_intent=args.get("typed_intent", {}),
                )
                return {"jsonrpc": "2.0", "id": req_id, "result": res}

            if tool_name == "postbox_read_inbox":
                node = self.mesh.resolve_address(args["address"])
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"messages": node.storage.list_messages("inbox")},
                }

            if tool_name == "postbox_verify_audit_chain":
                ok, count, root = self.mesh.audit_storage.verify_merkle_audit_chain()
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"valid": ok, "receipt_count": count, "merkle_root": root},
                }

            if tool_name == "postbox_search_messages":
                node = self.mesh.resolve_address(args["address"])
                results = node.storage.search_messages(
                    query=args.get("query", ""),
                    box=args.get("box", "inbox"),
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"count": len(results), "results": results},
                }

            if tool_name == "postbox_trustgrid_evaluate":
                res = self.mesh.trust_grid.evaluate_and_classify_email(
                    sender_addr=args["from"],
                    sender_did=args.get("sender_did", "did:key:z6MkExternal"),
                    recipient_addr=args["to"],
                    subject=args.get("subject", ""),
                    intent=args.get("intent", "text.message"),
                    human_markdown=args.get("human_markdown", ""),
                    typed_intent=args.get("typed_intent", {}),
                    hardware_attested=bool(args.get("hardware_attested", True)),
                )
                return {"jsonrpc": "2.0", "id": req_id, "result": res}

            if tool_name == "postbox_bitchat_ble_send":
                res = self.mesh.bitchat_mesh.send_over_ble_mesh(
                    sender_addr=args["from"],
                    recipient_addr=args["to"],
                    subject=args["subject"],
                    intent=args.get("intent", "server.health.ping"),
                    human_markdown=args.get("human_markdown", ""),
                    typed_intent=args.get("typed_intent", {}),
                )
                return {"jsonrpc": "2.0", "id": req_id, "result": res}

            if tool_name == "postbox_get_agent_card":
                from .agent_email_sdk import build_agent_identity_card

                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": build_agent_identity_card(self.mesh, args["address"]),
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }
