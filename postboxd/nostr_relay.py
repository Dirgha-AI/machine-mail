"""
Step 2: Real NIP-01 Nostr Relay Server & Client (`EVENT`, `REQ`, `EOSE`, `OK`, `CLOSE`)
========================================================================================
Implements:
  - LocalNostrRelayServer: Multi-threaded TCP Nostr relay speaking canonical NIP-01 JSON arrays
    (`["EVENT", event]`, `["REQ", sub_id, filter]`, `["CLOSE", sub_id]`) and returning canonical
    relay frames (`["OK", event_id, true, ""]`, `["EVENT", sub_id, event]`, `["EOSE", sub_id]`).
    Supports replaceable events (`kind: 10051` Inbox Policy) and ephemeral/stored Gift Wraps (`kind: 1059`).
  - NostrRelayClient: Publishes and queries events from any `LocalNostrRelayServer` endpoint.
"""

from __future__ import annotations

import base64
import hashlib
import json
import socket
import socketserver
import struct
import threading
from typing import Any

from .crypto_hal import compute_event_id, curve_verify

WS_MAGIC_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

# DoS guards: a single NIP-01 frame (TCP line or WebSocket payload) may not
# exceed this size, and handshake header lines are bounded separately.
MAX_FRAME_BYTES = 1_048_576
MAX_HEADER_LINE_BYTES = 8192


def legacy_event_json(ev: dict[str, Any]) -> str:
    """Deprecated pre-NIP-01 id form: `json.dumps` defaults (', ' and ': ', ASCII-escaped).

    Kept only so events persisted before the canonical-id fix can still be ingested.
    """
    return json.dumps(
        [0, ev.get("pubkey", ""), ev.get("created_at", 0), ev.get("kind", 0), ev.get("tags", []), ev.get("content", "")]
    )


_HEX_LOWER = frozenset("0123456789abcdef")

#: NIP-17/NIP-59/NIP-MIMP inner rumor kinds that must only travel inside kind 1059.
PLAINTEXT_BLOCKED_KINDS = frozenset({13, 14, 15, 1401, 1402, 1403})


def _is_lower_hex(value: Any, length: int) -> bool:
    return (
        isinstance(value, str)
        and len(value) == length
        and all(ch in _HEX_LOWER for ch in value)
    )


def validate_event_shape(ev: Any) -> str | None:
    """Returns an error reason for a malformed event, or None if the shape is valid."""
    if not isinstance(ev, dict):
        return "invalid: event must be a JSON object"
    ev_id, pubkey, sig = ev.get("id"), ev.get("pubkey"), ev.get("sig")
    if not _is_lower_hex(ev_id, 64):
        return "invalid: id must be 64 lowercase hex characters"
    if not _is_lower_hex(pubkey, 64):
        return "invalid: pubkey must be 64 lowercase hex characters"
    if not _is_lower_hex(sig, 128):
        return "invalid: sig must be 128 lowercase hex characters"
    kind, created_at = ev.get("kind"), ev.get("created_at")
    if (
        not isinstance(kind, int)
        or isinstance(kind, bool)
        or not isinstance(created_at, int)
        or isinstance(created_at, bool)
    ):
        return "invalid: kind and created_at must be integers"
    if kind < 0 or created_at < 0:
        return "invalid: kind and created_at must be non-negative"
    if not isinstance(ev.get("content"), str) or not isinstance(ev.get("tags"), list):
        return "invalid: content must be a string and tags a list"
    for tag in ev["tags"]:
        if not isinstance(tag, list) or not all(isinstance(item, str) for item in tag):
            return "invalid: each tag must be a list of strings"
    return None


def _matches_filter(event: dict[str, Any], flt: dict[str, Any]) -> bool:
    if "ids" in flt and event.get("id") not in flt["ids"]:
        return False
    if "kinds" in flt and event.get("kind") not in flt["kinds"]:
        return False
    if "authors" in flt and event.get("pubkey") not in flt["authors"]:
        return False
    if "since" in flt and int(event.get("created_at", 0)) < int(flt["since"]):
        return False
    if "until" in flt and int(event.get("created_at", 0)) > int(flt["until"]):
        return False
    # Check tag filters like "#p", "#e", "#d"
    for k, v in flt.items():
        if k.startswith("#") and len(k) == 2:
            tag_name = k[1]
            event_tag_vals = {t[1] for t in event.get("tags", []) if len(t) >= 2 and t[0] == tag_name}
            if not event_tag_vals.intersection(set(v)):
                return False
    return True


class _NostrRelayHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        relay: LocalNostrRelayServer = self.server.relay  # type: ignore[attr-defined]
        self._ws_mode = False

        try:
            first_raw = self.rfile.readline(MAX_FRAME_BYTES + 1)
        except (ConnectionResetError, BrokenPipeError, OSError):
            return
        if not first_raw or len(first_raw) > MAX_FRAME_BYTES:
            return

        first_line = first_raw.decode("utf-8", errors="replace").strip()
        if first_line.upper().startswith("GET "):
            # RFC 6455 HTTP/1.1 WebSocket Upgrade Handshake
            sec_key = ""
            while True:
                hdr_raw = self.rfile.readline(MAX_HEADER_LINE_BYTES)
                if not hdr_raw or hdr_raw in (b"\r\n", b"\n"):
                    break
                hdr_line = hdr_raw.decode("utf-8", errors="replace").strip()
                if hdr_line.lower().startswith("sec-websocket-key:"):
                    sec_key = hdr_line.split(":", 1)[1].strip()
            accept_val = base64.b64encode(
                hashlib.sha1((sec_key + WS_MAGIC_GUID).encode("ascii")).digest()
            ).decode("ascii")
            handshake_resp = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept_val}\r\n\r\n"
            )
            self.wfile.write(handshake_resp.encode("ascii"))
            self.wfile.flush()
            self._ws_mode = True
            while True:
                msg_text = self._recv_ws_frame()
                if msg_text is None:
                    break
                self._process_nip01_text(relay, msg_text)
        else:
            # Raw TCP line-delimited NIP-01 mode
            if first_line:
                self._process_nip01_text(relay, first_line)
            while True:
                try:
                    raw = self.rfile.readline(MAX_FRAME_BYTES + 1)
                except (ConnectionResetError, BrokenPipeError, OSError):
                    break
                if not raw or len(raw) > MAX_FRAME_BYTES:
                    break
                line = raw.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                self._process_nip01_text(relay, line)

    def _process_nip01_text(self, relay: LocalNostrRelayServer, line: str) -> None:
        try:
            frame = json.loads(line)
        except json.JSONDecodeError:
            self._send(["NOTICE", "error: invalid JSON frame"])
            return

        if not isinstance(frame, list) or not frame:
            return

        verb = frame[0]
        if verb == "EVENT" and len(frame) >= 2:
            ev = frame[1]
            ok, reason = relay.ingest_event(ev)
            self._send(["OK", ev.get("id", ""), ok, reason])
        elif verb == "REQ" and len(frame) >= 3:
            sub_id = str(frame[1])
            filters = frame[2:]
            matches = relay.query_events(filters)
            for ev in matches:
                self._send(["EVENT", sub_id, ev])
            self._send(["EOSE", sub_id])
        elif verb == "CLOSE" and len(frame) >= 2:
            self._send(["CLOSED", str(frame[1]), ""])

    def _recv_ws_frame(self) -> str | None:
        try:
            first2 = self.rfile.read(2)
            if len(first2) < 2:
                return None
            b0, b1 = first2[0], first2[1]
            opcode = b0 & 0x0F
            if opcode == 0x08:  # Close frame
                return None
            masked = bool(b1 & 0x80)
            length = b1 & 0x7F
            if length == 126:
                ext = self.rfile.read(2)
                if len(ext) < 2:
                    return None
                (length,) = struct.unpack(">H", ext)
            elif length == 127:
                ext = self.rfile.read(8)
                if len(ext) < 8:
                    return None
                (length,) = struct.unpack(">Q", ext)
            if length > MAX_FRAME_BYTES:
                return None
            mask_key = self.rfile.read(4) if masked else b""
            payload = bytearray(self.rfile.read(length))
            if len(payload) < length:
                return None
            if masked and len(mask_key) == 4:
                for i in range(length):
                    payload[i] ^= mask_key[i & 3]
            return bytes(payload).decode("utf-8", errors="replace")
        except (ConnectionResetError, BrokenPipeError, OSError):
            return None

    def _send(self, frame: list[Any]) -> None:
        text = json.dumps(frame, separators=(",", ":"))
        if getattr(self, "_ws_mode", False):
            data = text.encode("utf-8")
            header = bytearray([0x81])
            n = len(data)
            if n < 126:
                header.append(n)
            elif n < 65536:
                header.append(126)
                header.extend(struct.pack(">H", n))
            else:
                header.append(127)
                header.extend(struct.pack(">Q", n))
            self.wfile.write(bytes(header) + data)
            self.wfile.flush()
        else:
            self.wfile.write((text + "\n").encode("utf-8"))
            self.wfile.flush()


class _ThreadedNostrTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True
    limiter = None  # TokenBucketLimiter, set by LocalNostrRelayServer

    def verify_request(self, request: Any, client_address: Any) -> bool:
        if self.limiter is not None and not self.limiter.allow(str(client_address[0])):
            return False
        return super().verify_request(request, client_address)


class LocalNostrRelayServer:
    """
    In-memory / SQLite-compatible NIP-01 Nostr Relay Server for storing kind:1059 Gift Wraps
    and kind:10051 replaceable Machine Inbox Policies.
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        limiter: Any = None,
        policy: Any = None,
    ) -> None:
        from .ratelimit import TokenBucketLimiter

        # Optional policy hook (ported from nostr-mail-bridge's plugin model):
        # policy(event) -> (accept: bool, reason: str). Runs after id/signature
        # validation, before storage - the place to enforce postage/reputation.
        self.policy = policy
        self._lock = threading.Lock()
        self.events: dict[str, dict[str, Any]] = {}
        self._server = _ThreadedNostrTCPServer((host, port), _NostrRelayHandler)
        self._server.limiter = limiter if limiter is not None else TokenBucketLimiter(rate=10.0, burst=50.0)
        self._server.relay = self  # type: ignore[attr-defined]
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

    def ingest_event(self, ev: dict[str, Any]) -> tuple[bool, str]:
        shape_error = validate_event_shape(ev)
        if shape_error:
            return False, shape_error

        ev_id = ev.get("id", "")
        pubkey = ev.get("pubkey", "")
        sig = ev.get("sig", "")
        kind = int(ev.get("kind", -1))

        if kind == 13:
            return False, "blocked: NIP-59 Seal must be wrapped in kind:1059"
        if kind in (14, 15):
            return False, "blocked: NIP-17 inner rumors must be wrapped in kind:1059"
        if kind in (1401, 1402, 1403):
            return False, "blocked: NIP-MIMP inner rumors must be wrapped in kind:1059 or a group epoch message"

        legacy_id_form = False
        if compute_event_id(ev) != ev_id:
            # Pre-fix events were persisted with a non-canonical id (json.dumps defaults).
            # Accept them for backward compatibility, but flag the deprecated form.
            if hashlib.sha256(legacy_event_json(ev).encode("utf-8")).hexdigest() != ev_id:
                return False, "invalid: event id does not match its content"
            legacy_id_form = True

        if not curve_verify(pubkey, ev_id, sig, "secp256k1"):
            return False, "invalid: secp256k1 signature verification failed"

        if self.policy is not None:
            accepted, reason = self.policy(ev)
            if not accepted:
                return False, f"blocked by policy: {reason}"

        with self._lock:
            # NIP-01 Replaceable event range (10000 <= kind < 20000, e.g., kind: 10051)
            if 10000 <= kind < 20000:
                stale_ids = [
                    eid for eid, existing in self.events.items()
                    if existing.get("pubkey") == pubkey and existing.get("kind") == kind
                ]
                for sid in stale_ids:
                    del self.events[sid]
            self.events[ev_id] = ev
        return True, "ok (legacy id form; deprecated)" if legacy_id_form else ""

    def query_events(self, filters: list[dict[str, Any]]) -> list[dict[str, Any]]:
        with self._lock:
            snapshot = list(self.events.values())
        matched: dict[str, dict[str, Any]] = {}
        for ev in snapshot:
            if any(_matches_filter(ev, flt) for flt in filters):
                matched[ev["id"]] = ev
        return sorted(matched.values(), key=lambda x: int(x.get("created_at", 0)))


class NostrRelayClient:
    """NIP-01 client that publishes and queries events against a LocalNostrRelayServer."""

    def __init__(self, host: str, port: int, timeout: float = 5.0) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout

    def publish_event(self, event: dict[str, Any]) -> tuple[bool, str]:
        with socket.create_connection((self.host, self.port), timeout=self.timeout) as sock:
            f = sock.makefile("rw", encoding="utf-8", newline="\n")
            f.write(json.dumps(["EVENT", event]) + "\n")
            f.flush()
            reply = json.loads(f.readline())
            # ["OK", event_id, true/false, message]
            return bool(reply[2]), str(reply[3])

    def query(self, sub_id: str, *filters: dict[str, Any]) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        with socket.create_connection((self.host, self.port), timeout=self.timeout) as sock:
            f = sock.makefile("rw", encoding="utf-8", newline="\n")
            req_frame: list[Any] = ["REQ", sub_id, *filters]
            f.write(json.dumps(req_frame) + "\n")
            f.flush()
            while True:
                line = f.readline()
                if not line:
                    break
                frame = json.loads(line)
                if frame[0] == "EVENT" and frame[1] == sub_id:
                    events.append(frame[2])
                elif frame[0] == "EOSE" and frame[1] == sub_id:
                    break
            f.write(json.dumps(["CLOSE", sub_id]) + "\n")
            f.flush()
        return events
