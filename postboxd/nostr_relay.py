"""
NIP-01 Nostr Relay Server & Client (relay completeness slice)
=============================================================
Implements:
  - LocalNostrRelayServer: Multi-threaded TCP/WebSocket Nostr relay speaking
    canonical NIP-01 JSON arrays (`EVENT`, `REQ`, `EOSE`, `OK`, `CLOSE`) plus:
      * NIP-11 relay information document over HTTP GET (`Accept: application/nostr+json`)
      * NIP-42 `AUTH` challenge + signed kind:22242 verification with per-connection
        authentication state and optional policy hooks
      * NIP-45 `COUNT`
      * NIP-09 kind:5 delete requests (author-scoped `e` / `a` tags + tombstones)
      * NIP-40 expiration tags (reject expired on ingest, purge/omit on query)
      * Live subscriptions after `EOSE` (new matching events pushed to open subs)
      * Replaceable (`0`, `3`, `10000-19999`), addressable (`30000-39999`) and
        ephemeral (`20000-29999`) kind ranges
      * NIP-65 relay-list (`kind: 10002`) parse/build/query helpers
      * Optional NIP-86 management JSON-RPC over HTTP POST
      * Optional SQLite persistence for events and deletion tombstones
  - NostrRelayClient: Publishes and queries events from any
    `LocalNostrRelayServer` endpoint (optionally authenticating with NIP-42).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import inspect
import json
import secrets
import select
import socket
import socketserver
import sqlite3
import struct
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Sequence
from urllib.parse import urlparse

from .crypto_hal import compute_event_id, curve_sign, curve_verify, derive_pub

WS_MAGIC_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

# DoS guards: a single NIP-01 frame (TCP line or WebSocket payload) may not
# exceed this size, and handshake header lines are bounded separately.
MAX_FRAME_BYTES = 1_048_576
MAX_HEADER_LINE_BYTES = 8192

AUTH_KIND = 22242
AUTH_MAX_AGE_SECONDS = 600
RELAY_LIST_KIND = 10002
DELETE_KIND = 5
DEFAULT_MAX_SUBSCRIPTIONS = 32
DEFAULT_MAX_FILTERS = 16
DEFAULT_MAX_LIMIT = 500

DEFAULT_SUPPORTED_NIPS = (1, 9, 11, 40, 42, 45, 65)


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


@dataclass(frozen=True)
class IngestDecision:
    """Result of a relay ingest: OK-message fields plus the HTTP-style status.

    ``status_code`` is ``429`` (rate limited, ``retry_after`` seconds) or
    ``421`` (banned/blocked); the OK message reason carries the matching
    NIP-01 ``rate-limited:`` / ``blocked:`` machine prefix.
    """

    allowed: bool
    reason: str = ""
    status_code: int | None = None
    retry_after: float = 0.0

    def as_tuple(self) -> tuple[bool, str]:
        return self.allowed, self.reason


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


def is_replaceable_kind(kind: int) -> bool:
    """NIP-01 replaceable kinds: 0, 3 and 10000 <= kind < 20000."""
    return kind in (0, 3) or 10000 <= kind < 20000


def is_ephemeral_kind(kind: int) -> bool:
    """NIP-01 ephemeral kinds: 20000 <= kind < 30000 (not stored)."""
    return 20000 <= kind < 30000


def is_addressable_kind(kind: int) -> bool:
    """NIP-01 addressable (parameterized replaceable) kinds: 30000 <= kind < 40000."""
    return 30000 <= kind < 40000


def event_d_tag(ev: dict[str, Any]) -> str:
    """Return the first `d` tag value of an event, or "" when absent."""
    for tag in ev.get("tags", []):
        if isinstance(tag, list) and len(tag) >= 2 and tag[0] == "d" and isinstance(tag[1], str):
            return tag[1]
    return ""


def _expiration_from_tags(tags: Any) -> tuple[int | None, str | None]:
    """Parse a NIP-40 expiration tag -> (timestamp, error)."""
    if not isinstance(tags, list):
        return None, "invalid: tags must be a list"
    found: list[Any] = []
    for tag in tags:
        if isinstance(tag, list) and tag and tag[0] == "expiration":
            found.append(tag)
    if not found:
        return None, None
    if len(found) > 1:
        return None, "invalid: multiple expiration tags"
    tag = found[0]
    if len(tag) != 2 or not isinstance(tag[1], str) or not tag[1].isdigit():
        return None, "invalid: malformed expiration tag"
    return int(tag[1]), None


def event_expiration(ev: dict[str, Any]) -> int | None:
    """Return the event's NIP-40 expiration timestamp, or None if absent/malformed."""
    exp, err = _expiration_from_tags(ev.get("tags", []))
    return exp if err is None else None


def parse_addressable_coord(value: Any) -> tuple[int, str, str] | None:
    """Parse a NIP-01/NIP-09 `a` tag coordinate `<kind>:<pubkey>:<d>`."""
    if not isinstance(value, str):
        return None
    parts = value.split(":", 2)
    if len(parts) != 3:
        return None
    kind_s, pubkey, d_tag = parts
    if not kind_s.isdigit():
        return None
    if len(pubkey) != 64:
        return None
    return int(kind_s), pubkey, d_tag


def _matches_filter(event: dict[str, Any], flt: dict[str, Any]) -> bool:
    if not isinstance(flt, dict):
        return False
    if "ids" in flt:
        ids = flt["ids"]
        if not isinstance(ids, list) or event.get("id") not in ids:
            return False
    if "kinds" in flt:
        kinds = flt["kinds"]
        if not isinstance(kinds, list) or event.get("kind") not in kinds:
            return False
    if "authors" in flt:
        authors = flt["authors"]
        if not isinstance(authors, list) or event.get("pubkey") not in authors:
            return False
    if "since" in flt:
        try:
            if int(event.get("created_at", 0)) < int(flt["since"]):
                return False
        except (TypeError, ValueError):
            return False
    if "until" in flt:
        try:
            if int(event.get("created_at", 0)) > int(flt["until"]):
                return False
        except (TypeError, ValueError):
            return False
    # Check tag filters like "#p", "#e", "#d"
    for k, v in flt.items():
        if isinstance(k, str) and k.startswith("#") and len(k) == 2:
            if not isinstance(v, list):
                return False
            tag_name = k[1]
            event_tag_vals = {
                t[1] for t in event.get("tags", []) if isinstance(t, list) and len(t) >= 2 and t[0] == tag_name
            }
            if not event_tag_vals.intersection(set(v)):
                return False
    return True


# ---------------------------------------------------------------------------
# NIP-65 relay-list helpers
# ---------------------------------------------------------------------------


def build_nip65_relay_list_tags(relays: Iterable[Any]) -> list[list[str]]:
    """Build NIP-65 `r` tags from relay URLs or dicts/tuples with read/write markers.

    Accepted entries:
      * ``"wss://relay.example"`` -> both read and write (no marker)
      * ``{"url": "...", "marker": "read"|"write"}``
      * ``{"url": "...", "read": True, "write": False}``
      * ``("wss://relay.example", "read")``
    """
    tags: list[list[str]] = []
    for entry in relays:
        marker = ""
        if isinstance(entry, str):
            url = entry
        elif isinstance(entry, dict):
            url = entry.get("url", entry.get("relay", ""))
            if entry.get("marker") is not None:
                marker = str(entry.get("marker") or "")
            else:
                read = bool(entry.get("read", True))
                write = bool(entry.get("write", True))
                if read and not write:
                    marker = "read"
                elif write and not read:
                    marker = "write"
        elif isinstance(entry, (list, tuple)) and len(entry) >= 1:
            url = entry[0]
            marker = str(entry[1]) if len(entry) >= 2 and entry[1] is not None else ""
        else:
            raise ValueError(f"unsupported relay-list entry: {entry!r}")
        if not isinstance(url, str) or not url:
            raise ValueError("relay URL must be a non-empty string")
        if marker not in ("", "read", "write"):
            raise ValueError(f"invalid NIP-65 marker: {marker!r}")
        tags.append(["r", url, marker] if marker else ["r", url])
    return tags


def parse_nip65_relay_list(event: Any) -> dict[str, Any]:
    """Parse a NIP-65 `kind: 10002` relay-list event into read/write relay sets."""
    if not isinstance(event, dict) or event.get("kind") != RELAY_LIST_KIND:
        raise ValueError("expected a kind:10002 relay-list event")
    relays: list[dict[str, Any]] = []
    seen: dict[str, dict[str, Any]] = {}
    for tag in event.get("tags", []):
        if not isinstance(tag, list) or len(tag) < 2 or tag[0] != "r":
            continue
        url = tag[1]
        if not isinstance(url, str) or not url:
            continue
        marker = tag[2] if len(tag) >= 3 and isinstance(tag[2], str) else ""
        if marker not in ("", "read", "write"):
            raise ValueError(f"invalid NIP-65 marker: {marker!r}")
        entry = seen.get(url)
        if entry is None:
            entry = {"url": url, "read": False, "write": False}
            seen[url] = entry
            relays.append(entry)
        if marker in ("", "read"):
            entry["read"] = True
        if marker in ("", "write"):
            entry["write"] = True
    return {
        "pubkey": event.get("pubkey", ""),
        "created_at": int(event.get("created_at", 0)),
        "relays": relays,
        "read": [r["url"] for r in relays if r["read"]],
        "write": [r["url"] for r in relays if r["write"]],
    }


def build_relay_list_event(
    priv_hex: str,
    relays: Iterable[Any],
    created_at: int | None = None,
) -> dict[str, Any]:
    """Build and sign a NIP-65 `kind: 10002` relay-list event."""
    ev: dict[str, Any] = {
        "pubkey": derive_pub(priv_hex, "secp256k1"),
        "created_at": int(time.time() if created_at is None else created_at),
        "kind": RELAY_LIST_KIND,
        "tags": build_nip65_relay_list_tags(relays),
        "content": "",
    }
    ev["id"] = compute_event_id(ev)
    ev["sig"] = curve_sign(priv_hex, ev["id"], "secp256k1")
    return ev


def build_auth_event(
    priv_hex: str,
    challenge: str,
    relay_url: str,
    created_at: int | None = None,
) -> dict[str, Any]:
    """Build and sign a NIP-42 `kind: 22242` AUTH event."""
    ev: dict[str, Any] = {
        "pubkey": derive_pub(priv_hex, "secp256k1"),
        "created_at": int(time.time() if created_at is None else created_at),
        "kind": AUTH_KIND,
        "tags": [["relay", relay_url], ["challenge", challenge]],
        "content": "",
    }
    ev["id"] = compute_event_id(ev)
    ev["sig"] = curve_sign(priv_hex, ev["id"], "secp256k1")
    return ev


# ---------------------------------------------------------------------------
# Optional SQLite persistence for relay events and tombstones
# ---------------------------------------------------------------------------


class NostrSQLiteStore:
    """Small SQLite write-through store for relay events, tombstones and admin entries."""

    def __init__(self, db_path: str) -> None:
        self.db_path = str(db_path)
        self._lock = threading.Lock()
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        try:
            self.conn.execute("PRAGMA journal_mode=WAL")
        except sqlite3.OperationalError:
            pass
        self.conn.execute("PRAGMA busy_timeout=5000")
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self.conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS relay_events (
                    id TEXT PRIMARY KEY,
                    pubkey TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    kind INTEGER NOT NULL,
                    tags_json TEXT NOT NULL,
                    content TEXT NOT NULL,
                    raw_json TEXT NOT NULL,
                    expiration INTEGER
                );
                CREATE TABLE IF NOT EXISTS relay_deleted_events (
                    id TEXT NOT NULL,
                    pubkey TEXT NOT NULL,
                    deleted_at INTEGER NOT NULL,
                    PRIMARY KEY (id, pubkey)
                );
                CREATE TABLE IF NOT EXISTS relay_deleted_coords (
                    pubkey TEXT NOT NULL,
                    kind INTEGER NOT NULL,
                    d_tag TEXT NOT NULL,
                    deleted_at INTEGER NOT NULL,
                    PRIMARY KEY (pubkey, kind, d_tag)
                );
                CREATE TABLE IF NOT EXISTS relay_admin (
                    entry_type TEXT NOT NULL,
                    key TEXT NOT NULL,
                    reason TEXT NOT NULL DEFAULT '',
                    PRIMARY KEY (entry_type, key)
                );
                """
            )
            self.conn.commit()

    def load_events(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute("SELECT raw_json FROM relay_events ORDER BY created_at ASC").fetchall()
        events: list[dict[str, Any]] = []
        for row in rows:
            try:
                ev = json.loads(row["raw_json"])
            except (TypeError, ValueError):
                continue
            if isinstance(ev, dict):
                events.append(ev)
        return events

    def upsert_event(self, ev: dict[str, Any], expiration: int | None) -> None:
        raw = json.dumps(ev, separators=(",", ":"), ensure_ascii=False)
        with self._lock:
            self.conn.execute(
                """
                INSERT INTO relay_events (id, pubkey, created_at, kind, tags_json, content, raw_json, expiration)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    pubkey=excluded.pubkey, created_at=excluded.created_at, kind=excluded.kind,
                    tags_json=excluded.tags_json, content=excluded.content, raw_json=excluded.raw_json,
                    expiration=excluded.expiration
                """,
                (
                    str(ev.get("id", "")),
                    str(ev.get("pubkey", "")),
                    int(ev.get("created_at", 0)),
                    int(ev.get("kind", 0)),
                    json.dumps(ev.get("tags", []), separators=(",", ":"), ensure_ascii=False),
                    str(ev.get("content", "")),
                    raw,
                    expiration,
                ),
            )
            self.conn.commit()

    def delete_event(self, ev_id: str) -> None:
        with self._lock:
            self.conn.execute("DELETE FROM relay_events WHERE id = ?", (ev_id,))
            self.conn.commit()

    def load_deleted_ids(self) -> dict[tuple[str, str], int]:
        with self._lock:
            rows = self.conn.execute("SELECT id, pubkey, deleted_at FROM relay_deleted_events").fetchall()
        return {(str(r["id"]), str(r["pubkey"])): int(r["deleted_at"]) for r in rows}

    def load_deleted_coords(self) -> dict[tuple[str, int, str], int]:
        with self._lock:
            rows = self.conn.execute("SELECT pubkey, kind, d_tag, deleted_at FROM relay_deleted_coords").fetchall()
        return {(str(r["pubkey"]), int(r["kind"]), str(r["d_tag"])): int(r["deleted_at"]) for r in rows}

    def add_deleted_id(self, ev_id: str, pubkey: str, deleted_at: int) -> None:
        with self._lock:
            self.conn.execute(
                """
                INSERT INTO relay_deleted_events (id, pubkey, deleted_at) VALUES (?, ?, ?)
                ON CONFLICT(id, pubkey) DO UPDATE SET deleted_at = MAX(deleted_at, excluded.deleted_at)
                """,
                (ev_id, pubkey, int(deleted_at)),
            )
            self.conn.commit()

    def add_deleted_coord(self, pubkey: str, kind: int, d_tag: str, deleted_at: int) -> None:
        with self._lock:
            self.conn.execute(
                """
                INSERT INTO relay_deleted_coords (pubkey, kind, d_tag, deleted_at) VALUES (?, ?, ?, ?)
                ON CONFLICT(pubkey, kind, d_tag) DO UPDATE SET deleted_at = MAX(deleted_at, excluded.deleted_at)
                """,
                (pubkey, int(kind), d_tag, int(deleted_at)),
            )
            self.conn.commit()

    def load_admin_entries(self) -> list[tuple[str, str, str]]:
        with self._lock:
            rows = self.conn.execute("SELECT entry_type, key, reason FROM relay_admin").fetchall()
        return [(str(r["entry_type"]), str(r["key"]), str(r["reason"])) for r in rows]

    def set_admin_entry(self, entry_type: str, key: str, reason: str) -> None:
        with self._lock:
            self.conn.execute(
                """
                INSERT INTO relay_admin (entry_type, key, reason) VALUES (?, ?, ?)
                ON CONFLICT(entry_type, key) DO UPDATE SET reason=excluded.reason
                """,
                (entry_type, key, reason),
            )
            self.conn.commit()

    def delete_admin_entry(self, entry_type: str, key: str) -> None:
        with self._lock:
            self.conn.execute("DELETE FROM relay_admin WHERE entry_type = ? AND key = ?", (entry_type, key))
            self.conn.commit()

    def close(self) -> None:
        with self._lock:
            try:
                self.conn.close()
            except sqlite3.Error:
                pass


# ---------------------------------------------------------------------------
# Relay handlers
# ---------------------------------------------------------------------------



def _call_policy_hook(fn: Any, ev: dict[str, Any], auth_pubkey: str | None) -> tuple[bool, str]:
    """Call a policy hook with (event) or (event, auth_pubkey) depending on its signature."""
    try:
        sig = inspect.signature(fn)
        params = list(sig.parameters.values())
        positional = [
            p for p in params if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)
        ]
        if any(p.kind == p.VAR_POSITIONAL for p in params) or len(positional) >= 2:
            return fn(ev, auth_pubkey)
    except (TypeError, ValueError):
        pass
    return fn(ev)


class _NostrRelayHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        relay: LocalNostrRelayServer = self.server.relay  # type: ignore[attr-defined]
        self._ws_mode = False
        client_ip = str(self.client_address[0])
        self._client_ip = client_ip
        self._challenge = secrets.token_hex(32)
        self._challenge_sent = False
        self._authed_pubkey: str | None = None
        self._subs: dict[str, dict[str, Any]] = {}
        self._send_lock = threading.Lock()
        relay._register_connection(self)
        try:
            # If the client connects and waits (raw TCP NIP-42 style), offer the
            # challenge proactively. HTTP/WebSocket clients send their request
            # line immediately, so they are detected before any AUTH frame.
            try:
                ready, _, _ = select.select([self.connection], [], [], 0.05)
            except (OSError, ValueError):
                ready = [self.connection]
            if not ready:
                self._send_raw(["AUTH", self._challenge])
                self._challenge_sent = True
            try:
                first_raw = self.rfile.readline(MAX_FRAME_BYTES + 1)
            except (ConnectionResetError, BrokenPipeError, OSError):
                return
            if not first_raw or len(first_raw) > MAX_FRAME_BYTES:
                return
            first_line = first_raw.decode("utf-8", errors="replace").strip()
            method = first_line.split(" ", 1)[0].upper() if first_line else ""
            if method in ("GET", "POST", "OPTIONS"):
                self._handle_http(relay, method, first_line)
                return
            # Raw TCP line-delimited NIP-01 mode
            if not self._challenge_sent:
                self._send_raw(["AUTH", self._challenge])
                self._challenge_sent = True
            if first_line:
                self._process_nip01_text(relay, first_line, client_ip)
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
                self._process_nip01_text(relay, line, client_ip)
        except (ConnectionResetError, BrokenPipeError, OSError):
            return
        finally:
            relay._unregister_connection(self)
            with self._send_lock:
                self._subs.clear()

    # ---- HTTP: NIP-11 information document & optional NIP-86 admin ---------
    def _read_http_headers(self) -> dict[str, str]:
        headers: dict[str, str] = {}
        while True:
            raw = self.rfile.readline(MAX_HEADER_LINE_BYTES)
            if not raw or raw in (b"\r\n", b"\n"):
                break
            line = raw.decode("utf-8", errors="replace").strip()
            if ":" in line:
                key, value = line.split(":", 1)
                headers[key.strip().lower()] = value.strip()
        return headers

    def _send_http(self, status: str, headers: dict[str, str], body: bytes) -> None:
        lines = [f"HTTP/1.1 {status}"]
        for key, value in headers.items():
            lines.append(f"{key}: {value}")
        lines.append(f"Content-Length: {len(body)}")
        lines.append("Connection: close")
        raw = ("\r\n".join(lines) + "\r\n\r\n").encode("latin1") + body
        self.wfile.write(raw)
        self.wfile.flush()

    def _handle_http(self, relay: LocalNostrRelayServer, method: str, request_line: str) -> None:
        headers = self._read_http_headers()
        if method == "OPTIONS":
            self._send_http(
                "204 No Content",
                {
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
                    "Access-Control-Allow-Headers": "Accept, Content-Type, Authorization, X-Admin-Token",
                },
                b"",
            )
            return
        if method == "POST":
            self._handle_admin_post(relay, headers)
            return
        # RFC 6455 HTTP/1.1 WebSocket Upgrade Handshake
        upgrade = headers.get("upgrade", "").lower()
        sec_key = headers.get("sec-websocket-key", "")
        if upgrade == "websocket" or sec_key:
            if not sec_key:
                self._send_http("400 Bad Request", {"Content-Type": "text/plain"}, b"missing Sec-WebSocket-Key")
                return
            admission = relay.admit_connection(self._client_ip)
            if not admission.allowed:
                self._write_http_denial(admission)
                return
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
            if not self._challenge_sent:
                self._send_raw(["AUTH", self._challenge])
                self._challenge_sent = True
            while True:
                msg_text = self._recv_ws_frame()
                if msg_text is None:
                    break
                self._process_nip01_text(relay, msg_text)
            return
        # NIP-11 relay information document
        body = json.dumps(relay.nip11_info(), indent=2, ensure_ascii=False).encode("utf-8")
        self._send_http(
            "200 OK",
            {
                "Content-Type": "application/nostr+json",
                "Access-Control-Allow-Origin": "*",
            },
            body,
        )

    def _handle_admin_post(self, relay: LocalNostrRelayServer, headers: dict[str, str]) -> None:
        if not relay.admin_enabled:
            self._send_http(
                "404 Not Found",
                {"Content-Type": "application/json", "Access-Control-Allow-Origin": "*"},
                b'{"error":"management API is not enabled"}',
            )
            return
        auth = headers.get("authorization", "")
        token = ""
        if auth.lower().startswith("bearer "):
            token = auth[7:].strip()
        elif auth.lower().startswith("basic "):
            try:
                decoded = base64.b64decode(auth[6:].strip()).decode("utf-8", errors="replace")
            except Exception:
                decoded = ""
            user, _, password = decoded.partition(":")
            if password and hmac.compare_digest(password, str(relay.admin_token)):
                token = password
            elif user and hmac.compare_digest(user, str(relay.admin_token)):
                token = user
        elif headers.get("x-admin-token"):
            token = headers["x-admin-token"]
        if not token or not hmac.compare_digest(token, str(relay.admin_token)):
            self._send_http(
                "401 Unauthorized",
                {"Content-Type": "application/json", "Access-Control-Allow-Origin": "*"},
                b'{"error":"unauthorized"}',
            )
            return
        try:
            length = int(headers.get("content-length", "0") or "0")
        except ValueError:
            length = 0
        if length < 0 or length > MAX_FRAME_BYTES:
            self._send_http("413 Payload Too Large", {"Content-Type": "application/json"}, b'{"error":"payload too large"}')
            return
        raw_body = self.rfile.read(length) if length else b""
        try:
            req = json.loads(raw_body.decode("utf-8")) if raw_body else {}
            if not isinstance(req, dict):
                raise ValueError("request must be a JSON object")
            rpc_method = req.get("method")
            params = req.get("params", [])
            if not isinstance(rpc_method, str) or not isinstance(params, list):
                raise ValueError("invalid JSON-RPC request")
            result = relay.handle_admin_rpc(rpc_method, params)
            resp = {"jsonrpc": "2.0", "id": req.get("id"), "result": result}
            body = json.dumps(resp, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            self._send_http(
                "200 OK",
                {"Content-Type": "application/json", "Access-Control-Allow-Origin": "*"},
                body,
            )
        except Exception as exc:  # JSON-RPC error response
            resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32601, "message": str(exc)},
            }
            body = json.dumps(resp, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            self._send_http(
                "200 OK",
                {"Content-Type": "application/json", "Access-Control-Allow-Origin": "*"},
                body,
            )

    # ---- NIP-01 / 42 / 45 frame dispatch ----------------------------------
    def _write_http_denial(self, admission: Any) -> None:
        """Send a plain HTTP 429/421 response for a denied WebSocket upgrade."""
        status = admission.http_status_line() or "429 Too Many Requests"
        lines = [f"HTTP/1.1 {status}", "Connection: close", "Content-Length: 0"]
        for name, value in admission.headers().items():
            lines.append(f"{name}: {value}")
        try:
            self.wfile.write(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
            self.wfile.flush()
        except OSError:
            pass

    def _process_nip01_text(
        self, relay: LocalNostrRelayServer, line: str, ip: str | None = None
    ) -> None:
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
            decision = relay.ingest_event_ex(ev, auth_pubkey=self._authed_pubkey, ip=ip)
            ev_id = ev.get("id", "") if isinstance(ev, dict) else ""
            self._send(["OK", ev_id, decision.allowed, decision.reason])
        elif verb == "AUTH" and len(frame) >= 2:
            ev = frame[1]
            ok, reason, pubkey = relay.verify_auth_event(ev, self._challenge)
            ev_id = ev.get("id", "") if isinstance(ev, dict) else ""
            if ok and pubkey:
                self._authed_pubkey = pubkey
            self._send(["OK", ev_id, ok, reason])
        elif verb == "REQ" and len(frame) >= 3:
            sub_id = str(frame[1])
            filters = [f for f in frame[2:] if isinstance(f, dict)][: relay.max_filters]
            if not filters:
                self._send(["CLOSED", sub_id, "invalid: no valid filters"])
                return
            if relay.require_auth and not self._authed_pubkey:
                self._send(["CLOSED", sub_id, "auth-required: authentication required"])
                return
            with self._send_lock:
                if sub_id not in self._subs and len(self._subs) >= relay.max_subscriptions:
                    self._send_raw(["CLOSED", sub_id, "error: too many subscriptions"])
                    return
                with relay._lock:
                    relay._purge_expired_locked()
                    matches = relay._query_locked(filters)
                    self._subs[sub_id] = {"filters": filters, "sent_ids": set()}
                    sub = self._subs[sub_id]
                    for ev in matches:
                        sub["sent_ids"].add(ev["id"])
                for ev in matches:
                    self._send_raw(["EVENT", sub_id, ev])
                self._send_raw(["EOSE", sub_id])
        elif verb == "CLOSE" and len(frame) >= 2:
            sub_id = str(frame[1])
            with self._send_lock:
                self._subs.pop(sub_id, None)
            self._send(["CLOSED", sub_id, ""])
        elif verb == "COUNT" and len(frame) >= 3:
            sub_id = str(frame[1])
            filters = [f for f in frame[2:] if isinstance(f, dict)][: relay.max_filters]
            if relay.require_auth and not self._authed_pubkey:
                self._send(["CLOSED", sub_id, "auth-required: authentication required"])
                return
            count = relay.count_events(filters) if filters else 0
            self._send(["COUNT", sub_id, {"count": count}])
        elif verb in ("NEG-OPEN", "NEG-MSG", "NEG-CLOSE"):
            if relay.negentropy_hook is not None and verb == "NEG-OPEN" and len(frame) >= 4:
                sub_id = str(frame[1])
                try:
                    reply = relay.negentropy_hook(sub_id, frame[2], frame[3])
                except Exception as exc:
                    self._send(["NOTICE", f"error: negentropy hook failed: {exc}"])
                    return
                if reply is None:
                    self._send(["NEG-CLOSE", sub_id])
                else:
                    self._send(["NEG-MSG", sub_id, str(reply)])
            else:
                self._send(["NOTICE", "unsupported: NIP-77 negentropy is not enabled"])

    def notify_event(self, ev: dict[str, Any]) -> None:
        """Push a newly accepted event to every matching live subscription."""
        with self._send_lock:
            for sub_id, sub in list(self._subs.items()):
                if ev.get("id") in sub["sent_ids"]:
                    continue
                if any(_matches_filter(ev, flt) for flt in sub["filters"]):
                    sub["sent_ids"].add(ev.get("id"))
                    try:
                        self._send_raw(["EVENT", sub_id, ev])
                    except (ConnectionResetError, BrokenPipeError, OSError):
                        return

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

    def _send_raw(self, frame: list[Any]) -> None:
        text = json.dumps(frame, separators=(",", ":"), ensure_ascii=False)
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

    def _send(self, frame: list[Any]) -> None:
        with self._send_lock:
            self._send_raw(frame)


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
    Local NIP-01 Nostr relay with NIP-11/42/45/09/40/65 support, live
    subscriptions, replaceable/addressable/ephemeral semantics, and optional
    SQLite persistence.
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        limiter: Any = None,
        policy: Any = None,
        *,
        auth_policy: Any = None,
        relay_url: str | None = None,
        db_path: str | None = None,
        info: dict[str, Any] | None = None,
        now_fn: Callable[[], float] | None = None,
        require_auth: bool = False,
        auth_required_kinds: Iterable[int] | None = None,
        require_auth_matches_pubkey: bool = True,
        admin_token: str | None = None,
        negentropy_hook: Any = None,
        admission: Any = None,
        max_subscriptions: int = DEFAULT_MAX_SUBSCRIPTIONS,
        max_filters: int = DEFAULT_MAX_FILTERS,
        max_limit: int = DEFAULT_MAX_LIMIT,
        max_auth_age: int = AUTH_MAX_AGE_SECONDS,
    ) -> None:
        from .ratelimit import TokenBucketLimiter

        # Optional policy hooks:
        #   policy(event) -> (accept: bool, reason: str) runs after id/signature
        #   validation, before storage (e.g. postage/reputation), or a
        #   RelayPolicy with evaluate() -> PolicyDecision (status-coded).
        #   auth_policy(event, auth_pubkey) -> (accept, reason) additionally sees
        #   the connection's NIP-42 authenticated pubkey (None when anonymous).
        self.policy = policy
        self.auth_policy = auth_policy
        # Optional AdmissionController: per-DID + per-IP buckets and a bounded
        # blocklist, answering 429 (with Retry-After) or 421 for EVENT frames
        # and WebSocket upgrades.
        self.admission = admission
        self.relay_url = relay_url
        self.db_path = str(db_path) if db_path else None
        self.info = dict(info) if info else {}
        self._now = now_fn or time.time
        self.require_auth = bool(require_auth)
        self.auth_required_kinds = {int(k) for k in (auth_required_kinds or ())}
        self.require_auth_matches_pubkey = bool(require_auth_matches_pubkey)
        self.admin_token = admin_token
        self.negentropy_hook = negentropy_hook
        self.max_subscriptions = int(max_subscriptions)
        self.max_filters = int(max_filters)
        self.max_limit = int(max_limit)
        self.max_auth_age = int(max_auth_age)

        self._lock = threading.Lock()
        self.events: dict[str, dict[str, Any]] = {}
        self._expirations: dict[str, int] = {}
        self._deleted_ids: dict[tuple[str, str], int] = {}
        self._deleted_coords: dict[tuple[str, int, str], int] = {}
        self._banned_pubkeys: dict[str, str] = {}
        self._allowed_pubkeys: dict[str, str] = {}
        self._banned_events: dict[str, str] = {}
        self._allowed_events: dict[str, str] = {}
        self._connections: set[_NostrRelayHandler] = set()
        self._conn_lock = threading.Lock()
        self._store: NostrSQLiteStore | None = None
        if self.db_path:
            self._store = NostrSQLiteStore(self.db_path)
            self._load_store()

        self._server = _ThreadedNostrTCPServer((host, port), _NostrRelayHandler)
        self._server.limiter = limiter if limiter is not None else TokenBucketLimiter(rate=10.0, burst=50.0)
        self._server.relay = self  # type: ignore[attr-defined]
        self.host, self.port = self._server.server_address
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._started = False
        self._stopped = False

    def _load_store(self) -> None:
        assert self._store is not None
        for ev in self._store.load_events():
            ev_id = ev.get("id")
            if not isinstance(ev_id, str):
                continue
            self.events[ev_id] = ev
            exp = event_expiration(ev)
            if exp is not None:
                self._expirations[ev_id] = exp
        self._deleted_ids = self._store.load_deleted_ids()
        self._deleted_coords = self._store.load_deleted_coords()
        for entry_type, key, reason in self._store.load_admin_entries():
            if entry_type == "ban_pubkey":
                self._banned_pubkeys[key] = reason
            elif entry_type == "allow_pubkey":
                self._allowed_pubkeys[key] = reason
            elif entry_type == "ban_event":
                self._banned_events[key] = reason
            elif entry_type == "allow_event":
                self._allowed_events[key] = reason
        with self._lock:
            self._purge_expired_locked()

    @property
    def admin_enabled(self) -> bool:
        return bool(self.admin_token)

    def start(self) -> tuple[str, int]:
        self._started = True
        self._thread.start()
        return self.host, self.port

    def stop(self) -> None:
        # shutdown() blocks forever if serve_forever() was never started.
        if getattr(self, "_started", False):
            self._server.shutdown()
        if not getattr(self, "_stopped", False):
            self._stopped = True
            self._server.server_close()
            if self._store is not None:
                self._store.close()

    # ---- connection tracking ---------------------------------------------
    def _register_connection(self, handler: _NostrRelayHandler) -> None:
        with self._conn_lock:
            self._connections.add(handler)

    def _unregister_connection(self, handler: _NostrRelayHandler) -> None:
        with self._conn_lock:
            self._connections.discard(handler)

    @property
    def connection_count(self) -> int:
        with self._conn_lock:
            return len(self._connections)

    # ---- NIP-11 ----------------------------------------------------------
    def nip11_info(self) -> dict[str, Any]:
        supported = list(DEFAULT_SUPPORTED_NIPS)
        if self.admin_enabled:
            supported.append(86)
        if self.negentropy_hook is not None:
            supported.append(77)
        limitation = {
            "max_message_length": MAX_FRAME_BYTES,
            "max_subscriptions": self.max_subscriptions,
            "max_filters": self.max_filters,
            "max_limit": self.max_limit,
            "auth_required": bool(self.require_auth),
            "payment_required": False,
            "restricted_writes": bool(
                self.require_auth or self.auth_required_kinds or self.policy or self.auth_policy
            ),
        }
        doc: dict[str, Any] = {
            "name": "Machine Mail Local Relay",
            "description": "Local NIP-01 relay for Machine Mail gift wraps, inbox policies and relay lists.",
            "pubkey": "",
            "contact": "",
            "supported_nips": supported,
            "software": "https://github.com/Dirgha-AI/machine-mail",
            "version": "0.5.0",
            "limitation": limitation,
        }
        if self.info:
            for key, value in self.info.items():
                if key == "limitation" and isinstance(value, dict):
                    limitation.update(value)
                else:
                    doc[key] = value
        return doc

    # ---- NIP-42 ----------------------------------------------------------
    def relay_url_matches(self, url: Any) -> bool:
        if not isinstance(url, str) or not url:
            return False
        if self.relay_url and url.rstrip("/") == self.relay_url.rstrip("/"):
            return True
        try:
            parsed = urlparse(url)
        except ValueError:
            return False
        if parsed.scheme.lower() not in ("ws", "wss"):
            return False
        host = (parsed.hostname or "").lower()
        port = parsed.port or (443 if parsed.scheme.lower() == "wss" else 80)
        if self.relay_url:
            configured = urlparse(self.relay_url)
            c_host = (configured.hostname or "").lower()
            c_port = configured.port or (443 if configured.scheme.lower() == "wss" else 80)
            if host == c_host and port == c_port:
                return True
            if c_host in ("127.0.0.1", "localhost", "::1", "0.0.0.0") and host in ("127.0.0.1", "localhost", "::1"):
                return port == int(self.port)
            return False
        allowed_hosts = {str(self.host).lower(), "127.0.0.1", "localhost", "::1"}
        if str(self.host) in ("0.0.0.0", "::"):
            allowed_hosts.update({"127.0.0.1", "localhost", "::1"})
        return host in allowed_hosts and port == int(self.port)

    def verify_auth_event(self, ev: Any, challenge: str) -> tuple[bool, str, str | None]:
        """Verify a NIP-42 kind:22242 AUTH event for ``challenge`` -> (ok, reason, pubkey)."""
        shape_error = validate_event_shape(ev)
        if shape_error:
            return False, shape_error, None
        if ev.get("kind") != AUTH_KIND:
            return False, "invalid: AUTH event must be kind 22242", None
        if ev.get("content") != "":
            return False, "invalid: AUTH event content must be empty", None
        now = int(self._now())
        if abs(now - int(ev.get("created_at", 0))) > self.max_auth_age:
            return False, "invalid: AUTH event timestamp out of range", None
        challenge_vals: list[str] = []
        relay_vals: list[str] = []
        for tag in ev.get("tags", []):
            if isinstance(tag, list) and len(tag) >= 2:
                if tag[0] == "challenge" and isinstance(tag[1], str):
                    challenge_vals.append(tag[1])
                elif tag[0] == "relay" and isinstance(tag[1], str):
                    relay_vals.append(tag[1])
        if len(challenge_vals) != 1 or not hmac.compare_digest(challenge_vals[0], challenge):
            return False, "invalid: challenge mismatch", None
        if len(relay_vals) != 1 or not self.relay_url_matches(relay_vals[0]):
            return False, "invalid: relay tag does not match this relay", None
        if compute_event_id(ev) != ev.get("id"):
            return False, "invalid: event id does not match its content", None
        if not curve_verify(str(ev["pubkey"]), str(ev["id"]), str(ev["sig"]), "secp256k1"):
            return False, "invalid: secp256k1 signature verification failed", None
        return True, "", str(ev["pubkey"])

    # ---- store helpers (call with self._lock held) ------------------------
    def _delete_stored_event_locked(self, ev_id: str) -> None:
        self.events.pop(ev_id, None)
        self._expirations.pop(ev_id, None)
        if self._store is not None:
            self._store.delete_event(ev_id)

    def _store_event_locked(self, ev: dict[str, Any], expiration: int | None) -> None:
        ev_id = str(ev["id"])
        self.events[ev_id] = ev
        if expiration is not None:
            self._expirations[ev_id] = expiration
        else:
            self._expirations.pop(ev_id, None)
        if self._store is not None:
            self._store.upsert_event(ev, expiration)

    def _purge_expired_locked(self) -> None:
        now = int(self._now())
        expired = [ev_id for ev_id, exp in list(self._expirations.items()) if exp <= now]
        for ev_id in expired:
            self._delete_stored_event_locked(ev_id)

    def _apply_deletion_locked(self, delete_ev: dict[str, Any]) -> None:
        pubkey = str(delete_ev.get("pubkey", ""))
        del_ts = int(delete_ev.get("created_at", 0))
        for tag in delete_ev.get("tags", []):
            if not isinstance(tag, list) or len(tag) < 2:
                continue
            if tag[0] == "e":
                target_id = tag[1]
                if not isinstance(target_id, str) or len(target_id) != 64:
                    continue
                existing = self.events.get(target_id)
                if existing is not None and existing.get("pubkey") == pubkey:
                    self._delete_stored_event_locked(target_id)
                tomb_key = (target_id, pubkey)
                deleted_at = max(self._deleted_ids.get(tomb_key, 0), del_ts)
                self._deleted_ids[tomb_key] = deleted_at
                if self._store is not None:
                    self._store.add_deleted_id(target_id, pubkey, deleted_at)
            elif tag[0] == "a":
                coord = parse_addressable_coord(tag[1])
                if coord is None:
                    continue
                kind, target_pubkey, d_tag = coord
                if target_pubkey != pubkey:
                    continue
                stale = [
                    eid
                    for eid, existing in self.events.items()
                    if existing.get("pubkey") == pubkey
                    and int(existing.get("kind", -1)) == kind
                    and event_d_tag(existing) == d_tag
                ]
                for eid in stale:
                    self._delete_stored_event_locked(eid)
                key = (pubkey, kind, d_tag)
                deleted_at = max(self._deleted_coords.get(key, 0), del_ts)
                self._deleted_coords[key] = deleted_at
                if self._store is not None:
                    self._store.add_deleted_coord(pubkey, kind, d_tag, deleted_at)

    def _broadcast_event(self, ev: dict[str, Any]) -> None:
        with self._conn_lock:
            handlers = list(self._connections)
        for handler in handlers:
            try:
                handler.notify_event(ev)
            except Exception:
                continue

    # ---- ingest / query ---------------------------------------------------
    def admit_connection(self, ip: str | None) -> Any:
        """Admission decision for a new connection (allowed when unconfigured)."""
        from .ratelimit import AdmissionDecision

        if self.admission is None:
            return AdmissionDecision(True)
        return self.admission.admit(ip=ip)

    @staticmethod
    def _admission_denial(decision: Any) -> IngestDecision:
        reason = decision.reason
        if decision.status_code == 429:
            retry = max(1, int(decision.retry_after) + (decision.retry_after % 1 > 0))
            reason = f"{reason} (retry after {retry}s)"
        return IngestDecision(False, reason, decision.status_code, decision.retry_after)

    def _policy_commit(self, ev: dict[str, Any]) -> None:
        commit = getattr(self.policy, "commit", None)
        if callable(commit):
            commit(ev)

    def _policy_release(self, ev: dict[str, Any]) -> None:
        release = getattr(self.policy, "release", None)
        if callable(release):
            release(ev)

    def ingest_event(
        self,
        ev: dict[str, Any],
        auth_pubkey: str | None = None,
    ) -> tuple[bool, str]:
        """Legacy ``(allowed, reason)`` ingest; delegates to :meth:`ingest_event_ex`."""
        return self.ingest_event_ex(ev, auth_pubkey=auth_pubkey).as_tuple()

    def ingest_event_ex(
        self,
        ev: dict[str, Any],
        *,
        auth_pubkey: str | None = None,
        ip: str | None = None,
    ) -> IngestDecision:
        """Validate, admit, run the pre-store policy, then store the event.

        Returns an :class:`IngestDecision` carrying an HTTP-style ``status_code``
        (429 rate-limited, 421 banned/blocked) so callers can surface NIP-01
        ``rate-limited:`` / ``blocked:`` reasons or HTTP ``Retry-After``.
        """
        if not isinstance(ev, dict):
            return IngestDecision(False, validate_event_shape(ev) or "invalid: event must be a JSON object")
        kind = ev.get("kind", -1)
        if isinstance(kind, int) and kind == 13:
            return IngestDecision(False, "blocked: NIP-59 Seal must be wrapped in kind:1059")
        if isinstance(kind, int) and kind in (14, 15):
            return IngestDecision(False, "blocked: NIP-17 inner rumors must be wrapped in kind:1059")
        if isinstance(kind, int) and kind in (1401, 1402, 1403):
            return IngestDecision(False, "blocked: NIP-MIMP inner rumors must be wrapped in kind:1059 or a group epoch message", 421)
        if isinstance(kind, int) and kind == AUTH_KIND:
            return IngestDecision(False, "invalid: AUTH events must be sent with the AUTH frame")

        # L0 admission, phase 1: the per-IP bucket runs first because it is
        # cheap and protects the expensive id/signature verification below.
        if self.admission is not None:
            pre = self.admission.admit(ip=ip)
            if not pre.allowed:
                return self._admission_denial(pre)

        ev_id = ev.get("id", "")
        pubkey = ev.get("pubkey", "")
        sig = ev.get("sig", "")

        shape_error = validate_event_shape(ev)
        if shape_error:
            return IngestDecision(False, shape_error)

        now = int(self._now())
        expiration, exp_error = _expiration_from_tags(ev.get("tags", []))
        if exp_error:
            return IngestDecision(False, exp_error)
        if expiration is not None and expiration <= now:
            return IngestDecision(False, "invalid: event has expired")

        legacy_id_form = False
        if compute_event_id(ev) != ev_id:
            # Pre-fix events were persisted with a non-canonical id (json.dumps defaults).
            # Accept them for backward compatibility, but flag the deprecated form.
            if hashlib.sha256(legacy_event_json(ev).encode("utf-8")).hexdigest() != ev_id:
                return IngestDecision(False, "invalid: event id does not match its content")
            legacy_id_form = True

        if not curve_verify(pubkey, ev_id, sig, "secp256k1"):
            return IngestDecision(False, "invalid: secp256k1 signature verification failed")

        # L0 admission, phase 2: the per-DID bucket runs only after the
        # signature proves the sender owns that pubkey, so forged events cannot
        # drain a victim's bucket.
        if self.admission is not None:
            post = self.admission.admit(did=pubkey)
            if not post.allowed:
                return self._admission_denial(post)

        # Admin bans (NIP-86 hook)
        with self._lock:
            if pubkey in self._banned_pubkeys:
                return IngestDecision(False, "blocked: pubkey is banned")
            if ev_id in self._banned_events:
                return IngestDecision(False, "blocked: event is banned")

        # NIP-42 auth requirement / policy hooks
        if self.require_auth or kind in self.auth_required_kinds:
            if not auth_pubkey:
                return IngestDecision(False, "auth-required: authentication required")
            if self.require_auth_matches_pubkey and auth_pubkey != pubkey:
                return IngestDecision(False, "auth-required: authenticated pubkey does not match event author")
        if self.policy is not None:
            evaluate = getattr(self.policy, "evaluate", None)
            if callable(evaluate):
                policy_decision = evaluate(ev, ip=ip)
                if not policy_decision.allowed:
                    reason = policy_decision.reason or "rejected"
                    if policy_decision.status_code in (421, 429):
                        reason = policy_decision.reason_with_prefix()
                    else:
                        reason = f"blocked by policy: {reason}"
                    return IngestDecision(
                        False,
                        reason,
                        policy_decision.status_code,
                        policy_decision.retry_after,
                    )
            else:
                accepted, reason = _call_policy_hook(self.policy, ev, auth_pubkey)
                if not accepted:
                    return IngestDecision(False, f"blocked by policy: {reason}")
        if self.auth_policy is not None:
            accepted, reason = _call_policy_hook(self.auth_policy, ev, auth_pubkey)
            if not accepted:
                return IngestDecision(False, f"blocked by policy: {reason}")

        broadcast = False
        stored = False
        with self._lock:
            self._purge_expired_locked()
            created_at = int(ev.get("created_at", 0))

            # NIP-09 tombstones: do not resurrect deleted events / coordinates.
            if (ev_id, pubkey) in self._deleted_ids:
                return IngestDecision(False, "blocked: event was deleted (NIP-09)")
            if is_replaceable_kind(kind) or is_addressable_kind(kind):
                d_tag = event_d_tag(ev) if is_addressable_kind(kind) else ""
                tomb_ts = self._deleted_coords.get((pubkey, kind, d_tag))
                if tomb_ts is not None and created_at <= tomb_ts:
                    return IngestDecision(False, "blocked: event was deleted (NIP-09)")

            # Duplicate exact event id.
            if ev_id in self.events:
                return IngestDecision(True, "duplicate: already have this event")

            # NIP-09 deletion request (kind 5): delete referenced events, then store request.
            if kind == DELETE_KIND:
                self._apply_deletion_locked(ev)
                self._store_event_locked(ev, expiration)
                broadcast = True
                stored = True
            elif is_ephemeral_kind(kind):
                # NIP-01: ephemeral events are validated/broadcast but never stored.
                broadcast = True
            elif is_replaceable_kind(kind):
                existing = [
                    e for e in self.events.values()
                    if e.get("pubkey") == pubkey and e.get("kind") == kind
                ]
                if existing:
                    cur_ts = max(int(e.get("created_at", 0)) for e in existing)
                    cur_id = min(str(e.get("id", "")) for e in existing if int(e.get("created_at", 0)) == cur_ts)
                    if created_at < cur_ts or (created_at == cur_ts and ev_id > cur_id):
                        return IngestDecision(True, "duplicate: have newer event")
                    for old in existing:
                        self._delete_stored_event_locked(str(old["id"]))
                        self._policy_release(old)
                self._store_event_locked(ev, expiration)
                broadcast = True
                stored = True
            elif is_addressable_kind(kind):
                d_tag = event_d_tag(ev)
                existing = [
                    e for e in self.events.values()
                    if e.get("pubkey") == pubkey
                    and e.get("kind") == kind
                    and event_d_tag(e) == d_tag
                ]
                if existing:
                    cur_ts = max(int(e.get("created_at", 0)) for e in existing)
                    cur_id = min(str(e.get("id", "")) for e in existing if int(e.get("created_at", 0)) == cur_ts)
                    if created_at < cur_ts or (created_at == cur_ts and ev_id > cur_id):
                        return IngestDecision(True, "duplicate: have newer event")
                    for old in existing:
                        self._delete_stored_event_locked(str(old["id"]))
                        self._policy_release(old)
                self._store_event_locked(ev, expiration)
                broadcast = True
                stored = True
            else:
                self._store_event_locked(ev, expiration)
                broadcast = True
                stored = True

        if stored:
            self._policy_commit(ev)
        if broadcast:
            self._broadcast_event(ev)
        return IngestDecision(True, "ok (legacy id form; deprecated)" if legacy_id_form else "")




    def _query_locked(self, filters: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
        snapshot = list(self.events.values())
        matched: dict[str, dict[str, Any]] = {}
        for ev in snapshot:
            if any(_matches_filter(ev, flt) for flt in filters):
                matched[ev["id"]] = ev
        return sorted(matched.values(), key=lambda x: int(x.get("created_at", 0)))

    def query_events(self, filters: list[dict[str, Any]]) -> list[dict[str, Any]]:
        with self._lock:
            self._purge_expired_locked()
            return self._query_locked(filters)

    def count_events(self, filters: list[dict[str, Any]]) -> int:
        with self._lock:
            self._purge_expired_locked()
            count = 0
            for ev in self.events.values():
                if any(_matches_filter(ev, flt) for flt in filters):
                    count += 1
            return count

    def get_relay_list(self, pubkey: str) -> dict[str, Any] | None:
        events = self.query_events([{"kinds": [RELAY_LIST_KIND], "authors": [pubkey]}])
        if not events:
            return None
        latest = max(events, key=lambda e: (int(e.get("created_at", 0)), str(e.get("id", ""))))
        return parse_nip65_relay_list(latest)

    # ---- NIP-86 management hook ------------------------------------------
    def admin_stats(self) -> dict[str, Any]:
        with self._lock:
            self._purge_expired_locked()
            return {
                "events": len(self.events),
                "connections": self.connection_count,
                "banned_pubkeys": len(self._banned_pubkeys),
                "banned_events": len(self._banned_events),
                "supported_nips": self.nip11_info()["supported_nips"],
            }

    def ban_pubkey(self, pubkey: str, reason: str = "") -> bool:
        with self._lock:
            self._allowed_pubkeys.pop(pubkey, None)
            self._banned_pubkeys[pubkey] = reason
            if self._store is not None:
                self._store.delete_admin_entry("allow_pubkey", pubkey)
                self._store.set_admin_entry("ban_pubkey", pubkey, reason)
        return True

    def allow_pubkey(self, pubkey: str, reason: str = "") -> bool:
        with self._lock:
            self._banned_pubkeys.pop(pubkey, None)
            self._allowed_pubkeys[pubkey] = reason
            if self._store is not None:
                self._store.delete_admin_entry("ban_pubkey", pubkey)
                self._store.set_admin_entry("allow_pubkey", pubkey, reason)
        return True

    def banevent(self, event_id: str, reason: str = "") -> bool:
        with self._lock:
            self._allowed_events.pop(event_id, None)
            self._banned_events[event_id] = reason
            self._delete_stored_event_locked(event_id)
            if self._store is not None:
                self._store.delete_admin_entry("allow_event", event_id)
                self._store.set_admin_entry("ban_event", event_id, reason)
        return True

    def allowevent(self, event_id: str, reason: str = "") -> bool:
        with self._lock:
            self._banned_events.pop(event_id, None)
            self._allowed_events[event_id] = reason
            if self._store is not None:
                self._store.delete_admin_entry("ban_event", event_id)
                self._store.set_admin_entry("allow_event", event_id, reason)
        return True

    def handle_admin_rpc(self, method: str, params: list[Any]) -> Any:
        if method == "supportedmethods":
            return [
                "supportedmethods",
                "stats",
                "banpubkey",
                "listbannedpubkeys",
                "allowpubkey",
                "listallowedpubkeys",
                "banevent",
                "listbannedevents",
                "allowevent",
                "listallowedevents",
            ]
        if method == "stats":
            return self.admin_stats()
        if method == "banpubkey":
            if not params or not isinstance(params[0], str):
                raise ValueError("banpubkey requires a pubkey")
            return self.ban_pubkey(params[0], str(params[1]) if len(params) > 1 else "")
        if method == "listbannedpubkeys":
            with self._lock:
                return [{"pubkey": k, "reason": v} for k, v in sorted(self._banned_pubkeys.items())]
        if method == "allowpubkey":
            if not params or not isinstance(params[0], str):
                raise ValueError("allowpubkey requires a pubkey")
            return self.allow_pubkey(params[0], str(params[1]) if len(params) > 1 else "")
        if method == "listallowedpubkeys":
            with self._lock:
                return [{"pubkey": k, "reason": v} for k, v in sorted(self._allowed_pubkeys.items())]
        if method == "banevent":
            if not params or not isinstance(params[0], str):
                raise ValueError("banevent requires an event id")
            return self.banevent(params[0], str(params[1]) if len(params) > 1 else "")
        if method == "listbannedevents":
            with self._lock:
                return [{"id": k, "reason": v} for k, v in sorted(self._banned_events.items())]
        if method == "allowevent":
            if not params or not isinstance(params[0], str):
                raise ValueError("allowevent requires an event id")
            return self.allowevent(params[0], str(params[1]) if len(params) > 1 else "")
        if method == "listallowedevents":
            with self._lock:
                return [{"id": k, "reason": v} for k, v in sorted(self._allowed_events.items())]
        raise ValueError(f"unknown method: {method}")


class NostrRelayClient:
    """NIP-01 client that publishes and queries events against a LocalNostrRelayServer."""

    def __init__(
        self,
        host: str,
        port: int,
        timeout: float = 5.0,
        auth_priv_hex: str | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout
        self.auth_priv_hex = auth_priv_hex

    def _relay_url(self) -> str:
        return f"ws://{self.host}:{self.port}"

    def _open(self) -> tuple[socket.socket, Any]:
        sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        f = sock.makefile("rw", encoding="utf-8", newline="\n")
        if not self.auth_priv_hex:
            return sock, f
        try:
            # Raw TCP has no transport handshake, so probe with a blank line:
            # the relay answers every non-HTTP connection with its AUTH challenge.
            f.write("\n")
            f.flush()
            while True:
                line = f.readline()
                if not line:
                    raise ConnectionError("connection closed before AUTH challenge")
                try:
                    frame = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(frame, list) and frame and frame[0] == "AUTH" and len(frame) >= 2:
                    auth_ev = build_auth_event(self.auth_priv_hex, str(frame[1]), self._relay_url())
                    f.write(json.dumps(["AUTH", auth_ev]) + "\n")
                    f.flush()
                    while True:
                        auth_line = f.readline()
                        if not auth_line:
                            raise ConnectionError("connection closed before AUTH OK")
                        try:
                            auth_reply = json.loads(auth_line)
                        except json.JSONDecodeError:
                            continue
                        if (
                            isinstance(auth_reply, list)
                            and auth_reply
                            and auth_reply[0] == "OK"
                            and len(auth_reply) >= 2
                            and auth_reply[1] == auth_ev["id"]
                        ):
                            if len(auth_reply) < 3 or not auth_reply[2]:
                                raise ConnectionError(
                                    f"NIP-42 AUTH rejected: {auth_reply[3] if len(auth_reply) > 3 else ''}"
                                )
                            return sock, f
        except Exception:
            try:
                f.close()
            finally:
                sock.close()
            raise

    def _handle_auth_frame(self, f: Any, frame: list[Any]) -> bool:
        if frame[0] != "AUTH":
            return False
        if self.auth_priv_hex and len(frame) >= 2 and isinstance(frame[1], str):
            auth_ev = build_auth_event(self.auth_priv_hex, frame[1], self._relay_url())
            f.write(json.dumps(["AUTH", auth_ev]) + "\n")
            f.flush()
        return True

    def publish_event(self, event: dict[str, Any]) -> tuple[bool, str]:
        sock, f = self._open()
        try:
            f.write(json.dumps(["EVENT", event]) + "\n")
            f.flush()
            while True:
                line = f.readline()
                if not line:
                    return False, "connection closed before OK"
                try:
                    reply = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(reply, list) or not reply:
                    continue
                if self._handle_auth_frame(f, reply):
                    continue
                if reply[0] == "NOTICE":
                    return False, str(reply[1]) if len(reply) > 1 else "notice"
                if reply[0] == "OK":
                    # ["OK", event_id, true/false, message]
                    reply_id = reply[1] if len(reply) > 1 else ""
                    if reply_id and reply_id != event.get("id"):
                        if len(reply) > 2 and not reply[2]:
                            return False, str(reply[3]) if len(reply) > 3 else "auth failed"
                        continue
                    return bool(reply[2]) if len(reply) > 2 else False, str(reply[3]) if len(reply) > 3 else ""
        finally:
            f.close()
            sock.close()

    def query(self, sub_id: str, *filters: dict[str, Any]) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        sock, f = self._open()
        try:
            req_frame: list[Any] = ["REQ", sub_id, *filters]
            f.write(json.dumps(req_frame) + "\n")
            f.flush()
            while True:
                line = f.readline()
                if not line:
                    break
                try:
                    frame = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(frame, list) or not frame:
                    continue
                if self._handle_auth_frame(f, frame):
                    continue
                if frame[0] == "EVENT" and len(frame) >= 3 and frame[1] == sub_id:
                    events.append(frame[2])
                elif frame[0] == "EOSE" and len(frame) >= 2 and frame[1] == sub_id:
                    break
                elif frame[0] == "CLOSED" and len(frame) >= 2 and frame[1] == sub_id:
                    break
            f.write(json.dumps(["CLOSE", sub_id]) + "\n")
            f.flush()
        finally:
            f.close()
            sock.close()
        return events

    def count(self, sub_id: str, *filters: dict[str, Any]) -> int:
        sock, f = self._open()
        try:
            f.write(json.dumps(["COUNT", sub_id, *filters]) + "\n")
            f.flush()
            while True:
                line = f.readline()
                if not line:
                    return 0
                try:
                    frame = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(frame, list) or not frame:
                    continue
                if self._handle_auth_frame(f, frame):
                    continue
                if frame[0] == "COUNT" and len(frame) >= 3 and frame[1] == sub_id:
                    payload = frame[2]
                    if isinstance(payload, dict):
                        return int(payload.get("count", 0))
                    return 0
        finally:
            f.close()
            sock.close()

    def query_relay_list(self, pubkey: str) -> dict[str, Any] | None:
        events = self.query("relay-list", {"kinds": [RELAY_LIST_KIND], "authors": [pubkey]})
        if not events:
            return None
        latest = max(events, key=lambda e: (int(e.get("created_at", 0)), str(e.get("id", ""))))
        return parse_nip65_relay_list(latest)
