"""NIP-98-style signed-request authentication for the Inbox HTTP API.

A client authenticates by sending:

    Authorization: Nostr <base64(json event)>

where the event is a NIP-01 dict (kind 27235) whose tags bind the request:

    ["u", <url or path>]           - the target URL (path+query compared)
    ["method", <METHOD>]           - the HTTP method
    ["payload", sha256_hex(body)]  - required when the body is non-empty

The event id is recomputed (NIP-01 canonical serialization) and the BIP-340
Schnorr signature over it is verified against the event pubkey. Replayed
event ids are rejected via a seen-id cache with expiry.
"""
from __future__ import annotations

import base64
import json
import os
import threading
import time
from typing import Any
from urllib.parse import urlparse

from postboxd.crypto_hal import (
    compute_event_id,
    curve_sign,
    curve_verify,
    schnorr_derive_pubkey,
    sha256_hex,
)

AUTH_KIND = 27235
AUTH_SCHEME = "nostr"
DEFAULT_TOLERANCE = 120  # seconds of clock skew allowed on created_at

ROLES = ("admin", "approver", "viewer")

# Paths an "approver" may not POST to (admin-only mutations).
APPROVER_POST_DENY = frozenset(
    {
        "/api/withdraw",
        "/api/price",
        "/api/avatar/budget",
        "/api/reset",
    }
)


class AuthError(Exception):
    """Raised when a signed request fails verification (maps to HTTP 401)."""


# ---------------------------------------------------------------------------
# Replay protection: module-level seen-id cache with expiry
# ---------------------------------------------------------------------------

_SEEN_LOCK = threading.Lock()
_SEEN_EVENTS: dict[str, float] = {}  # event id hex -> expiry epoch seconds


def _remember_event(event_id: str, expiry: float, now: float) -> bool:
    """Record an event id; return False (replay) if already remembered."""
    with _SEEN_LOCK:
        # Prune expired entries while we hold the lock.
        for k in [k for k, v in _SEEN_EVENTS.items() if v <= now]:
            del _SEEN_EVENTS[k]
        if event_id in _SEEN_EVENTS:
            return False
        _SEEN_EVENTS[event_id] = expiry
        return True


def clear_replay_cache() -> None:
    """Forget all seen event ids (used by tests)."""
    with _SEEN_LOCK:
        _SEEN_EVENTS.clear()


# ---------------------------------------------------------------------------
# Signed-request verification
# ---------------------------------------------------------------------------


def _tag_values(tags: list[list[str]], name: str) -> list[str]:
    return [t[1] for t in tags if len(t) >= 2 and t[0] == name]


def _url_matches(tag_value: str, path_and_query: str) -> bool:
    """NIP-98: compare only path+query when the tag holds a full URL,
    otherwise require an exact string match."""
    if tag_value.startswith(("http://", "https://")):
        parsed = urlparse(tag_value)
        tag_pq = parsed.path or "/"
        if parsed.query:
            tag_pq += "?" + parsed.query
        return tag_pq == path_and_query
    return tag_value == path_and_query


def _parse_authorization(header: str) -> dict[str, Any]:
    if not header:
        raise AuthError("missing Authorization header")
    parts = header.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != AUTH_SCHEME:
        raise AuthError("Authorization header must be 'Nostr <base64 event>'")
    token = parts[1].strip()
    # Tolerate missing base64 padding, reject garbage.
    padded = token + "=" * (-len(token) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
        ev = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise AuthError("invalid Authorization payload") from exc
    if not isinstance(ev, dict):
        raise AuthError("authorization event must be a JSON object")
    return ev


def verify_signed_request(
    authorization_header: str,
    method: str,
    path_and_query: str,
    body_bytes: bytes,
    now: float | None = None,
    tolerance: int = DEFAULT_TOLERANCE,
) -> str:
    """Verify a NIP-98-style signed request; return the signer pubkey hex.

    Raises AuthError on any failure (bad header, bad signature, stale or
    mismatched event, or replay).
    """
    ev = _parse_authorization(authorization_header)

    pubkey = ev.get("pubkey", "")
    sig = ev.get("sig", "")
    if not isinstance(pubkey, str) or len(pubkey) != 64:
        raise AuthError("invalid event pubkey")
    try:
        int(pubkey, 16)
    except ValueError as exc:
        raise AuthError("invalid event pubkey") from exc
    if not isinstance(sig, str) or len(sig) != 128:
        raise AuthError("invalid event signature")

    # Recompute the NIP-01 event id and compare with the claimed id.
    expected_id = compute_event_id(ev)
    if ev.get("id") != expected_id:
        raise AuthError("event id mismatch")

    created_at = ev.get("created_at")
    if not isinstance(created_at, int) or isinstance(created_at, bool):
        raise AuthError("invalid created_at")

    if ev.get("kind") != AUTH_KIND:
        raise AuthError(f"event kind must be {AUTH_KIND}")

    if not isinstance(ev.get("tags"), list):
        raise AuthError("invalid event tags")

    # BIP-340 Schnorr signature over the event id.
    if not curve_verify(pubkey, expected_id, sig, "secp256k1"):
        raise AuthError("invalid signature")

    # created_at freshness.
    ts = time.time() if now is None else now
    if abs(ts - created_at) > tolerance:
        raise AuthError("created_at outside tolerance")

    tags = ev["tags"]

    # "u" tag: every u tag must match the request path+query.
    u_vals = _tag_values(tags, "u")
    if not u_vals or not all(_url_matches(v, path_and_query) for v in u_vals):
        raise AuthError("u tag does not match request URL")

    # "method" tag must match the HTTP method.
    m_vals = _tag_values(tags, "method")
    if not m_vals or not all(v.upper() == method.upper() for v in m_vals):
        raise AuthError("method tag does not match request method")

    # "payload" tag must equal sha256(body); required when body non-empty.
    p_vals = _tag_values(tags, "payload")
    body_hash = sha256_hex(body_bytes)
    if p_vals:
        if not all(v == body_hash for v in p_vals):
            raise AuthError("payload hash mismatch")
    elif body_bytes:
        raise AuthError("missing payload tag for non-empty body")

    # Replay protection (checked last: only fully valid events are remembered).
    expiry = max(ts, float(created_at)) + tolerance
    if not _remember_event(expected_id, expiry, ts):
        raise AuthError("replayed event")

    return pubkey


# ---------------------------------------------------------------------------
# Key store & policy
# ---------------------------------------------------------------------------


def load_keys_from_env() -> dict[str, str]:
    """Load the pubkey -> role map from INBOX_AUTH_KEYS (inline JSON) or
    INBOX_AUTH_KEYS_FILE (path to the same JSON). Returns {} when unset."""
    raw = os.environ.get("INBOX_AUTH_KEYS", "").strip()
    if not raw:
        path = os.environ.get("INBOX_AUTH_KEYS_FILE", "").strip()
        if not path:
            return {}
        with open(path, "r", encoding="utf-8") as f:
            raw = f.read().strip()
        if not raw:
            return {}
    try:
        mapping = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError("INBOX_AUTH_KEYS is not valid JSON") from exc
    if not isinstance(mapping, dict):
        raise ValueError("INBOX_AUTH_KEYS must map pubkey_hex -> role")
    keys: dict[str, str] = {}
    for pub, role in mapping.items():
        pub = str(pub).strip().lower()
        role = str(role).strip().lower()
        if len(pub) != 64:
            raise ValueError(f"invalid auth pubkey (want 64 hex chars): {pub!r}")
        int(pub, 16)
        if role not in ROLES:
            raise ValueError(f"invalid auth role {role!r} (must be one of {ROLES})")
        keys[pub] = role
    return keys


class AuthPolicy:
    """Role-based authorization over the Inbox HTTP API.

    viewer   : GET only
    approver : GET, and POST except the admin-only mutation paths
    admin    : everything
    """

    def __init__(self, keys: dict[str, str] | None = None) -> None:
        self.keys: dict[str, str] = {str(k).strip().lower(): str(v).strip().lower() for k, v in (keys or {}).items()}

    @property
    def enabled(self) -> bool:
        return bool(self.keys)

    def role_for(self, pubkey: str) -> str | None:
        return self.keys.get(pubkey.strip().lower())

    def can(self, role: str | None, method: str, path: str) -> bool:
        if role is None or role not in ROLES:
            return False
        m = method.upper()
        if role == "admin":
            return True
        if role == "viewer":
            return m == "GET"
        if role == "approver":
            if m == "GET":
                return True
            if m == "POST":
                return path not in APPROVER_POST_DENY
            return False
        return False


# ---------------------------------------------------------------------------
# Client-side helper (also used by tests)
# ---------------------------------------------------------------------------


def make_signed_headers(
    pubkey_hex: str,
    priv_hex: str,
    method: str,
    url_or_path: str,
    body: bytes = b"",
    created_at: int | None = None,
) -> dict[str, str]:
    """Build the Authorization header (plus Content-Type) signing a kind 27235
    event over (method, url, body) with the given secp256k1 key."""
    pubkey_hex = pubkey_hex.strip().lower()
    if schnorr_derive_pubkey(priv_hex) != pubkey_hex:
        raise ValueError("priv_hex does not derive the given pubkey_hex")
    tags: list[list[str]] = [
        ["u", url_or_path],
        ["method", method.upper()],
    ]
    if body:
        tags.append(["payload", sha256_hex(body)])
    ev: dict[str, Any] = {
        "pubkey": pubkey_hex,
        "created_at": int(time.time()) if created_at is None else int(created_at),
        "kind": AUTH_KIND,
        "tags": tags,
        "content": "",
    }
    ev["id"] = compute_event_id(ev)
    ev["sig"] = curve_sign(priv_hex, ev["id"], "secp256k1")
    token = base64.b64encode(
        json.dumps(ev, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).decode("ascii")
    return {
        "Authorization": f"Nostr {token}",
        "Content-Type": "application/json",
    }
