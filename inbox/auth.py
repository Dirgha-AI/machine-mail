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

Console session authentication (optional)
-----------------------------------------
The browser console is normally open (signed-request auth only gates the API
when INBOX_AUTH_KEYS / INBOX_AUTH_KEYS_FILE is configured). To require a
password login for the HTML shell and the API, set:

    INBOX_CONSOLE_PASSWORD       console password (inline; takes precedence)
    INBOX_CONSOLE_PASSWORD_FILE  path to a file whose contents are the password
    INBOX_CONSOLE_TTL_HOURS      session lifetime in hours (default 12)

When neither password variable is set, the console behaves exactly as before.
When enabled, `GET /` without a valid session returns a minimal login page
(401), `POST /login` verifies the password and a hidden signed CSRF token,
and sets the cookie `mm_session=<payload>.<sig>`
(HttpOnly; SameSite=Strict; Path=/; Max-Age=TTL; Secure behind TLS or
X-Forwarded-Proto: https). The signing key is
HMAC-SHA256(password, "machine-mail-console-session-v1"), so sessions survive
a restart; rotating the password invalidates every session. Mutating requests
authenticated by the session cookie must send `X-CSRF-Token`, which is
HMAC-SHA256(signing_key, "csrf:<session jti>"). Signed-request clients stay
exempt from CSRF. Failed logins are rate-limited per IP (10 per minute).

Role-based access control (per-route roles)
-------------------------------------------
Every authenticated request is checked against a minimum role derived from
``(method, path)`` by ``required_role_for``. Roles are ordered
viewer < approver < admin:

    viewer    read-only: any GET/HEAD/OPTIONS, plus POST /jmap (read-only
              JMAP queries travel over POST by design).
    approver  viewer + POST on operational / paid-action routes:
              /mcp, /api/action, /api/verification/decide, /api/swarm,
              /api/assign, /api/star, /api/label, /api/trash, /api/archive,
              /api/bulk, /api/price, /api/bid, /api/auction/close,
              /api/withdraw.
    admin     everything, including POST /api/compose, /api/attach,
              /api/reset, /api/avatar/*, /api/import, /api/x402/settle,
              /api/verification/observe and any unknown mutating route
              (unknown mutating routes default to admin).

The same matrix applies to signed-request keys (INBOX_AUTH_KEYS /
INBOX_AUTH_KEYS_FILE), console session cookies (INBOX_CONSOLE_ROLE) and
proxy-authenticated headers. A valid identity whose role is below the required
role receives HTTP 403 with JSON
``{"error": "forbidden", "required": "<role>", "role": "<current>"}``.
For cookie sessions the CSRF check still runs first; the role check runs after
auth + CSRF. Public GET paths (health, metrics, the shell and installable-app
assets) and provider webhooks remain exempt as before. When no auth mechanism
is configured (no keys, no console password, no proxy auth) every route stays
open, exactly as before.

Console session role
--------------------
Console sessions carry the role from INBOX_CONSOLE_ROLE (default "admin";
accepted values viewer/approver/admin; an unrecognized non-empty value falls
back to the least-privileged role "viewer"). A session cookie is only valid for
the role the process is currently configured with.

Reverse-proxy / OIDC-style header auth (optional)
-------------------------------------------------
For deployments behind Authelia, oauth2-proxy, Caddy or Cloudflare Access:

    INBOX_PROXY_AUTH=1              enable proxy header auth
    INBOX_TRUST_PROXY=1             REQUIRED for proxy headers to be trusted
    INBOX_PROXY_USER_HEADER         identity header (default X-Forwarded-User)
    INBOX_PROXY_ROLE_HEADER         role header (default X-Forwarded-Role)
    INBOX_PROXY_DEFAULT_ROLE        role when the role header is missing or
                                    unrecognized (default "approver"; an
                                    invalid value falls back to "viewer")
    INBOX_PROXY_ADMIN_ROLES         comma-separated group names mapped to the
                                    admin role (default:
                                    admin,admins,administrator,root)

Trust rule: proxy headers are honoured ONLY when BOTH INBOX_PROXY_AUTH=1 and
INBOX_TRUST_PROXY=1. If INBOX_PROXY_AUTH=1 is set without INBOX_TRUST_PROXY=1
the headers are ignored and the request takes the normal auth path (warning:
never enable proxy auth on an origin that is reachable directly, or clients
can spoof the identity header). When active and the user header carries a
non-empty value, the request is treated as authenticated with that identity
and role, without a session cookie or CSRF token (like signed-request clients).
Role header values admin/approver/viewer map directly (case-insensitive, and a
comma-separated list picks the highest recognized role); values listed in
INBOX_PROXY_ADMIN_ROLES map to admin; anything else resolves to
INBOX_PROXY_DEFAULT_ROLE. When the user header is absent, normal auth applies.
No OIDC token exchange happens here: the proxy is responsible for validating
the upstream identity and stripping client-supplied copies of these headers.
The role is still enforced by required_role_for (viewer GET-only, approver
operational POSTs, admin everything).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import os
import secrets
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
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
ROLE_RANK = {"viewer": 1, "approver": 2, "admin": 3}

# POST paths that are read-only: a "viewer" may call them even though they use
# POST (JMAP method calls travel over POST by design).
READ_ONLY_POST_PATHS = frozenset({"/jmap"})

# POST paths an "approver" may call (operational decisions and paid actions).
# Every other mutating route -- compose, attach, reset, avatar config, import,
# settlement and any unknown route -- requires "admin".
APPROVER_POST_ALLOW = frozenset(
    {
        "/mcp",
        "/api/action",
        "/api/verification/decide",
        "/api/swarm",
        "/api/assign",
        "/api/star",
        "/api/label",
        "/api/trash",
        "/api/archive",
        "/api/bulk",
        "/api/price",
        "/api/bid",
        "/api/auction/close",
        "/api/withdraw",
    }
)


def required_role_for(method: str, path: str) -> str:
    """Minimum role required for ``(method, path)``: viewer, approver or admin.

    Policy (see the module docstring for the full matrix):
      * GET / HEAD / OPTIONS                  -> viewer
      * POST /jmap (read-only JMAP queries)   -> viewer
      * POST allowlisted operational actions  -> approver
      * every other request (compose, attach, reset, avatar config, import,
        settlement, unknown routes, PUT/PATCH/DELETE, ...) -> admin
    """
    m = (method or "").upper()
    p = urlparse(path or "").path or "/"
    if m in ("GET", "HEAD", "OPTIONS"):
        return "viewer"
    if m == "POST":
        if p in READ_ONLY_POST_PATHS:
            return "viewer"
        if p in APPROVER_POST_ALLOW:
            return "approver"
        return "admin"
    return "admin"


def role_satisfies(role: str | None, required: str) -> bool:
    """True when ``role`` is at least ``required`` in the viewer<approver<admin order."""
    if not role or not required:
        return False
    r = str(role).strip().lower()
    q = str(required).strip().lower()
    if r not in ROLE_RANK or q not in ROLE_RANK:
        return False
    return ROLE_RANK[r] >= ROLE_RANK[q]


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

    The policy is expressed by :func:`required_role_for`: viewer (read-only,
    plus POST /jmap), approver (viewer + operational/paid POST actions),
    admin (everything). ``can`` returns True when the caller's role satisfies
    the route's minimum role.
    """

    def __init__(self, keys: dict[str, str] | None = None) -> None:
        self.keys: dict[str, str] = {str(k).strip().lower(): str(v).strip().lower() for k, v in (keys or {}).items()}

    @property
    def enabled(self) -> bool:
        return bool(self.keys)

    def role_for(self, pubkey: str) -> str | None:
        return self.keys.get(pubkey.strip().lower())

    def can(self, role: str | None, method: str, path: str) -> bool:
        if role is None:
            return False
        required = required_role_for(method, path)
        return role_satisfies(role, required)


def env_flag(name: str) -> bool:
    """Read a boolean environment variable ("1", "true", "yes", "on")."""
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


# ---------------------------------------------------------------------------
# Optional reverse-proxy / OIDC-style header auth
# ---------------------------------------------------------------------------

PROXY_USER_HEADER_DEFAULT = "X-Forwarded-User"
PROXY_ROLE_HEADER_DEFAULT = "X-Forwarded-Role"
PROXY_DEFAULT_ROLE_DEFAULT = "approver"
PROXY_ADMIN_ROLES_DEFAULT = ("admin", "admins", "administrator", "root")
PROXY_TRUST_WARNING = (
    "INBOX_PROXY_AUTH is enabled but INBOX_TRUST_PROXY is not set; "
    "proxy identity headers are ignored"
)


def _header_value(headers: Any, name: str) -> str:
    """Case-insensitive header lookup that also works with plain dicts."""
    if not headers or not name:
        return ""
    try:
        value = headers.get(name)
    except Exception:
        value = None
    if value is not None:
        return str(value)
    lname = name.lower()
    try:
        items = headers.items()
    except Exception:
        return ""
    for key, val in items:
        if str(key).lower() == lname:
            return str(val)
    return ""


class ProxyAuth:
    """Reverse-proxy / OIDC-style header authentication (opt-in).

    Active only when BOTH ``INBOX_PROXY_AUTH`` and ``INBOX_TRUST_PROXY`` are
    truthy. If ``INBOX_PROXY_AUTH`` is enabled without ``INBOX_TRUST_PROXY``,
    ``enabled`` is False (headers ignored, normal auth path applies) and
    ``warning`` explains the misconfiguration.

    Environment (read by :meth:`from_env`):
      INBOX_PROXY_AUTH=1            enable proxy header auth
      INBOX_TRUST_PROXY=1           required trust acknowledgement
      INBOX_PROXY_USER_HEADER       identity header (default X-Forwarded-User)
      INBOX_PROXY_ROLE_HEADER       role header (default X-Forwarded-Role)
      INBOX_PROXY_DEFAULT_ROLE      fallback role for missing/unrecognized role
                                    header (default "approver"; invalid -> "viewer")
      INBOX_PROXY_ADMIN_ROLES       comma-separated group values mapped to admin
                                    (default admin,admins,administrator,root)
    """

    def __init__(
        self,
        enabled: bool = False,
        trust_proxy: bool = False,
        user_header: str = PROXY_USER_HEADER_DEFAULT,
        role_header: str = PROXY_ROLE_HEADER_DEFAULT,
        admin_roles: Any = PROXY_ADMIN_ROLES_DEFAULT,
        default_role: str = PROXY_DEFAULT_ROLE_DEFAULT,
    ) -> None:
        self.configured = bool(enabled)
        self.trust_proxy = bool(trust_proxy)
        self.user_header = str(user_header or "").strip() or PROXY_USER_HEADER_DEFAULT
        self.role_header = str(role_header or "").strip() or PROXY_ROLE_HEADER_DEFAULT
        if isinstance(admin_roles, str):
            parts = admin_roles.split(",")
        else:
            parts = list(admin_roles or ())
        self.admin_roles = frozenset(
            str(p).strip().lower() for p in parts if str(p).strip()
        ) | frozenset({"admin"})
        dr = str(default_role or "").strip().lower()
        if dr not in ROLES:
            dr = "viewer"  # least privilege for a bad configuration value
        self.default_role = dr
        self.enabled = self.configured and self.trust_proxy
        self.warning = (
            PROXY_TRUST_WARNING if (self.configured and not self.trust_proxy) else ""
        )

    @classmethod
    def from_env(cls) -> "ProxyAuth":
        """Build from INBOX_PROXY_* / INBOX_TRUST_PROXY environment variables."""
        enabled = env_flag("INBOX_PROXY_AUTH")
        trust = env_flag("INBOX_TRUST_PROXY")
        user_header = (
            os.environ.get("INBOX_PROXY_USER_HEADER", "").strip()
            or PROXY_USER_HEADER_DEFAULT
        )
        role_header = (
            os.environ.get("INBOX_PROXY_ROLE_HEADER", "").strip()
            or PROXY_ROLE_HEADER_DEFAULT
        )
        raw_admin = os.environ.get("INBOX_PROXY_ADMIN_ROLES", "").strip()
        admin_roles = (
            tuple(p.strip() for p in raw_admin.split(",") if p.strip())
            if raw_admin
            else PROXY_ADMIN_ROLES_DEFAULT
        )
        default_role = (
            os.environ.get("INBOX_PROXY_DEFAULT_ROLE", "").strip()
            or PROXY_DEFAULT_ROLE_DEFAULT
        )
        return cls(
            enabled=enabled,
            trust_proxy=trust,
            user_header=user_header,
            role_header=role_header,
            admin_roles=admin_roles,
            default_role=default_role,
        )

    def role_from_header(self, value: str | None) -> str:
        """Map a role/group header value to viewer|approver|admin.

        Literal role names map directly. Comma-separated values pick the
        highest recognized role. Values in ``admin_roles`` map to admin.
        Missing or unrecognized values resolve to ``default_role``.
        """
        tokens = [t.strip().lower() for t in str(value or "").split(",") if t.strip()]
        best: str | None = None
        for token in tokens:
            if token in ROLES:
                candidate = token
            elif token in self.admin_roles:
                candidate = "admin"
            else:
                continue
            if best is None or ROLE_RANK[candidate] > ROLE_RANK[best]:
                best = candidate
        return best if best is not None else self.default_role

    def identity_from_headers(self, headers: Any) -> tuple[str, str] | None:
        """Return ``(user, role)`` when active and the user header is non-empty."""
        if not self.enabled:
            return None
        user = _header_value(headers, self.user_header).strip()
        if not user:
            return None
        raw_role = _header_value(headers, self.role_header)
        return user, self.role_from_header(raw_role)


# ---------------------------------------------------------------------------
# Optional console session auth (password login + CSRF)
# ---------------------------------------------------------------------------

CONSOLE_COOKIE = "mm_session"
DEFAULT_CONSOLE_TTL_HOURS = 12.0
CONSOLE_LOGIN_MAX_FAILS = 10
CONSOLE_LOGIN_WINDOW = 60.0  # seconds
CONSOLE_LOGIN_CSRF_TTL = 600  # seconds a rendered login form stays valid
_SESSION_KEY_CONTEXT = b"machine-mail-console-session-v1"


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    padded = text + "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def parse_cookies(header: str) -> dict[str, str]:
    """Parse a Cookie request header into a name -> value map (first wins)."""
    out: dict[str, str] = {}
    for part in (header or "").split(";"):
        if "=" not in part:
            continue
        name, value = part.split("=", 1)
        name = name.strip()
        if name and name not in out:
            out[name] = value.strip()
    return out


class ConsoleAuth:
    """Password-based browser console session auth.

    Active only when a non-empty password is configured. State (failed-login
    counters and logout revocations) is per-process and thread-safe.

    Sessions carry a single console role from ``INBOX_CONSOLE_ROLE`` (default
    "admin"; values viewer/approver/admin; an unrecognized non-empty value
    falls back to "viewer"). A cookie is only accepted while its role matches
    the currently configured role.
    """

    def __init__(
        self,
        password: str = "",
        ttl_hours: float = DEFAULT_CONSOLE_TTL_HOURS,
        max_fails: int = CONSOLE_LOGIN_MAX_FAILS,
        fail_window: float = CONSOLE_LOGIN_WINDOW,
        role: str = "admin",
    ) -> None:
        role_norm = str(role or "admin").strip().lower()
        if role_norm not in ROLES:
            raise ValueError(f"invalid console role {role!r} (must be one of {ROLES})")
        self.role = role_norm
        self._password = password or ""
        self._password_digest = (
            hashlib.sha256(self._password.encode("utf-8")).digest() if self._password else b""
        )
        self.ttl_seconds = max(1, int(round(float(ttl_hours) * 3600)))
        self.max_fails = int(max_fails)
        self.fail_window = float(fail_window)
        self._key = (
            hmac.new(self._password.encode("utf-8"), _SESSION_KEY_CONTEXT, hashlib.sha256).digest()
            if self._password
            else b""
        )
        self._lock = threading.Lock()
        self._fails: dict[str, list[float]] = {}
        self._revoked: dict[str, float] = {}

    @property
    def enabled(self) -> bool:
        return bool(self._password)

    @classmethod
    def from_env(cls) -> "ConsoleAuth":
        """Build from INBOX_CONSOLE_PASSWORD / INBOX_CONSOLE_PASSWORD_FILE,
        INBOX_CONSOLE_TTL_HOURS and INBOX_CONSOLE_ROLE. Returns a disabled
        instance when the password is unset. An unrecognized INBOX_CONSOLE_ROLE
        falls back to the least-privileged role "viewer"."""
        password = os.environ.get("INBOX_CONSOLE_PASSWORD", "").strip()
        if not password:
            path = os.environ.get("INBOX_CONSOLE_PASSWORD_FILE", "").strip()
            if path:
                with open(path, "r", encoding="utf-8") as f:
                    password = f.read().strip()
        ttl = DEFAULT_CONSOLE_TTL_HOURS
        raw_ttl = os.environ.get("INBOX_CONSOLE_TTL_HOURS", "").strip()
        if raw_ttl:
            try:
                parsed = float(raw_ttl)
            except ValueError:
                parsed = DEFAULT_CONSOLE_TTL_HOURS
            if parsed > 0:
                ttl = parsed
        raw_role = os.environ.get("INBOX_CONSOLE_ROLE", "").strip().lower()
        if not raw_role:
            role = "admin"
        elif raw_role in ROLES:
            role = raw_role
        else:
            role = "viewer"  # least privilege for an invalid configuration value
        return cls(password, ttl_hours=ttl, role=role)

    # -- password -----------------------------------------------------------
    def check_password(self, candidate: str) -> bool:
        """Constant-time password check (compares fixed-size digests)."""
        if not self.enabled:
            return False
        digest = hashlib.sha256((candidate or "").encode("utf-8")).digest()
        return hmac.compare_digest(digest, self._password_digest)

    # -- session tokens -----------------------------------------------------
    def _sign(self, purpose: bytes, payload_b64: str) -> str:
        mac = hmac.new(self._key, purpose + payload_b64.encode("ascii"), hashlib.sha256).digest()
        return _b64url_encode(mac)

    def make_session(self, now: float | None = None) -> tuple[str, str, int]:
        """Create a signed session cookie value.

        Returns (cookie_value, csrf_token, max_age_seconds).
        """
        if not self.enabled:
            raise ValueError("console auth is disabled")
        ts = time.time() if now is None else now
        payload = {
            "role": self.role,
            "iat": int(ts),
            "exp": int(ts) + self.ttl_seconds,
            "jti": secrets.token_hex(16),
        }
        raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        b64 = _b64url_encode(raw)
        token = b64 + "." + self._sign(b"session:", b64)
        return token, self.csrf_for(payload), self.ttl_seconds

    def verify_session(self, token: str, now: float | None = None) -> dict[str, Any] | None:
        """Validate a session cookie value; return its payload or None."""
        if not self.enabled or not isinstance(token, str) or "." not in token:
            return None
        b64, sig = token.split(".", 1)
        if not b64 or not sig:
            return None
        if not hmac.compare_digest(self._sign(b"session:", b64), sig):
            return None
        try:
            payload = json.loads(_b64url_decode(b64).decode("utf-8"))
        except Exception:
            return None
        if not isinstance(payload, dict) or payload.get("role") != self.role:
            return None
        exp = payload.get("exp")
        jti = payload.get("jti")
        if not isinstance(exp, int) or isinstance(exp, bool):
            return None
        if not isinstance(jti, str) or not jti:
            return None
        ts = time.time() if now is None else now
        if exp <= ts:
            return None
        with self._lock:
            for old in [k for k, v in self._revoked.items() if v <= ts]:
                del self._revoked[old]
            if jti in self._revoked:
                return None
        return payload

    def revoke(self, payload: dict[str, Any]) -> None:
        """Invalidate a session server-side until its natural expiry."""
        jti = payload.get("jti") if isinstance(payload, dict) else None
        exp = payload.get("exp") if isinstance(payload, dict) else None
        if not isinstance(jti, str) or not jti or not isinstance(exp, int):
            return
        with self._lock:
            self._revoked[jti] = float(exp)

    # -- CSRF ---------------------------------------------------------------
    def csrf_for(self, payload: dict[str, Any]) -> str:
        """Per-session CSRF token: HMAC(signing_key, "csrf:" + session jti)."""
        jti = str(payload.get("jti", "")) if isinstance(payload, dict) else ""
        if not self.enabled or not jti:
            return ""
        return hmac.new(self._key, b"csrf:" + jti.encode("utf-8"), hashlib.sha256).hexdigest()

    def verify_csrf(self, payload: dict[str, Any] | None, token: str) -> bool:
        if not self.enabled or not payload:
            return False
        expected = self.csrf_for(payload)
        return bool(expected) and isinstance(token, str) and hmac.compare_digest(
            expected, token.strip()
        )

    def make_login_csrf(self, now: float | None = None) -> str:
        """Signed, expiring hidden token for the login form."""
        if not self.enabled:
            return ""
        ts = time.time() if now is None else now
        payload = {"exp": int(ts) + CONSOLE_LOGIN_CSRF_TTL, "nonce": secrets.token_hex(8)}
        b64 = _b64url_encode(
            json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        )
        return b64 + "." + self._sign(b"login:", b64)

    def verify_login_csrf(self, token: str, now: float | None = None) -> bool:
        if not self.enabled or not isinstance(token, str):
            return False
        token = token.strip()
        if "." not in token:
            return False
        b64, sig = token.split(".", 1)
        if not b64 or not sig:
            return False
        if not hmac.compare_digest(self._sign(b"login:", b64), sig):
            return False
        try:
            payload = json.loads(_b64url_decode(b64).decode("utf-8"))
        except Exception:
            return False
        if not isinstance(payload, dict) or not payload.get("nonce"):
            return False
        exp = payload.get("exp")
        if not isinstance(exp, int) or isinstance(exp, bool):
            return False
        ts = time.time() if now is None else now
        return exp > ts

    # -- failed-login rate limit (per IP, sliding window) -------------------
    def _recent_failures_locked(self, ip: str, ts: float) -> list[float]:
        arr = [t for t in self._fails.get(ip, []) if t > ts - self.fail_window]
        if arr:
            self._fails[ip] = arr
        else:
            self._fails.pop(ip, None)
        return arr

    def login_locked(self, ip: str, now: float | None = None) -> bool:
        if not self.enabled:
            return False
        ts = time.time() if now is None else now
        with self._lock:
            return len(self._recent_failures_locked(ip, ts)) >= self.max_fails

    def record_login_failure(self, ip: str, now: float | None = None) -> None:
        if not self.enabled:
            return
        ts = time.time() if now is None else now
        with self._lock:
            arr = self._recent_failures_locked(ip, ts)
            arr.append(ts)
            self._fails[ip] = arr

    def reset_login_failures(self, ip: str) -> None:
        with self._lock:
            self._fails.pop(ip, None)


# ---------------------------------------------------------------------------
# Opt-in HTTP API rate limiting (token bucket, per key)
# ---------------------------------------------------------------------------


class ApiRateLimiter:
    """Thread-safe, per-key token bucket for opt-in HTTP API rate limits.

    ``limit`` tokens replenish per ``window_s`` seconds (default 60, i.e.
    "per minute") up to ``burst`` (default ``limit``). ``consume(key)``
    atomically takes one token and returns ``(allowed, remaining,
    retry_after_s)``; ``available(key)`` peeks without consuming. The key table
    is bounded (LRU eviction) so spoofed client addresses cannot exhaust memory.
    """

    def __init__(
        self,
        limit: int,
        burst: int | None = None,
        window_s: float = 60.0,
        max_keys: int = 4096,
        clock: Callable[[], float] | None = None,
    ) -> None:
        limit = int(limit)
        if limit <= 0:
            raise ValueError("limit must be positive")
        window = float(window_s)
        if window <= 0:
            raise ValueError("window_s must be positive")
        burst_val = limit if burst is None else int(burst)
        if burst_val <= 0:
            raise ValueError("burst must be positive")
        self.limit = limit
        self.window_s = window
        self.burst = float(burst_val)
        self.rate = limit / window  # tokens per second
        self.max_keys = int(max_keys)
        if self.max_keys <= 0:
            raise ValueError("max_keys must be positive")
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        # key -> (tokens, last_refill_monotonic)
        self._buckets: OrderedDict[str, tuple[float, float]] = OrderedDict()

    def _tokens_locked(self, key: str, now: float, persist: bool) -> float:
        entry = self._buckets.get(key)
        if entry is None:
            return self.burst
        tokens, last = entry
        tokens = min(self.burst, tokens + max(0.0, now - last) * self.rate)
        if persist:
            self._buckets[key] = (tokens, now)
        return tokens

    @staticmethod
    def _retry_s(tokens: float, rate: float) -> int:
        missing = 1.0 - tokens
        if missing <= 0:
            return 0
        return max(1, int(math.ceil(missing / rate)))

    def available(self, key: str) -> tuple[bool, int, int]:
        """Peek: (would_allow, remaining_after_one, retry_after_s)."""
        with self._lock:
            tokens = self._tokens_locked(str(key), self._clock(), persist=False)
            if tokens >= 1.0:
                return True, max(0, int(tokens + 1e-9) - 1), 0
            return False, 0, self._retry_s(tokens, self.rate)

    def consume(self, key: str) -> tuple[bool, int, int]:
        """Atomically take one token: (allowed, remaining, retry_after_s)."""
        with self._lock:
            now = self._clock()
            tokens = self._tokens_locked(str(key), now, persist=True)
            if tokens >= 1.0:
                tokens -= 1.0
                allowed = True
                remaining = max(0, int(tokens + 1e-9))
                retry = 0
            else:
                allowed = False
                remaining = 0
                retry = self._retry_s(tokens, self.rate)
            self._buckets[str(key)] = (tokens, now)
            self._buckets.move_to_end(str(key))
            while len(self._buckets) > self.max_keys:
                self._buckets.popitem(last=False)
            return allowed, remaining, retry

    def allow(self, key: str) -> bool:
        return self.consume(key)[0]

    def retry_after(self, key: str) -> int:
        """Seconds until one token is available for ``key`` (0 when ready)."""
        with self._lock:
            tokens = self._tokens_locked(str(key), self._clock(), persist=False)
            return self._retry_s(tokens, self.rate)

    def __len__(self) -> int:
        with self._lock:
            return len(self._buckets)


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
