"""HTTP server for Inbox: JSON API + single-page UI (stdlib only)."""
from __future__ import annotations

import html
import json
import os
import platform
import queue
import ssl
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from postboxd.ratelimit import TokenBucketLimiter
from postboxd.verification import badge_catalog

from .auth import (
    CONSOLE_COOKIE,
    ApiRateLimiter,
    AuthError,
    AuthPolicy,
    ConsoleAuth,
    ProxyAuth,
    env_flag,
    load_keys_from_env,
    parse_cookies,
    required_role_for,
    role_satisfies,
    verify_signed_request,
)
from .api_v1 import ApiV1, AuthContext, RawResponse
from .errors import ApiError
from .pwa import icon_png, manifest, service_worker
from .store import InboxStore
from .taxonomy import taxonomy
from .ui import LOGIN_PAGE, WEB_UI

MAX_BODY = 64 * 1024
MAX_ATTACH_BODY = 12 * 1024 * 1024  # base64 of an 8 MiB attachment plus JSON overhead
MAX_JMAP_BODY = 1000000  # matches "maxSizeRequest" in the JMAP session resource
_START = time.time()

# GET paths served without signed-request auth: the console shell, health,
# Prometheus metrics, the SSE stream (EventSource cannot send headers) and
# installable-app assets.
PUBLIC_GET_PATHS = frozenset(
    {"/", "/healthz", "/metrics", "/api/events", "/manifest.webmanifest", "/sw.js",
     "/icon-192.png", "/icon-512.png", "/icon-512-maskable.png"}
)

# GET paths that stay public even when console session auth is enabled.
CONSOLE_PUBLIC_GET_PATHS = frozenset(
    {"/healthz", "/metrics", "/manifest.webmanifest", "/sw.js",
     "/icon-192.png", "/icon-512.png", "/icon-512-maskable.png"}
)

# Machine-readable protocol paths: unauthenticated requests get a JSON 401
# instead of the HTML sign-in page.
JMAP_GET_PATHS = frozenset({"/.well-known/jmap"})

# POST paths that are read-only: a valid console session is enough, because a
# cross-site form cannot send application/json and the handler mutates nothing.
CSRF_EXEMPT_POST_PATHS = frozenset({"/jmap"})

# POST paths that read only: any authenticated signed key may call them, so a
# "viewer" role can run JMAP queries (which travel over POST by design).
READ_ONLY_POST_PATHS = frozenset({"/jmap"})

CSRF_META_PLACEHOLDER = '<meta name="csrf-token" content=""/>'

SECURITY_HEADERS = (
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    (
        "Content-Security-Policy",
        "default-src 'self'; style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "connect-src 'self'; frame-ancestors 'none'",
    ),
)
HSTS_HEADER = ("Strict-Transport-Security", "max-age=31536000; includeSubDomains")


def _env_int(name: str, default: int = 0) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _env_float(name: str, default: float = 0.0) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


class HttpRateLimits:
    """Opt-in HTTP API rate limits, read from the environment at startup.

    INBOX_RATE_LIMIT_PER_MIN  general limit for mutating /api/* requests (0 = off)
    INBOX_RATE_LIMIT_BURST    burst size (default = limit)
    INBOX_RATE_WINDOW_S       refill window in seconds (default 60; tests use small)
    INBOX_COMPOSE_PER_MIN     stricter limit for /api/compose (unset = inherit general)
    INBOX_ATTACH_PER_MIN      stricter limit for /api/attach (unset = inherit general)
    """

    def __init__(
        self,
        general: ApiRateLimiter | None = None,
        compose: ApiRateLimiter | None = None,
        attach: ApiRateLimiter | None = None,
    ) -> None:
        self.general = general
        self.compose = compose
        self.attach = attach

    @property
    def enabled(self) -> bool:
        return any(lim is not None for lim in (self.general, self.compose, self.attach))

    @classmethod
    def from_env(cls) -> "HttpRateLimits":
        window_s = _env_float("INBOX_RATE_WINDOW_S", 60.0)
        if window_s <= 0:
            window_s = 60.0
        general: ApiRateLimiter | None = None
        per_min = _env_int("INBOX_RATE_LIMIT_PER_MIN", 0)
        if per_min > 0:
            raw_burst = os.environ.get("INBOX_RATE_LIMIT_BURST", "").strip()
            burst = _env_int("INBOX_RATE_LIMIT_BURST", per_min) if raw_burst else per_min
            if burst <= 0:
                burst = per_min
            general = ApiRateLimiter(per_min, burst=burst, window_s=window_s)

        def route_limiter(var: str) -> ApiRateLimiter | None:
            raw = os.environ.get(var, "").strip()
            if not raw:
                return None  # unset -> inherit the general bucket
            n = _env_int(var, 0)
            return ApiRateLimiter(n, burst=n, window_s=window_s) if n > 0 else None

        return cls(
            general=general,
            compose=route_limiter("INBOX_COMPOSE_PER_MIN"),
            attach=route_limiter("INBOX_ATTACH_PER_MIN"),
        )

    def route_for(self, path: str) -> ApiRateLimiter | None:
        if path == "/api/compose":
            return self.compose
        if path == "/api/attach":
            return self.attach
        return None


class QuotaLimits:
    """Opt-in storage quotas read from the environment at startup."""

    def __init__(self, max_threads: int | None = None, max_storage_mb: int | float | None = None) -> None:
        self.max_threads = int(max_threads) if max_threads else None
        self.max_storage_mb = max_storage_mb if max_storage_mb else None
        self.max_storage_bytes = (
            int(self.max_storage_mb * 1024 * 1024) if self.max_storage_mb else None
        )

    @property
    def enabled(self) -> bool:
        return self.max_threads is not None or self.max_storage_bytes is not None

    @classmethod
    def from_env(cls) -> "QuotaLimits":
        max_threads = _env_int("INBOX_MAX_THREADS", 0)
        max_storage_mb: int | float | None = None
        raw_mb = os.environ.get("INBOX_MAX_STORAGE_MB", "").strip()
        if raw_mb:
            try:
                mb = float(raw_mb)
            except ValueError:
                mb = 0.0
            if mb > 0:
                max_storage_mb = int(mb) if mb.is_integer() else mb
        return cls(
            max_threads=max_threads if max_threads > 0 else None,
            max_storage_mb=max_storage_mb,
        )


def compute_usage(store: InboxStore) -> dict[str, Any]:
    """Live store usage: thread/message/blob counts and estimated bytes.

    Storage bytes = compact JSON snapshot of the store plus attachment blob
    payload bytes (from SQLite when persistent, otherwise the in-memory blobs).
    """
    with store._lock:
        threads = list(store.threads)
        snapshot_bytes = len(
            json.dumps(store._snapshot(), separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        )
    if store.persistence is not None:
        with store.persistence._lock:
            row = store.persistence._conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(LENGTH(data)), 0) FROM blobs"
            ).fetchone()
        blob_count = int(row[0] or 0)
        blob_bytes = int(row[1] or 0)
    else:
        records = list(store.attachments._mem.values())
        blob_count = len(records)
        blob_bytes = sum(len(rec.get("data") or b"") for rec in records)
    return {
        "threads": sum(1 for t in threads if not t.get("deleted")),
        "deleted_threads": sum(1 for t in threads if t.get("deleted")),
        "messages": sum(len(t.get("messages") or []) for t in threads),
        "blobs": blob_count,
        "storage_bytes": snapshot_bytes + blob_bytes,
    }


def _quota_error(
    store: InboxStore, quotas: QuotaLimits, path: str, body: dict[str, Any]
) -> tuple[int, dict[str, Any]] | None:
    """Return (507, payload) when a compose/attach would exceed a quota."""
    if not quotas.enabled:
        return None
    if path == "/api/compose":
        is_reply = bool(body.get("reply_to_thread"))
        need_usage = (not is_reply and quotas.max_threads is not None) or quotas.max_storage_bytes is not None
        usage = compute_usage(store) if need_usage else None
        if (
            not is_reply
            and quotas.max_threads is not None
            and usage is not None
            and usage["threads"] >= quotas.max_threads
        ):
            return 507, {
                "error": "quota exceeded",
                "limit": "threads",
                "current": usage["threads"],
                "max": quotas.max_threads,
            }
        if quotas.max_storage_bytes is not None and usage is not None:
            try:
                estimate = len(
                    json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                ) + 256
            except (TypeError, ValueError):
                estimate = 1024
            if usage["storage_bytes"] + estimate > quotas.max_storage_bytes:
                return 507, {
                    "error": "quota exceeded",
                    "limit": "storage",
                    "current": usage["storage_bytes"],
                    "max": quotas.max_storage_bytes,
                }
        return None
    if path == "/api/attach" and quotas.max_storage_bytes is not None:
        data_b64 = body.get("data_b64")
        if isinstance(data_b64, str) and data_b64:
            estimate = (len(data_b64) * 3) // 4
            if data_b64.endswith("=="):
                estimate = max(0, estimate - 2)
            elif data_b64.endswith("="):
                estimate = max(0, estimate - 1)
            usage = compute_usage(store)
            if usage["storage_bytes"] + estimate > quotas.max_storage_bytes:
                return 507, {
                    "error": "quota exceeded",
                    "limit": "storage",
                    "current": usage["storage_bytes"],
                    "max": quotas.max_storage_bytes,
                }
    return None


def render_shell(csrf_token: str = "") -> str:
    """Inject the per-session CSRF meta tag into the console shell."""
    meta = (
        f'<meta name="csrf-token" content="{html.escape(csrf_token, quote=True)}"/>'
        if csrf_token else ""
    )
    return WEB_UI.replace(CSRF_META_PLACEHOLDER, meta, 1)


def render_login(csrf_token: str, error: str = "") -> str:
    """Render the minimal sign-in page with a signed hidden CSRF token."""
    return (
        LOGIN_PAGE.replace("{{csrf}}", html.escape(csrf_token, quote=True))
        .replace("{{error}}", html.escape(error, quote=True))
    )


def render_metrics(store: InboxStore, uptime_s: int | None = None) -> str:
    """Prometheus text exposition format (version 0.0.4), computed live."""
    m = store.metrics()
    uptime = int(time.time() - _START) if uptime_s is None else int(uptime_s)
    lines = [
        "# HELP machine_mail_up Whether the inbox store is reachable (1 = up).",
        "# TYPE machine_mail_up gauge",
        "machine_mail_up 1",
        "# HELP machine_mail_uptime_seconds Seconds since the HTTP server module started.",
        "# TYPE machine_mail_uptime_seconds gauge",
        f"machine_mail_uptime_seconds {uptime}",
        "# HELP machine_mail_threads_total Threads in the store.",
        "# TYPE machine_mail_threads_total gauge",
        f"machine_mail_threads_total {m['threads']}",
        "# HELP machine_mail_messages_total Messages across all threads.",
        "# TYPE machine_mail_messages_total gauge",
        f"machine_mail_messages_total {m['messages']}",
        "# HELP machine_mail_verified_total Threads from a verified machine.",
        "# TYPE machine_mail_verified_total gauge",
        f"machine_mail_verified_total {m['verified']}",
        "# HELP machine_mail_quarantined_total Quarantined threads.",
        "# TYPE machine_mail_quarantined_total gauge",
        f"machine_mail_quarantined_total {m['quarantined']}",
        "# HELP machine_mail_events_total Audit events recorded in memory.",
        "# TYPE machine_mail_events_total gauge",
        f"machine_mail_events_total {m['events']}",
    ]
    try:
        from .mcp import TOOLS

        lines += [
            "# HELP machine_mail_mcp_tools_total MCP tools exposed on /mcp.",
            "# TYPE machine_mail_mcp_tools_total gauge",
            f"machine_mail_mcp_tools_total {len(TOOLS)}",
        ]
    except Exception:
        pass
    version = platform.python_version().replace("\\", "").replace('"', "")
    lines += [
        "# HELP machine_mail_python_info Python runtime version.",
        "# TYPE machine_mail_python_info gauge",
        f'machine_mail_python_info{{version="{version}"}} 1',
    ]
    return "\n".join(lines) + "\n"


class InboxHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr: tuple[str, int], store: InboxStore, limiter: TokenBucketLimiter | None = None,
                 auth: AuthPolicy | None = None, console: ConsoleAuth | None = None,
                 rate_limits: HttpRateLimits | None = None, quotas: QuotaLimits | None = None,
                 proxy_auth: ProxyAuth | None = None) -> None:
        self.store = store
        # Per-IP token bucket; generous defaults so a browser (HTML + API + SSE)
        # never notices, while floods get 429.
        self.limiter = limiter if limiter is not None else TokenBucketLimiter(rate=50.0, burst=200.0)
        # Signed-request auth turns on automatically when keys are configured
        # (INBOX_AUTH_KEYS / INBOX_AUTH_KEYS_FILE); otherwise it stays off.
        self.auth = auth if auth is not None else AuthPolicy(load_keys_from_env())
        # Optional browser console login (INBOX_CONSOLE_PASSWORD / _FILE).
        self.console = console if console is not None else ConsoleAuth.from_env()
        # Opt-in reverse-proxy / OIDC-style header auth (INBOX_PROXY_AUTH=1
        # only takes effect together with INBOX_TRUST_PROXY=1).
        self.proxy_auth = proxy_auth if proxy_auth is not None else ProxyAuth.from_env()
        # Opt-in API rate limits and storage quotas (both disabled by default).
        self.trust_proxy = env_flag("INBOX_TRUST_PROXY")
        self.rate_limits = rate_limits if rate_limits is not None else HttpRateLimits.from_env()
        self.quotas = quotas if quotas is not None else QuotaLimits.from_env()
        super().__init__(addr, _Handler)


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:  # keep output clean
        pass

    def _console(self) -> ConsoleAuth | None:
        console = getattr(self.server, "console", None)
        return console if console is not None and console.enabled else None

    def end_headers(self) -> None:  # noqa: N802
        security_on = (
            self._console() is not None
            or os.environ.get("INBOX_SECURITY_HEADERS", "").strip() == "1"
        )
        hsts_on = (
            os.environ.get("INBOX_HSTS", "").strip() == "1"
            and self._is_https_request()
        )
        pending = getattr(self, "_pending_headers", None) or {}
        if security_on or hsts_on or pending:
            existing = b"".join(getattr(self, "_headers_buffer", []) or []).lower()
            if security_on:
                for name, value in SECURITY_HEADERS:
                    if (name.lower() + ":").encode("latin-1") not in existing:
                        self.send_header(name, value)
            if hsts_on and b"strict-transport-security:" not in existing:
                self.send_header(*HSTS_HEADER)
            for name, value in pending.items():
                if (name.lower() + ":").encode("latin-1") not in existing:
                    self.send_header(name, value)
        self._pending_headers = {}
        super().end_headers()

    def _json(self, code: int, payload: Any, extra: dict[str, str] | None = None) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        if self._console() is not None:
            self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _html(self, code: int, html_text: str) -> None:
        body = html_text.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if self._console() is not None:
            self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _bytes(self, code: int, body: bytes, content_type: str, extra: dict[str, str] | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _signed_auth(
        self, method: str, body: bytes
    ) -> tuple[int | None, str | None, str | None, str | None]:
        """Check signed-request auth without writing a response.

        Returns ``(code, pubkey, role, required)``:
          (None, None, None, None) when signed-request auth is not configured,
          (200, pubkey, role, required) when valid and permitted,
          (403, None, role, required) when the role is below the route's
          minimum role, or (401, None, None, None) when verification/role
          lookup failed.
        """
        policy = getattr(self.server, "auth", None)
        if policy is None or not policy.enabled:
            return None, None, None, None
        path = urlparse(self.path).path
        # Exemptions: the console shell, health and the installable-app assets
        # are public; the SSE stream cannot carry an Authorization header from
        # EventSource; provider webhooks authenticate with their own HMAC.
        if method == "GET" and path in PUBLIC_GET_PATHS:
            return 200, None, None, None
        if method == "POST" and path.startswith("/api/webhooks/"):
            return 200, None, None, None
        try:
            pubkey = verify_signed_request(
                self.headers.get("Authorization", ""), method, self.path, body
            )
        except AuthError:
            return 401, None, None, None
        role = policy.role_for(pubkey)
        if role is None:
            return 401, None, None, None
        required = required_role_for(method, path)
        if not policy.can(role, method, path):
            return 403, None, role, required
        return 200, pubkey, role, required

    def _proxy_identity(self) -> tuple[str, str] | None:
        """Trusted reverse-proxy identity ``(user, role)`` or None."""
        proxy = getattr(self.server, "proxy_auth", None)
        if proxy is None or not proxy.enabled:
            return None
        return proxy.identity_from_headers(self.headers)

    @staticmethod
    def _role_allowed(role: str | None, method: str, path: str) -> tuple[bool, str]:
        """Return (allowed, required_role) for a role against a route."""
        required = required_role_for(method, path)
        return role_satisfies(role, required), required

    def _send_forbidden(self, role: str | None, required: str) -> None:
        self._json(
            403,
            {"error": "forbidden", "required": required, "role": role or ""},
        )

    def _authorize(self, method: str, body: bytes) -> bool:
        """Enforce signed-request auth when enabled. Returns True when the
        request may proceed; otherwise sends 401/403 and returns False."""
        policy = getattr(self.server, "auth", None)
        if policy is None or not policy.enabled:
            return True
        code, _pub, role, required = self._signed_auth(method, body)
        if code == 200:
            return True
        if code == 403:
            self._send_forbidden(role, required or required_role_for(method, urlparse(self.path).path))
        else:
            self._json(401, {"error": "auth required"})
        return False

    # -- console session helpers -------------------------------------------
    def _session(self) -> dict[str, Any] | None:
        console = self._console()
        if console is None:
            return None
        token = parse_cookies(self.headers.get("Cookie", "")).get(CONSOLE_COOKIE, "")
        if not token:
            return None
        return console.verify_session(token)

    def _is_https_request(self) -> bool:
        proto = self.headers.get("X-Forwarded-Proto", "").split(",")[0].strip().lower()
        if proto == "https":
            return True
        try:
            return isinstance(self.request, ssl.SSLSocket)
        except Exception:
            return False

    # -- opt-in API rate limiting helpers ----------------------------------
    def _rate_key(self) -> str:
        """Client identity for rate limiting: XFF first hop only when trusted."""
        if getattr(self.server, "trust_proxy", False):
            first = self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
            if first:
                return first
        return str(self.client_address[0])

    def _send_rate_limited(self, limiter: ApiRateLimiter, retry: int) -> None:
        retry = max(1, int(retry))
        self._json(
            429,
            {"error": "rate limited", "retry_after_s": retry},
            extra={
                "Retry-After": str(retry),
                "X-RateLimit-Limit": str(limiter.limit),
                "X-RateLimit-Remaining": "0",
            },
        )

    def _rate_limit_headers(self, path: str) -> dict[str, str] | None:
        """Apply opt-in API rate limits to a mutating request.

        Returns response headers to attach, or None when a 429 was sent.
        """
        limits = getattr(self.server, "rate_limits", None)
        if limits is None or not limits.enabled or not path.startswith("/api/"):
            return {}
        chain: list[ApiRateLimiter] = []
        if limits.general is not None:
            chain.append(limits.general)
        route = limits.route_for(path)
        if route is not None:
            chain.append(route)
        if not chain:
            return {}
        key = self._rate_key()
        for limiter in chain:
            allowed, _, retry = limiter.available(key)
            if not allowed:
                self._send_rate_limited(limiter, retry)
                return None
        headers: dict[str, str] = {}
        for limiter in chain:
            allowed, remaining, _ = limiter.consume(key)
            if not allowed:
                self._send_rate_limited(limiter, limiter.retry_after(key))
                return None
            headers["X-RateLimit-Limit"] = str(limiter.limit)
            headers["X-RateLimit-Remaining"] = str(remaining)
        return headers

    def _handle_unsupported_mutation(self) -> None:
        path = urlparse(self.path).path
        if path.startswith("/api/") and not path.startswith("/api/webhooks/"):
            limits = getattr(self.server, "rate_limits", None)
            if limits is not None and limits.general is not None:
                allowed, remaining, retry = limits.general.consume(self._rate_key())
                if not allowed:
                    self._send_rate_limited(limits.general, retry)
                    return
                self._pending_headers = {
                    "X-RateLimit-Limit": str(limits.general.limit),
                    "X-RateLimit-Remaining": str(remaining),
                }
        self._json(405, {"error": "method not allowed"})

    def do_PATCH(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path.startswith("/api/v1/"):
            if not self.server.limiter.allow(str(self.client_address[0])):  # type: ignore[attr-defined]
                self._json(429, ApiError("rate_limit_exceeded").to_dict(), {"Retry-After": "1"})
                return
            raw_v1 = self._read_v1_body()
            if raw_v1 is not None:
                self._handle_v1("PATCH", raw_v1)
            return
        self._handle_unsupported_mutation()

    def do_DELETE(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path.startswith("/api/v1/"):
            if not self.server.limiter.allow(str(self.client_address[0])):  # type: ignore[attr-defined]
                self._json(429, ApiError("rate_limit_exceeded").to_dict(), {"Retry-After": "1"})
                return
            raw_v1 = self._read_v1_body()
            if raw_v1 is not None:
                self._handle_v1("DELETE", raw_v1)
            return
        self._handle_unsupported_mutation()

    def do_PUT(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path.startswith("/api/v1/"):
            if not self.server.limiter.allow(str(self.client_address[0])):  # type: ignore[attr-defined]
                self._json(429, ApiError("rate_limit_exceeded").to_dict(), {"Retry-After": "1"})
                return
            raw_v1 = self._read_v1_body()
            if raw_v1 is not None:
                self._handle_v1("PUT", raw_v1)
            return
        self._handle_unsupported_mutation()

    def _session_cookie_header(self, value: str, max_age: int) -> str:
        parts = [
            f"{CONSOLE_COOKIE}={value}", "Path=/", "HttpOnly", "SameSite=Strict",
            f"Max-Age={max_age}",
        ]
        if self._is_https_request():
            parts.append("Secure")
        return "; ".join(parts)

    def _wants_json(self) -> bool:
        accept = self.headers.get("Accept", "").lower()
        ctype = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
        return "application/json" in accept or ctype == "application/json"

    def _login_page(self, code: int, error: str = "") -> None:
        console = self._console()
        csrf = console.make_login_csrf() if console is not None else ""
        self._html(code, render_login(csrf, error))

    def _handle_login(self, raw_bytes: bytes) -> None:
        console = self._console()
        assert console is not None
        ip = str(self.client_address[0])
        wants_json = self._wants_json()
        if console.login_locked(ip):
            if wants_json:
                self._json(429, {"error": "too many failed attempts; try again later"})
            else:
                self._login_page(429, "Too many failed attempts. Try again in a minute.")
            return
        ctype = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
        password = ""
        csrf = ""
        if ctype == "application/json":
            try:
                body = json.loads((raw_bytes or b"{}").decode("utf-8") or "{}")
            except (json.JSONDecodeError, UnicodeDecodeError):
                self._json(400, {"error": "invalid JSON body"})
                return
            if isinstance(body, dict):
                password = str(body.get("password", "") or "")
                csrf = str(body.get("csrf", "") or body.get("csrf_token", "") or "")
        else:
            form = parse_qs((raw_bytes or b"").decode("utf-8", "replace"), keep_blank_values=True)
            password = (form.get("password") or [""])[0]
            csrf = (form.get("csrf") or form.get("csrf_token") or [""])[0]
        if not console.verify_login_csrf(csrf):
            console.record_login_failure(ip)
            if wants_json:
                self._json(403, {"error": "invalid csrf token"})
            else:
                self._login_page(403, "Session expired. Please try again.")
            return
        if not console.check_password(password):
            console.record_login_failure(ip)
            if wants_json:
                self._json(401, {"error": "invalid credentials"})
            else:
                self._login_page(401, "Incorrect password.")
            return
        console.reset_login_failures(ip)
        token, csrf_token, max_age = console.make_session()
        cookie = self._session_cookie_header(token, max_age)
        if wants_json:
            body = json.dumps({"ok": True, "csrf_token": csrf_token}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Set-Cookie", cookie)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(303)
        self.send_header("Location", "/")
        self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def _handle_logout(self) -> None:
        console = self._console()
        assert console is not None
        session = self._session()
        if session is not None:
            if not console.verify_csrf(session, self.headers.get("X-CSRF-Token", "")):
                self._json(403, {"error": "csrf required"})
                return
            console.revoke(session)
        clear_cookie = self._session_cookie_header("", 0)
        if self._wants_json():
            body = json.dumps({"ok": True}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Set-Cookie", clear_cookie)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(303)
        self.send_header("Location", "/")
        self.send_header("Set-Cookie", clear_cookie)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    # -- v1 API -------------------------------------------------------------
    def _v1_auth(self, method: str, raw_bytes: bytes) -> AuthContext:
        """Resolve the caller for /api/v1/: bearer API key or local admin."""
        store: InboxStore = self.server.store  # type: ignore[attr-defined]
        auth_header = self.headers.get("Authorization", "")
        scheme, _, token = auth_header.partition(" ")
        if scheme.lower() == "bearer":
            rec = store.inboxes.verify_token(token.strip())
            if rec is None:
                raise ApiError("invalid_api_key")
            return AuthContext(kind="api_key", key=rec, actor=f"api_key:{rec.api_key_id}")
        console = self._console()
        if console is not None:
            session = self._session()
            if session is not None:
                if str(session.get("role", "admin")) != "admin":
                    raise ApiError(
                        "forbidden",
                        "This console session is not an administrator.",
                        fix="Sign in as an admin or use an API key.",
                    )
                if method != "GET" and not console.verify_csrf(
                    session, self.headers.get("X-CSRF-Token", "")
                ):
                    raise ApiError(
                        "forbidden",
                        "CSRF token required.",
                        fix="Send the X-CSRF-Token header from the console page.",
                    )
                return AuthContext(kind="admin", actor=f"console:{session.get('sub', 'user')}")
        proxy_id = self._proxy_identity()
        if proxy_id is not None:
            if proxy_id[1] != "admin":
                raise ApiError(
                    "forbidden",
                    "This proxy identity is not an administrator.",
                    fix="Use an admin identity or an API key.",
                )
            return AuthContext(kind="admin", actor=f"proxy:{proxy_id[0]}")
        policy = getattr(self.server, "auth", None)
        if policy is not None and policy.enabled:
            try:
                pubkey = verify_signed_request(auth_header, method, self.path, raw_bytes)
            except AuthError as exc:
                raise ApiError("unauthorized") from exc
            role = policy.role_for(pubkey)
            if role is None:
                raise ApiError("invalid_api_key", "The signed key is not recognized.")
            if role != "admin":
                raise ApiError(
                    "forbidden",
                    "This signed key is not an administrator.",
                    fix="Use an admin key or an API key.",
                )
            return AuthContext(kind="admin", actor=f"signed:{pubkey[:16]}")
        if console is not None:
            raise ApiError("unauthorized")
        return AuthContext(kind="admin", actor="local")

    def _handle_v1(self, method: str, raw_bytes: bytes = b"") -> None:
        store: InboxStore = self.server.store  # type: ignore[attr-defined]
        path = urlparse(self.path).path
        query = parse_qs(urlparse(self.path).query)
        try:
            auth = self._v1_auth(method, raw_bytes)
            body: Any = {}
            if raw_bytes:
                try:
                    body = json.loads(raw_bytes.decode("utf-8"))
                except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                    raise ApiError("invalid_json") from exc
                if not isinstance(body, dict):
                    raise ApiError("invalid_json", "The request body must be a JSON object.")
            request_headers = {str(k).lower(): str(v) for k, v in self.headers.items()}
            status, payload, headers = ApiV1(store).handle(method, path, query, body, auth, request_headers)
        except ApiError as exc:
            status, payload, headers = exc.status, exc.to_dict(), {}
            allow = exc.extra.get("allow")
            if isinstance(allow, list) and allow:
                headers = {"Allow": ", ".join(str(m) for m in allow)}
        if isinstance(payload, RawResponse):
            self._bytes(status, payload.body, payload.content_type, payload.headers or {})
        else:
            self._json(status, payload, headers or None)

    def _read_v1_body(self) -> bytes | None:
        """Read a v1 request body up to the attachment limit; None after a 413."""
        try:
            length = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            self._json(400, ApiError("invalid_request", "invalid Content-Length").to_dict())
            return None
        if length < 0:
            self._json(400, ApiError("invalid_request", "invalid Content-Length").to_dict())
            return None
        if length > MAX_ATTACH_BODY:
            self._json(413, ApiError("payload_too_large").to_dict())
            return None
        return self.rfile.read(length) if length else b""

    def do_GET(self) -> None:  # noqa: N802
        store: InboxStore = self.server.store  # type: ignore[attr-defined]
        path = urlparse(self.path).path
        if path.startswith("/api/v1/"):
            if not self.server.limiter.allow(str(self.client_address[0])):  # type: ignore[attr-defined]
                self._json(429, ApiError("rate_limit_exceeded").to_dict(), {"Retry-After": "1"})
                return
            self._handle_v1("GET")
            return
        # Health and Prometheus metrics stay reachable under connection floods.
        if path not in ("/healthz", "/metrics") and not self.server.limiter.allow(str(self.client_address[0])):  # type: ignore[attr-defined]
            self._json(429, {"error": "rate limited"})
            return
        console = self._console()
        proxy_id = self._proxy_identity()
        if console is not None:
            if path == "/login":
                self._login_page(200)
                return
            if path == "/":
                if proxy_id is not None:
                    self._html(200, render_shell(""))
                    return
                session = self._session()
                if session is None:
                    self._login_page(401)
                    return
                self._html(200, render_shell(console.csrf_for(session)))
                return
            session = self._session()
            if path == "/api/events":
                # EventSource sends the session cookie (or arrives through the
                # trusted proxy); signed headers cannot be attached by the browser.
                if proxy_id is None and session is None:
                    self._json(401, {"error": "auth required"})
                    return
            elif path not in CONSOLE_PUBLIC_GET_PATHS:
                if proxy_id is not None:
                    allowed, required = self._role_allowed(proxy_id[1], "GET", path)
                    if not allowed:
                        self._send_forbidden(proxy_id[1], required)
                        return
                elif session is not None:
                    role = str(session.get("role", "admin"))
                    allowed, required = self._role_allowed(role, "GET", path)
                    if not allowed:
                        self._send_forbidden(role, required)
                        return
                else:
                    code, _pub, role, required = self._signed_auth("GET", b"")
                    if code != 200:
                        if path.startswith("/api/") or path in JMAP_GET_PATHS:
                            if code == 403:
                                self._send_forbidden(
                                    role, required or required_role_for("GET", path)
                                )
                            else:
                                self._json(401, {"error": "auth required"})
                        else:
                            self._login_page(401)
                        return
        else:
            if proxy_id is not None:
                allowed, required = self._role_allowed(proxy_id[1], "GET", path)
                if not allowed:
                    self._send_forbidden(proxy_id[1], required)
                    return
            else:
                auth = getattr(self.server, "auth", None)
                if auth is not None and auth.enabled and path not in PUBLIC_GET_PATHS:
                    if not self._authorize("GET", b""):
                        return
        if path == "/.well-known/jmap":
            # Read-only JMAP session resource (RFC 8620 section 2).
            from .jmap import session_resource

            self._json(200, session_resource(store))
            return
        if path == "/jmap":
            self._bytes(
                405,
                json.dumps({"error": "use POST for JMAP method calls", "apiUrl": "/jmap"}).encode("utf-8"),
                "application/json; charset=utf-8",
                {"Allow": "POST"},
            )
            return
        if path == "/":
            self._html(200, WEB_UI)
            return
        if path == "/manifest.webmanifest":
            body = json.dumps(manifest(), indent=2).encode("utf-8")
            self._bytes(200, body, "application/manifest+json; charset=utf-8",
                        {"Cache-Control": "no-cache"})
            return
        if path == "/sw.js":
            body = service_worker().encode("utf-8")
            self._bytes(200, body, "text/javascript; charset=utf-8",
                        {"Service-Worker-Allowed": "/", "Cache-Control": "no-cache"})
            return
        if path in ("/icon-192.png", "/icon-512.png", "/icon-512-maskable.png"):
            size = 192 if path == "/icon-192.png" else 512
            maskable = path.endswith("-maskable.png")
            self._bytes(200, icon_png(size, maskable), "image/png",
                        {"Cache-Control": "public, max-age=86400"})
            return
        if path == "/api/events":
            # Server-Sent Events: one long-lived stream per UI client. Pings keep
            # proxies from closing the connection; disconnects end the handler.
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.end_headers()
            q = store.subscribe()
            try:
                self.wfile.write(b": connected\n\n")
                self.wfile.flush()
                while True:
                    try:
                        ev = q.get(timeout=10)
                        self.wfile.write(f"data: {ev}\n\n".encode("ascii"))
                        self.wfile.flush()
                    except queue.Empty:
                        self.wfile.write(b": ping\n\n")
                        self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                pass
            finally:
                store.unsubscribe(q)
            return
        if path == "/healthz":
            st = store.state()["stats"]
            self._json(200, {"ok": True, "org": store.org, "threads": st["threads"], "uptime_s": int(time.time() - _START)})
            return
        if path == "/metrics":
            self._bytes(200, render_metrics(store).encode("utf-8"), "text/plain; charset=utf-8",
                        {"Cache-Control": "no-store"})
            return
        if path == "/api/metrics":
            st = store.state()["stats"]
            self._json(200, {"uptime_s": int(time.time() - _START), **st,
                             "attachments": len(store.attachments._mem), "bids": len(store.list_bids())})
            return
        if path == "/api/usage":
            quotas = getattr(self.server, "quotas", None)
            limits = {
                "max_threads": quotas.max_threads if quotas is not None else None,
                "max_storage_mb": quotas.max_storage_mb if quotas is not None else None,
            }
            self._json(200, {**compute_usage(store), "limits": limits})
            return
        if path == "/api/state":
            self._json(200, store.state())
            return
        if path == "/api/taxonomy":
            self._json(200, taxonomy())
            return
        if path == "/api/verification":
            self._json(200, {"badges": badge_catalog(), **store.verification_state()})
            return
        if path == "/api/avatars":
            self._json(200, {"avatars": store.list_avatars()})
            return
        if path == "/api/price":
            from urllib.parse import parse_qs

            recipient = (parse_qs(urlparse(self.path).query).get("recipient") or ["laptop@dirgha.mail"])[0]
            self._json(200, store.get_price_policy(recipient))
            return
        if path == "/api/bids":
            from urllib.parse import parse_qs

            recipient = (parse_qs(urlparse(self.path).query).get("recipient") or [""])[0] or None
            self._json(200, {"bids": store.list_bids(recipient)})
            return
        if path == "/api/earnings":
            from urllib.parse import parse_qs

            recipient = (parse_qs(urlparse(self.path).query).get("recipient") or ["laptop@dirgha.mail"])[0]
            self._json(200, {**store.earnings(recipient), "receipts": store.receipts(recipient)})
            return
        if path == "/api/search":
            from urllib.parse import parse_qs

            qs = parse_qs(urlparse(self.path).query)
            q = (qs.get("q") or [""])[0]
            raw_limit = (qs.get("limit") or [""])[0]
            try:
                limit = int(raw_limit) if raw_limit.strip() else 50
            except ValueError:
                limit = 50
            limit = max(1, min(limit, 200))
            # ``threads`` keeps the original substring+operator shape; ``query``
            # and ``results`` expose the ranked FTS5 search.
            self._json(200, {
                "query": q,
                "results": store.search_fts(q, limit=limit),
                "threads": store.search(q),
            })
            return
        if path.startswith("/api/attach/"):
            content_hash = unquote(path[len("/api/attach/"):])
            rec = store.attachments.get(content_hash)
            if rec is None:
                self._json(404, {"error": "attachment not found"})
                return
            data = rec["data"]
            self.send_response(200)
            self.send_header("Content-Type", rec.get("mime", "application/octet-stream"))
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Content-Disposition", f'attachment; filename="{rec.get("filename", "attachment.bin")}"')
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(data)
            return
        if path.startswith("/api/thread/"):
            tid = unquote(path[len("/api/thread/"):])
            t = store.thread(tid)
            if t is None:
                self._json(404, {"error": "thread not found"})
            else:
                self._json(200, t)
            return
        self._json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        store: InboxStore = self.server.store  # type: ignore[attr-defined]
        if not self.server.limiter.allow(str(self.client_address[0])):  # type: ignore[attr-defined]
            self._json(429, {"error": "rate limited"})
            return
        path = urlparse(self.path).path
        if path.startswith("/api/v1/"):
            raw_v1 = self._read_v1_body()
            if raw_v1 is not None:
                self._handle_v1("POST", raw_v1)
            return
        if path == "/api/attach":
            limit = MAX_ATTACH_BODY
        elif path == "/jmap":
            limit = MAX_JMAP_BODY
        else:
            limit = MAX_BODY
        try:
            length = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            self._json(400, {"error": "invalid Content-Length"})
            return
        if length < 0:
            self._json(400, {"error": "invalid Content-Length"})
            return
        if length > limit:
            self._json(413, {"error": "body too large"})
            return
        # Read the exact body bytes up front so the signed payload hash can be
        # verified before any routing or JSON parsing.
        raw_bytes = self.rfile.read(length) if length else b""
        console = self._console()
        if console is not None:
            if path == "/login":
                self._handle_login(raw_bytes)
                return
            if path == "/logout":
                self._handle_logout()
                return
            # Provider webhooks authenticate with their own HMAC and stay exempt.
            if not path.startswith("/api/webhooks/"):
                proxy_id = self._proxy_identity()
                session = self._session()
                if proxy_id is not None:
                    allowed, required = self._role_allowed(proxy_id[1], "POST", path)
                    if not allowed:
                        self._send_forbidden(proxy_id[1], required)
                        return
                elif session is not None:
                    if path not in CSRF_EXEMPT_POST_PATHS and not console.verify_csrf(
                        session, self.headers.get("X-CSRF-Token", "")
                    ):
                        self._json(403, {"error": "csrf required"})
                        return
                    role = str(session.get("role", "admin"))
                    allowed, required = self._role_allowed(role, "POST", path)
                    if not allowed:
                        self._send_forbidden(role, required)
                        return
                else:
                    code, _pub, role, required = self._signed_auth("POST", raw_bytes)
                    if code != 200:
                        if code == 403:
                            self._send_forbidden(
                                role, required or required_role_for("POST", path)
                            )
                        else:
                            self._json(401, {"error": "auth required"})
                        return
        else:
            if not path.startswith("/api/webhooks/"):
                proxy_id = self._proxy_identity()
                if proxy_id is not None:
                    allowed, required = self._role_allowed(proxy_id[1], "POST", path)
                    if not allowed:
                        self._send_forbidden(proxy_id[1], required)
                        return
                elif not self._authorize("POST", raw_bytes):
                    return
        # Auth/CSRF passed: apply opt-in API rate limits before any mutation
        # (and before parsing the body). Webhooks are exempt.
        if not path.startswith("/api/webhooks/"):
            rl_headers = self._rate_limit_headers(path)
            if rl_headers is None:
                return
            if rl_headers:
                self._pending_headers = rl_headers
        if path == "/api/webhooks/fiat":
            # Provider webhook: the signature is computed over the raw body, so this
            # branch runs before the generic JSON parsing below.
            provider = (parse_qs(urlparse(self.path).query).get("provider") or ["stripe"])[0].lower()
            secret = os.environ.get(f"INBOX_{provider.upper()}_WEBHOOK_SECRET") or os.environ.get("INBOX_FIAT_WEBHOOK_SECRET", "")
            if not secret:
                self._json(500, {"error": "webhook secret not configured"})
                return
            raw = raw_bytes
            sig = self.headers.get("Stripe-Signature" if provider == "stripe" else "X-Razorpay-Signature", "")
            code, res = store.handle_fiat_webhook(raw, sig, secret, provider)
            self._json(code, res)
            return
        raw = raw_bytes if raw_bytes else b"{}"
        try:
            body = json.loads(raw.decode("utf-8") or "{}")
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._json(400, {"error": "invalid JSON body"})
            return
        if not isinstance(body, dict):
            self._json(400, {"error": "invalid JSON body"})
            return
        # Storage quotas: checked before any handler mutates the store.
        quotas = getattr(self.server, "quotas", None)
        if quotas is not None:
            quota = _quota_error(store, quotas, path, body)
            if quota is not None:
                self._json(quota[0], quota[1])
                return
        if path == "/api/x402/settle":
            code, res = store.handle_x402_settled(str(body.get("invoice_id", "")), str(body.get("tx_hash", "")))
            self._json(code, res)
            return
        if path == "/api/import":
            rumor = body.get("rumor") if isinstance(body.get("rumor"), dict) else body
            code, res = store.import_mimp_rumor(
                rumor, trust=str(body.get("trust", "UNVERIFIED_LEGACY")), trust_score=int(body.get("trust_score", 350))
            )
            self._json(code, res)
            return
        if path == "/jmap":
            # Read-only JMAP subset: one POST carries every method call.
            from .jmap import handle_jmap_request

            code, payload = handle_jmap_request(store, body)
            self._json(code, payload)
            return
        if path == "/mcp":
            # MCP JSON-RPC over HTTP (streamable-HTTP style request/response).
            from .mcp import InboxMCPServer

            srv = getattr(self.server, "mcp_server", None)
            if srv is None:
                srv = InboxMCPServer(store)
                self.server.mcp_server = srv  # type: ignore[attr-defined]
            resp = srv.handle(body if isinstance(body, dict) else {})
            if resp is None:
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self._json(200, resp)
            return

        if path == "/api/verification/observe":
            code, payload = store.observe_sender_key(
                str(body.get("address", "")),
                str(body.get("fingerprint", "")),
                str(body.get("key", "")),
                reason=str(body.get("reason", "contact_change")),
                kt_seq=body.get("kt_seq") if isinstance(body.get("kt_seq"), int) else None,
            )
            self._json(code, payload)
            return
        if path == "/api/verification/decide":
            code, payload = store.decide_sender_key(
                str(body.get("address", "")), str(body.get("action", ""))
            )
            self._json(code, payload)
            return
        if path == "/api/action":
            code, payload = store.apply_action(str(body.get("thread_id", "")), str(body.get("action", "")))
            self._json(code, payload)
            return
        if path == "/api/assign":
            code, payload = store.assign_avatar(str(body.get("thread_id", "")), str(body.get("avatar_id", "")))
            self._json(code, payload)
            return
        if path == "/api/swarm":
            code, payload = store.run_swarm(str(body.get("thread_id", "")), int(body.get("max_legs", 3)))
            self._json(code, payload)
            return
        if path == "/api/attach":
            code, payload = store.attach(str(body.get("filename", "attachment.bin")), str(body.get("mime", "application/octet-stream")), body.get("data_b64", ""))
            self._json(code, payload)
            return
        if path == "/api/compose":
            atts = body.get("attachments") if isinstance(body.get("attachments"), list) else None
            code, payload = store.compose(
                str(body.get("from", "")), str(body.get("to", "")), str(body.get("subject", "")), str(body.get("body", "")),
                reply_to_thread=body.get("reply_to_thread") or None,
                attachments=atts,
            )
            self._json(code, payload)
            return
        if path == "/api/star":
            code, payload = store.set_star(str(body.get("thread_id", "")), bool(body.get("starred", True)))
            self._json(code, payload)
            return
        if path == "/api/trash":
            code, payload = store.set_deleted(str(body.get("thread_id", "")), bool(body.get("deleted", True)))
            self._json(code, payload)
            return
        if path == "/api/archive":
            code, payload = store.set_archived(str(body.get("thread_id", "")), bool(body.get("archived", True)))
            self._json(code, payload)
            return
        if path == "/api/label":
            code, payload = store.set_label(str(body.get("thread_id", "")), str(body.get("label", "")))
            self._json(code, payload)
            return
        if path == "/api/price":
            code, payload = store.set_price_policy(
                str(body.get("recipient", "laptop@dirgha.mail")),
                base_price_sats=int(body.get("base_price_sats", 100)),
                auction=bool(body.get("auction", True)),
                slots=int(body.get("slots", 3)),
                window_seconds=int(body.get("window_seconds", 3600)),
                refund_on_reply=bool(body.get("refund_on_reply", True)),
            )
            self._json(code, payload)
            return
        if path == "/api/bid":
            code, payload = store.place_bid(
                str(body.get("thread_id", "")), str(body.get("sender", "")),
                str(body.get("recipient", "laptop@dirgha.mail")), int(body.get("amount_sats", 0)),
                str(body.get("rail", "ledger")),
            )
            self._json(code, payload)
            return
        if path == "/api/auction/close":
            code, payload = store.close_auction(str(body.get("recipient", "laptop@dirgha.mail")))
            self._json(code, payload)
            return
        if path == "/api/bulk":
            ids = body.get("thread_ids") if isinstance(body.get("thread_ids"), list) else []
            code, payload = store.bulk_action(ids, str(body.get("action", "")))
            self._json(code, payload)
            return
        if path == "/api/withdraw":
            amount = body.get("amount_sats")
            code, payload = store.withdraw(str(body.get("recipient", "laptop@dirgha.mail")), None if amount is None else int(amount))
            self._json(code, payload)
            return
        if path == "/api/avatar/budget":
            code, payload = store.set_avatar_budget(str(body.get("avatar_id", "")), int(body.get("budget_sats", 0)))
            self._json(code, payload)
            return
        if path == "/api/avatar/spend":
            code, payload = store.avatar_spend(str(body.get("avatar_id", "")), int(body.get("sats", 0)))
            self._json(code, payload)
            return
        if path == "/api/reset":
            store.reset()
            self._json(200, {"ok": True, "stats": store.state()["stats"]})
            return
        self._json(404, {"error": "not found"})


def serve(host: str = "127.0.0.1", port: int = 8090, db_path: str | None = None,
          imap_port: int = 1143, smtp_port: int = 1025,
          tls_cert: str | None = None, tls_key: str | None = None,
          implicit_tls: bool = False, allow_cleartext: bool = False,
          dev_login: bool = False) -> None:
    store = InboxStore(db_path=db_path)
    httpd = InboxHTTPServer((host, port), store)
    gateways = []

    from .mailauth import AppPasswordStore, AuthThrottle, MailAuth
    from .mailgw import TLSConfig

    tls = None
    tls_error = ""
    if tls_cert and tls_key:
        tls = TLSConfig(
            mode="implicit" if implicit_tls else "starttls",
            certfile=tls_cert,
            keyfile=tls_key,
        )
    elif tls_cert or tls_key:
        tls_error = "--tls-cert and --tls-key must be given together"
    app_passwords = AppPasswordStore(store.persistence)
    mail_auth = MailAuth(app_passwords, AuthThrottle(), allow_dev_login=dev_login)
    active_passwords = [p for p in app_passwords.list() if not p["revoked_at"]]

    if allow_cleartext:
        print("  mail gateway      : WARNING cleartext credentials enabled (dev only)", flush=True)
    if dev_login:
        print("  mail gateway      : WARNING dev login accepts any non-empty password", flush=True)

    if imap_port or smtp_port:
        if tls is None and not allow_cleartext:
            print(
                f"  mail gateway      : disabled ({tls_error or 'no TLS'}); pass --tls-cert/--tls-key "
                "or --allow-cleartext-mailgw for a loopback dev gateway",
                flush=True,
            )
        else:
            mode = "none" if tls is None else tls.mode
            if imap_port:
                from .mailgw import IMAPGateway

                try:
                    gw = IMAPGateway(store, host, imap_port, tls=tls, auth=mail_auth,
                                     allow_cleartext=allow_cleartext)
                    gw.start()
                    gateways.append(gw)
                    print(
                        f"  IMAP4rev1 gateway : {gw.host}:{gw.port} (TLS={mode}, "
                        f"app passwords={len(active_passwords)})",
                        flush=True,
                    )
                except (OSError, ValueError) as exc:
                    print(f"  IMAP gateway      : disabled ({exc}); pass --imap-port N or --no-mailgw", flush=True)
            if smtp_port:
                from .mailgw import SMTPGateway

                try:
                    gw = SMTPGateway(store, host, smtp_port, tls=tls, auth=mail_auth,
                                     allow_cleartext=allow_cleartext)
                    gw.start()
                    gateways.append(gw)
                    print(
                        f"  SMTP gateway      : {gw.host}:{gw.port} (TLS={mode}, "
                        f"submission auth required)",
                        flush=True,
                    )
                except (OSError, ValueError) as exc:
                    print(f"  SMTP gateway      : disabled ({exc}); pass --smtp-port N or --no-mailgw", flush=True)

    # Unauthenticated MX listener for inbound internet mail. Opt-in and off by
    # default (INBOX_MX_PORT unset), so nothing here changes for existing runs.
    from .mx import mx_config, start_mx_server

    try:
        mx_cfg = mx_config(store)
        if mx_cfg is not None:
            mx = start_mx_server(
                store,
                mx_cfg.host,
                mx_cfg.port,
                domain=mx_cfg.domain,
                max_size=mx_cfg.max_size,
                require_verify=mx_cfg.require_verify,
                strict=mx_cfg.strict,
            )
            if mx is not None:
                gateways.append(mx)
                print(
                    f"  MX listener       : {mx.host}:{mx.port} (inbound @{mx.domain}, "
                    f"verify={'on' if mx.require_verify else 'off'}, "
                    f"strict={'on' if mx.strict else 'off'}, no TLS)",
                    flush=True,
                )
    except (OSError, ValueError) as exc:
        print(f"  MX listener       : disabled ({exc})", flush=True)

    if not active_passwords:
        print(
            "  app passwords     : none - create one with "
            "`python -m inbox app-password create --user <addr> --db <db>`",
            flush=True,
        )
    print(f"Inbox running at http://{host}:{httpd.server_port}/  (org @{store.org}, db={db_path or 'memory'})", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        for gw in gateways:
            try:
                gw.stop()
            except Exception:
                pass
        httpd.server_close()
