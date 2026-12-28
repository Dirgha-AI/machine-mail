"""Webhook subscriptions and typed event delivery for the v1 API.

A subscription names a URL, the event types it wants (exact names, ``*`` or a
prefix wildcard such as ``message.*``) and optionally the inboxes it watches.
Every event is also appended to a bounded in-memory log so clients can poll
``GET /api/v1/events`` instead of receiving webhooks.

Delivery is asynchronous: :meth:`WebhookStore.dispatch` records a pending
delivery and hands it to a bounded worker pool, so a slow or broken receiver
never blocks mail handling. Each request is signed with HMAC-SHA256 over
``"{timestamp}.{body}"`` (``X-Machine-Mail-Signature: sha256=<hex>``) and
carries ``X-Machine-Mail-Id``, ``X-Machine-Mail-Timestamp`` and
``X-Machine-Mail-Event``; custom headers can never replace these managed
headers. Destinations are checked at delivery time: loopback, private,
link-local, multicast and reserved addresses are refused unless
``INBOX_WEBHOOK_ALLOW_PRIVATE=1`` is set, and redirects are not followed.
Failed deliveries retry with backoff; a subscription that keeps failing is
disabled after ``INBOX_WEBHOOK_DISABLE_AFTER`` failed deliveries (default 10).
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import threading
import time
import urllib.parse
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Callable

from .errors import ApiError
from .inboxes import validate_client_id

EVENT_TYPES: tuple[str, ...] = (
    "message.received",
    "message.received.spam",
    "message.received.blocked",
    "message.received.unauthenticated",
    "message.received.held",
    "message.received.monitored",
    "message.sent",
    "message.replied",
    "message.labeled",
    "message.deleted",
    "security.held",
    "security.monitored",
    "security.released",
    "security.feedback",
    "inbox.created",
    "inbox.updated",
    "inbox.deleted",
    "api_key.created",
    "api_key.revoked",
    "scheduled.sent",
    "scheduled.failed",
    "scheduled.held",
    "guard.held",
    "guard.refused",
    "guard.approved",
    "guard.rejected",
    "guard.failed",
    "guard.policy_updated",
    "webhook.test",
)

#: Restricted system labels and the read permission each one needs.
RESTRICTED_LABEL_PERMISSIONS: dict[str, str] = {
    "spam": "label_spam_read",
    "blocked": "label_blocked_read",
    "unauthenticated": "label_unauthenticated_read",
    "trash": "label_trash_read",
    "held": "security_read",
}
_ALL_LABEL_PERMISSIONS = frozenset(RESTRICTED_LABEL_PERMISSIONS.values())

#: Permissions a caller must hold to read or subscribe to each event type.
#: Events whose payload carries restricted labels require every label read
#: permission those labels represent, so a subscription or poll can never
#: reveal a label the key cannot see.
_EVENT_PERMISSIONS: dict[str, frozenset[str]] = {
    "message.received.spam": frozenset({"message_read", "label_spam_read", "label_blocked_read"}),
    "message.received.blocked": frozenset({"message_read", "label_blocked_read", "label_spam_read"}),
    "message.received.unauthenticated": frozenset({"message_read", "label_unauthenticated_read"}),
    "message.received.held": frozenset({"security_read", "label_spam_read", "label_blocked_read"}),
    "message.received.monitored": frozenset({"security_read"}),
    "message.labeled": frozenset({"message_read"}) | _ALL_LABEL_PERMISSIONS,
    "message.deleted": frozenset({"message_read"}) | _ALL_LABEL_PERMISSIONS,
    "security.held": frozenset({"security_read"}),
    "security.monitored": frozenset({"security_read"}),
    "security.released": frozenset({"security_read"}),
    "security.feedback": frozenset({"security_read"}),
    "inbox.created": frozenset({"inbox_read"}),
    "inbox.updated": frozenset({"inbox_read"}),
    "inbox.deleted": frozenset({"inbox_read"}),
    "api_key.created": frozenset({"api_key_read"}),
    "api_key.revoked": frozenset({"api_key_read"}),
    "webhook.test": frozenset(),
}


def public_labels(labels: Any) -> list[str]:
    """Drop restricted system labels from an event payload that has no label permission gate."""
    return [str(label) for label in (labels or []) if str(label) not in RESTRICTED_LABEL_PERMISSIONS]


def event_permissions(event_type: str) -> frozenset[str]:
    """Permissions needed to read or subscribe to one event type."""
    if event_type in _EVENT_PERMISSIONS:
        return _EVENT_PERMISSIONS[event_type]
    if event_type.startswith("message.") or event_type.startswith("scheduled."):
        return frozenset({"message_read"})
    if event_type.startswith("security."):
        return frozenset({"security_read"})
    if event_type.startswith("guard."):
        return frozenset({"guard_read"})
    if event_type.startswith("inbox."):
        return frozenset({"inbox_read"})
    if event_type.startswith("api_key."):
        return frozenset({"api_key_read"})
    return frozenset()


def pattern_permissions(pattern: str) -> frozenset[str]:
    """Permissions needed for every event type a subscription pattern matches."""
    needed: set[str] = set()
    for event_type in EVENT_TYPES:
        if event_matches(pattern, event_type):
            needed |= event_permissions(event_type)
    return frozenset(needed)


MAX_EVENTS = 1000
MAX_DELIVERIES = 50
MAX_HEADERS = 10
MAX_URL = 2048
MAX_DESCRIPTION = 500
DEFAULT_ATTEMPTS = 3
DEFAULT_TIMEOUT = 5.0
DEFAULT_DISABLE_AFTER = 10
MAX_WORKERS = 4
MAX_PENDING = 100
BACKOFF = (0.2, 0.5, 1.0, 2.0)
USER_AGENT = "machine-mail-webhook/2"

_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_MANAGED_HEADERS = frozenset({"host", "content-length", "content-type"})


def _now(now: int | float | None = None) -> int:
    return int(time.time() if now is None else now)


def _env_int(name: str, default: int) -> int:
    try:
        value = int((os.environ.get(name) or "").strip())
    except ValueError:
        return default
    return value if value > 0 else default


def _env_float(name: str, default: float) -> float:
    try:
        value = float((os.environ.get(name) or "").strip())
    except ValueError:
        return default
    return value if value > 0 else default


def _allow_private() -> bool:
    return (os.environ.get("INBOX_WEBHOOK_ALLOW_PRIVATE") or "").strip().lower() in ("1", "true", "yes", "on")


def event_matches(pattern: str, event_type: str) -> bool:
    """True when a subscription pattern covers ``event_type``."""
    if pattern == "*" or pattern == event_type:
        return True
    if pattern.endswith(".*"):
        return event_type.startswith(pattern[:-1])
    return False


def validate_event_types(value: Any) -> list[str]:
    if value is None:
        return ["*"]
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list) or not value:
        raise ApiError("invalid_parameter", "event_types must be a non-empty list of event types.")
    out: list[str] = []
    for raw in value:
        if not isinstance(raw, str) or not raw.strip():
            raise ApiError("invalid_parameter", "event_types entries must be non-empty strings.")
        pattern = raw.strip()
        if pattern == "*":
            pass
        elif pattern.endswith(".*"):
            prefix = pattern[:-1]
            if not any(t.startswith(prefix) for t in EVENT_TYPES):
                raise ApiError("invalid_parameter", f"Unknown event type pattern: {pattern!r}.")
        elif pattern not in EVENT_TYPES:
            raise ApiError("invalid_parameter", f"Unknown event type: {pattern!r}.")
        if pattern not in out:
            out.append(pattern)
    return out


def validate_url(value: Any) -> str:
    if not isinstance(value, str):
        raise ApiError("invalid_parameter", "url must be an http or https URL.")
    url = value.strip()
    if not url or len(url) > MAX_URL or not url.lower().startswith(("http://", "https://")):
        raise ApiError("invalid_parameter", "url must be an http or https URL.")
    rest = url.split("://", 1)[1]
    if not rest or rest.startswith("/") or any(ch.isspace() for ch in url):
        raise ApiError("invalid_parameter", "url is not a valid http or https URL.")
    return url


def validate_headers(value: Any) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ApiError("invalid_parameter", "headers must be an object of strings.")
    if len(value) > MAX_HEADERS:
        raise ApiError("invalid_parameter", f"headers holds at most {MAX_HEADERS} entries.")
    out: dict[str, str] = {}
    for key, item in value.items():
        if not isinstance(key, str) or not _HEADER_NAME_RE.match(key):
            raise ApiError("invalid_parameter", f"header name is not valid: {key!r}.")
        lowered = key.lower()
        if lowered in _MANAGED_HEADERS or lowered.startswith("x-machine-mail-"):
            raise ApiError("invalid_parameter", f"header {key!r} is managed by the server.")
        if not isinstance(item, str) or len(item) > 1024 or "\r" in item or "\n" in item:
            raise ApiError("invalid_parameter", f"header value for {key!r} must be a single-line string of at most 1024 characters.")
        out[key] = item
    return out


def validate_inbox_ids(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        raise ApiError("invalid_parameter", "inbox_ids must be a list of inbox ids.")
    out: list[str] = []
    for raw in value:
        if not isinstance(raw, str) or not raw.strip():
            raise ApiError("invalid_parameter", "inbox_ids entries must be non-empty strings.")
        item = raw.strip().lower()
        if item not in out:
            out.append(item)
    return out


def resolve_destination(url: str) -> tuple[str | None, tuple[str, str, int, str] | None]:
    """Resolve ``url`` once: ``(error, (scheme, host, port, ip))``.

    The caller must connect to the returned ``ip`` while sending the original
    ``host`` as the Host header and TLS server name, so a second DNS answer
    cannot redirect the request to a private address (DNS rebinding).
    """
    try:
        parsed = urllib.parse.urlsplit(url)
        scheme = (parsed.scheme or "").lower()
        host = parsed.hostname or ""
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        return f"invalid url: {exc}", None
    if not host:
        return "url has no host", None
    if scheme not in ("http", "https"):
        return f"unsupported scheme {scheme!r}", None
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        return f"cannot resolve {host}: {exc}", None
    if not infos:
        return f"cannot resolve {host}", None
    chosen: str | None = None
    for info in infos:
        raw = info[4][0]
        try:
            ip = ipaddress.ip_address(str(raw).split("%", 1)[0])
        except ValueError:
            return f"unresolvable address {raw}", None
        if not _allow_private() and (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            return f"destination {ip} is not allowed", None
        if chosen is None:
            chosen = str(ip)
    assert chosen is not None
    return None, (scheme, host, port, chosen)


def check_destination(url: str) -> str | None:
    """Return an error string when ``url`` points at a disallowed destination."""
    error, _target = resolve_destination(url)
    return error


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS to a validated IP that keeps the original hostname for SNI and certificate checks."""

    def __init__(self, ip: str, port: int, *, server_hostname: str, timeout: float) -> None:
        super().__init__(ip, port, timeout=timeout, context=ssl.create_default_context())
        self._server_hostname = server_hostname

    def connect(self) -> None:
        http.client.HTTPConnection.connect(self)
        self.sock = self._context.wrap_socket(self.sock, server_hostname=self._server_hostname)


def _open_connection(scheme: str, ip: str, port: int, host: str, timeout: float) -> http.client.HTTPConnection:
    """Open a connection to the already validated ``ip`` (never re-resolving ``host``)."""
    if scheme == "https":
        return _PinnedHTTPSConnection(ip, port, server_hostname=host, timeout=timeout)
    return http.client.HTTPConnection(ip, port, timeout=timeout)


def sign_delivery(secret: str, timestamp: int | str, body: bytes) -> str:
    """``sha256=<hex>`` signature over ``"{timestamp}.{body}"``."""
    message = f"{timestamp}.".encode("utf-8") + body
    digest = hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_delivery(body: bytes, timestamp: int | str, signature: str, secret: str) -> bool:
    """Constant-time verification of a received delivery signature."""
    if not secret or not signature:
        return False
    expected = sign_delivery(secret, timestamp, body)
    return hmac.compare_digest(expected, signature.strip())


def build_payload(event_id: str, event_type: str, created_at: int, inbox_id: str | None, data: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": event_id,
        "type": event_type,
        "created_at": int(created_at),
        "inbox_id": inbox_id,
        "data": data,
    }


@dataclass
class WebhookRecord:
    webhook_id: str
    url: str
    event_types: list[str] = field(default_factory=lambda: ["*"])
    inbox_ids: list[str] = field(default_factory=list)
    description: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    secret: str = ""
    enabled: bool = True
    client_id: str | None = None
    created_at: int = 0
    updated_at: int = 0
    failure_count: int = 0
    disabled_at: int | None = None
    last_delivery_at: int | None = None
    last_status: str | None = None
    deliveries: list[dict[str, Any]] = field(default_factory=list)

    def matches(self, event_type: str, inbox_id: str | None) -> bool:
        if not self.enabled:
            return False
        if self.inbox_ids and (inbox_id is None or inbox_id.lower() not in self.inbox_ids):
            return False
        return any(event_matches(pattern, event_type) for pattern in self.event_types)

    def to_dict(self, *, include_secret: bool = False) -> dict[str, Any]:
        out: dict[str, Any] = {
            "webhook_id": self.webhook_id,
            "url": self.url,
            "event_types": list(self.event_types),
            "inbox_ids": list(self.inbox_ids),
            "description": self.description,
            "headers": dict(self.headers),
            "enabled": self.enabled,
            "client_id": self.client_id,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "failure_count": self.failure_count,
            "disabled_at": self.disabled_at,
            "last_delivery_at": self.last_delivery_at,
            "last_status": self.last_status,
        }
        if include_secret:
            out["secret"] = self.secret
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "WebhookRecord":
        return cls(
            webhook_id=str(data.get("webhook_id") or ""),
            url=str(data.get("url") or ""),
            event_types=[str(t) for t in (data.get("event_types") or ["*"])],
            inbox_ids=[str(i) for i in (data.get("inbox_ids") or [])],
            description=str(data.get("description") or ""),
            headers={str(k): str(v) for k, v in (data.get("headers") or {}).items()},
            secret=str(data.get("secret") or ""),
            enabled=bool(data.get("enabled", True)),
            client_id=data.get("client_id") if isinstance(data.get("client_id"), str) else None,
            created_at=int(data.get("created_at") or 0),
            updated_at=int(data.get("updated_at") or 0),
            failure_count=int(data.get("failure_count") or 0),
            disabled_at=data.get("disabled_at") if isinstance(data.get("disabled_at"), int) else None,
            last_delivery_at=data.get("last_delivery_at") if isinstance(data.get("last_delivery_at"), int) else None,
            last_status=data.get("last_status") if isinstance(data.get("last_status"), str) else None,
            deliveries=[dict(d) for d in (data.get("deliveries") or []) if isinstance(d, dict)][-MAX_DELIVERIES:],
        )


class WebhookStore:
    """Snapshot-backed webhook subscriptions, deliveries and the event log."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._executor: ThreadPoolExecutor | None = None
        self._pending = 0
        self.subscriptions: dict[str, WebhookRecord] = {}
        self.events: list[dict[str, Any]] = []

    def to_dict(self) -> dict[str, Any]:
        with self._lock:
            return {
                "subscriptions": [w.to_dict(include_secret=True) for w in self.subscriptions.values()],
                "events": list(self.events[-MAX_EVENTS:]),
            }

    @classmethod
    def from_dict(cls, data: Any) -> "WebhookStore":
        store = cls()
        if isinstance(data, dict):
            for item in data.get("subscriptions") or []:
                if isinstance(item, dict) and item.get("webhook_id"):
                    rec = WebhookRecord.from_dict(item)
                    store.subscriptions[rec.webhook_id] = rec
            store.events = [dict(e) for e in (data.get("events") or []) if isinstance(e, dict)][-MAX_EVENTS:]
        return store

    # ---- CRUD -------------------------------------------------------------
    def create(
        self,
        *,
        url: Any,
        event_types: Any = None,
        inbox_ids: Any = None,
        description: Any = "",
        headers: Any = None,
        enabled: Any = True,
        client_id: Any = None,
        now: int | None = None,
    ) -> tuple[WebhookRecord, str | None]:
        cid = validate_client_id(client_id)
        clean_url = validate_url(url)
        types = validate_event_types(event_types)
        inboxes = validate_inbox_ids(inbox_ids)
        if not isinstance(description, str) or len(description) > MAX_DESCRIPTION:
            raise ApiError("invalid_parameter", f"description must be a string of at most {MAX_DESCRIPTION} characters.")
        clean_headers = validate_headers(headers)
        if not isinstance(enabled, bool):
            raise ApiError("invalid_parameter", "enabled must be a boolean.")
        with self._lock:
            if cid is not None:
                for existing in self.subscriptions.values():
                    if existing.client_id == cid:
                        same = (
                            existing.url == clean_url
                            and existing.event_types == types
                            and existing.inbox_ids == inboxes
                            and existing.description == description
                            and existing.headers == clean_headers
                            and existing.enabled == enabled
                        )
                        if same:
                            return existing, None
                        raise ApiError("conflict", f"client_id {cid!r} was already used for a different webhook.")
            ts = _now(now)
            webhook_id = f"wh_{uuid.uuid4().hex[:20]}"
            secret = f"whsec_{secrets.token_hex(24)}"
            rec = WebhookRecord(
                webhook_id=webhook_id,
                url=clean_url,
                event_types=types,
                inbox_ids=inboxes,
                description=description,
                headers=clean_headers,
                secret=secret,
                enabled=enabled,
                client_id=cid,
                created_at=ts,
                updated_at=ts,
            )
            self.subscriptions[webhook_id] = rec
            return rec, secret

    def get(self, webhook_id: str) -> WebhookRecord:
        with self._lock:
            rec = self.subscriptions.get(str(webhook_id or ""))
        if rec is None:
            raise ApiError("not_found", f"Webhook {webhook_id!r} was not found.")
        return rec

    def list(self) -> list[WebhookRecord]:
        with self._lock:
            return sorted(self.subscriptions.values(), key=lambda w: (w.created_at, w.webhook_id))

    def update(self, webhook_id: str, changes: dict[str, Any], *, now: int | None = None) -> WebhookRecord:
        rec = self.get(webhook_id)
        allowed = {"url", "event_types", "inbox_ids", "description", "headers", "enabled"}
        unknown = set(changes) - allowed
        if unknown:
            raise ApiError("invalid_parameter", f"Unknown field(s): {', '.join(sorted(unknown))}.")
        if not changes:
            raise ApiError("invalid_request", "An update must include at least one field.")
        # Validate every field before mutating anything (atomic update).
        new_url = validate_url(changes["url"]) if "url" in changes else rec.url
        new_types = validate_event_types(changes["event_types"]) if "event_types" in changes else rec.event_types
        new_inboxes = validate_inbox_ids(changes["inbox_ids"]) if "inbox_ids" in changes else rec.inbox_ids
        new_description = rec.description
        if "description" in changes:
            value = changes["description"]
            if not isinstance(value, str) or len(value) > MAX_DESCRIPTION:
                raise ApiError("invalid_parameter", f"description must be a string of at most {MAX_DESCRIPTION} characters.")
            new_description = value
        new_headers = validate_headers(changes["headers"]) if "headers" in changes else rec.headers
        new_enabled = rec.enabled
        if "enabled" in changes:
            if not isinstance(changes["enabled"], bool):
                raise ApiError("invalid_parameter", "enabled must be a boolean.")
            new_enabled = changes["enabled"]
        with self._lock:
            rec.url = new_url
            rec.event_types = new_types
            rec.inbox_ids = new_inboxes
            rec.description = new_description
            rec.headers = new_headers
            rec.enabled = new_enabled
            if rec.enabled:
                rec.disabled_at = None
                rec.failure_count = 0
            rec.updated_at = _now(now)
        return rec

    def delete(self, webhook_id: str) -> WebhookRecord:
        rec = self.get(webhook_id)
        with self._lock:
            self.subscriptions.pop(rec.webhook_id, None)
        return rec

    # ---- events -----------------------------------------------------------
    def record_event(
        self, event_type: str, data: dict[str, Any], *, inbox_id: str | None = None, now: int | None = None
    ) -> dict[str, Any]:
        ts = _now(now)
        event = {
            "id": f"evt_{uuid.uuid4().hex[:20]}",
            "type": event_type,
            "created_at": ts,
            "inbox_id": inbox_id,
            "data": dict(data),
        }
        with self._lock:
            self.events.append(event)
            if len(self.events) > MAX_EVENTS:
                del self.events[:-MAX_EVENTS]
        return event

    def list_events(
        self,
        *,
        type: str | None = None,
        inbox_id: str | None = None,
        limit: int = 50,
        before: int | None = None,
        after: int | None = None,
        allowed_types: set[str] | None = None,
    ) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self.events)
        if type:
            items = [e for e in items if event_matches(type, str(e.get("type") or "")) or e.get("type") == type]
        if inbox_id:
            items = [e for e in items if e.get("inbox_id") == inbox_id]
        if allowed_types is not None:
            items = [e for e in items if e.get("type") in allowed_types]
        if before is not None:
            items = [e for e in items if int(e.get("created_at") or 0) < before]
        if after is not None:
            items = [e for e in items if int(e.get("created_at") or 0) > after]
        items.reverse()
        return items[:limit]

    # ---- delivery ---------------------------------------------------------
    def _executor_locked(self) -> ThreadPoolExecutor:
        if self._executor is None:
            self._executor = ThreadPoolExecutor(max_workers=MAX_WORKERS, thread_name_prefix="webhook")
        return self._executor

    def dispatch(
        self,
        event_type: str,
        data: dict[str, Any],
        *,
        inbox_id: str | None = None,
        persist: Callable[[], None] | None = None,
        now: int | None = None,
        max_attempts: int | None = None,
        timeout: float | None = None,
        disable_after: int | None = None,
        backoff: tuple[float, ...] | None = None,
    ) -> list[str]:
        """Record an event and enqueue one delivery per matching subscription."""
        event = self.record_event(event_type, data, inbox_id=inbox_id, now=now)
        event_id = event["id"]
        created_at = int(event["created_at"])
        payload = build_payload(event_id, event_type, created_at, inbox_id, data)
        raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        attempts = max_attempts if max_attempts is not None else _env_int("INBOX_WEBHOOK_MAX_ATTEMPTS", DEFAULT_ATTEMPTS)
        wait = timeout if timeout is not None else _env_float("INBOX_WEBHOOK_TIMEOUT", DEFAULT_TIMEOUT)
        limit = disable_after if disable_after is not None else _env_int("INBOX_WEBHOOK_DISABLE_AFTER", DEFAULT_DISABLE_AFTER)
        delays = backoff if backoff is not None else BACKOFF
        delivery_ids: list[str] = []
        with self._lock:
            targets = [rec for rec in self.subscriptions.values() if rec.matches(event_type, inbox_id)]
            for rec in targets:
                delivery = {
                    "delivery_id": f"dlv_{uuid.uuid4().hex[:20]}",
                    "event_id": event_id,
                    "event_type": event_type,
                    "status": "pending",
                    "attempts": 0,
                    "response_status": None,
                    "error": None,
                    "created_at": created_at,
                    "delivered_at": None,
                }
                rec.deliveries.append(delivery)
                if len(rec.deliveries) > MAX_DELIVERIES:
                    del rec.deliveries[:-MAX_DELIVERIES]
                delivery_ids.append(delivery["delivery_id"])
                if self._pending >= MAX_PENDING:
                    delivery["status"] = "failed"
                    delivery["error"] = "delivery queue full"
                    rec.last_status = "failed"
                    continue
                self._pending += 1
                executor = self._executor_locked()
                executor.submit(
                    _deliver, self, rec, delivery, raw, created_at, persist, attempts, wait, limit, delays
                )
        return delivery_ids

    def send_test(
        self,
        webhook_id: str,
        *,
        timeout: float | None = None,
        now: int | None = None,
    ) -> dict[str, Any]:
        """Send one synchronous ``webhook.test`` delivery and return its record."""
        rec = self.get(webhook_id)
        ts = _now(now)
        event_id = f"evt_{uuid.uuid4().hex[:20]}"
        payload = build_payload(
            event_id, "webhook.test", ts, None,
            {"webhook_id": rec.webhook_id, "message": "This is a test event from Machine Mail."},
        )
        raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        delivery = {
            "delivery_id": f"dlv_{uuid.uuid4().hex[:20]}",
            "event_id": event_id,
            "event_type": "webhook.test",
            "status": "pending",
            "attempts": 0,
            "response_status": None,
            "error": None,
            "created_at": ts,
            "delivered_at": None,
        }
        wait = timeout if timeout is not None else _env_float("INBOX_WEBHOOK_TIMEOUT", DEFAULT_TIMEOUT)
        status, error = _post(rec, delivery, raw, ts, wait)
        delivery["attempts"] = 1
        delivery["response_status"] = status
        delivery["error"] = error
        delivery["status"] = "success" if error is None else "failed"
        delivery["delivered_at"] = _now() if error is None else None
        with self._lock:
            rec.deliveries.append(delivery)
            if len(rec.deliveries) > MAX_DELIVERIES:
                del rec.deliveries[:-MAX_DELIVERIES]
            rec.last_delivery_at = ts
            rec.last_status = delivery["status"]
        return delivery


def _post(rec: WebhookRecord, delivery: dict[str, Any], raw: bytes, timestamp: int, timeout: float) -> tuple[int | None, str | None]:
    error, target = resolve_destination(rec.url)
    if error is not None or target is None:
        return None, f"destination not allowed: {error}"
    scheme, host, port, ip = target
    headers = dict(rec.headers)
    headers.update(
        {
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
            "X-Machine-Mail-Id": delivery["delivery_id"],
            "X-Machine-Mail-Event": delivery["event_type"],
            "X-Machine-Mail-Timestamp": str(timestamp),
            "X-Machine-Mail-Signature": sign_delivery(rec.secret, timestamp, raw),
        }
    )
    default_port = 443 if scheme == "https" else 80
    host_header = f"[{host}]" if ":" in host else host
    headers["Host"] = host_header if port == default_port else f"{host_header}:{port}"
    parsed = urllib.parse.urlsplit(rec.url)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    conn = _open_connection(scheme, ip, port, host, timeout)
    try:
        conn.request("POST", path, body=raw, headers=headers)
        response = conn.getresponse()
        response.read(1024)
        status = int(response.status)
        if 200 <= status < 300:
            return status, None
        return status, f"HTTP {status}"
    except Exception as exc:  # noqa: BLE001 - delivery failures are recorded, never raised
        return None, f"{type(exc).__name__}: {exc}"
    finally:
        try:
            conn.close()
        except Exception:  # noqa: BLE001 - closing a failed connection is best effort
            pass


def _deliver(
    store: WebhookStore,
    rec: WebhookRecord,
    delivery: dict[str, Any],
    raw: bytes,
    timestamp: int,
    persist: Callable[[], None] | None,
    max_attempts: int,
    timeout: float,
    disable_after: int,
    backoff: tuple[float, ...],
) -> None:
    try:
        status: int | None = None
        error: str | None = None
        attempts = 0
        for attempt in range(max(1, max_attempts)):
            attempts = attempt + 1
            status, error = _post(rec, delivery, raw, timestamp, timeout)
            if error is None:
                break
            if attempt + 1 < max_attempts:
                delay = backoff[min(attempt, len(backoff) - 1)] if backoff else 0.2
                time.sleep(delay)
        with store._lock:
            delivery["attempts"] = attempts
            delivery["response_status"] = status
            delivery["error"] = error
            delivery["status"] = "success" if error is None else "failed"
            delivery["delivered_at"] = _now() if error is None else None
            rec.last_delivery_at = _now()
            rec.last_status = delivery["status"]
            if error is None:
                rec.failure_count = 0
            else:
                rec.failure_count += 1
                if rec.failure_count >= disable_after and rec.enabled:
                    rec.enabled = False
                    rec.disabled_at = _now()
        if persist is not None:
            try:
                persist()
            except Exception:  # noqa: BLE001 - persistence is best effort from a delivery thread
                pass
    finally:
        with store._lock:
            store._pending = max(0, store._pending - 1)
