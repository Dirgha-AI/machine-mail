"""Webhook subscriptions and typed event delivery for the v1 API.

A subscription names a URL, the event types it wants (exact names, ``*`` or a
prefix wildcard such as ``message.*``) and optionally the inboxes it watches.
Every event is also appended to a bounded in-memory log so clients can poll
``GET /api/v1/events`` instead of receiving webhooks.

Delivery is asynchronous: :meth:`WebhookStore.dispatch` records a pending
delivery and starts a daemon thread, so a slow or broken receiver never blocks
mail handling. Each request is signed with HMAC-SHA256 over
``"{timestamp}.{body}"`` (``X-Machine-Mail-Signature: sha256=<hex>``) and
carries ``X-Machine-Mail-Id``, ``X-Machine-Mail-Timestamp`` and
``X-Machine-Mail-Event``. Failed deliveries retry with backoff; a subscription
that keeps failing is disabled after ``INBOX_WEBHOOK_DISABLE_AFTER`` failed
deliveries (default 10).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
import urllib.error
import urllib.request
import uuid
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
    "webhook.test",
)

MAX_EVENTS = 1000
MAX_DELIVERIES = 50
MAX_HEADERS = 10
MAX_URL = 2048
MAX_DESCRIPTION = 500
DEFAULT_ATTEMPTS = 3
DEFAULT_TIMEOUT = 5.0
DEFAULT_DISABLE_AFTER = 10
BACKOFF = (0.2, 0.5, 1.0, 2.0)
USER_AGENT = "machine-mail-webhook/2"

_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")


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
        if not isinstance(item, str) or len(item) > 1024 or "\r" in item or "\n" in item:
            raise ApiError("invalid_parameter", f"header value for {key!r} must be a single-line string of at most 1024 characters.")
        if key.lower() in ("host", "content-length", "content-type"):
            raise ApiError("invalid_parameter", f"header {key!r} is managed by the server.")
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
        self.subscriptions: dict[str, WebhookRecord] = {}
        self.events: list[dict[str, Any]] = []

    def to_dict(self) -> dict[str, Any]:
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
        if cid is not None:
            for existing in self.subscriptions.values():
                if existing.client_id == cid:
                    same = (
                        existing.url == clean_url
                        and existing.event_types == types
                        and existing.inbox_ids == inboxes
                        and existing.description == description
                        and existing.headers == clean_headers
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
        rec = self.subscriptions.get(str(webhook_id or ""))
        if rec is None:
            raise ApiError("not_found", f"Webhook {webhook_id!r} was not found.")
        return rec

    def list(self) -> list[WebhookRecord]:
        return sorted(self.subscriptions.values(), key=lambda w: (w.created_at, w.webhook_id))

    def update(self, webhook_id: str, changes: dict[str, Any], *, now: int | None = None) -> WebhookRecord:
        rec = self.get(webhook_id)
        allowed = {"url", "event_types", "inbox_ids", "description", "headers", "enabled"}
        unknown = set(changes) - allowed
        if unknown:
            raise ApiError("invalid_parameter", f"Unknown field(s): {', '.join(sorted(unknown))}.")
        if not changes:
            raise ApiError("invalid_request", "An update must include at least one field.")
        if "url" in changes:
            rec.url = validate_url(changes["url"])
        if "event_types" in changes:
            rec.event_types = validate_event_types(changes["event_types"])
        if "inbox_ids" in changes:
            rec.inbox_ids = validate_inbox_ids(changes["inbox_ids"])
        if "description" in changes:
            value = changes["description"]
            if not isinstance(value, str) or len(value) > MAX_DESCRIPTION:
                raise ApiError("invalid_parameter", f"description must be a string of at most {MAX_DESCRIPTION} characters.")
            rec.description = value
        if "headers" in changes:
            rec.headers = validate_headers(changes["headers"])
        if "enabled" in changes:
            if not isinstance(changes["enabled"], bool):
                raise ApiError("invalid_parameter", "enabled must be a boolean.")
            rec.enabled = changes["enabled"]
            if rec.enabled:
                rec.disabled_at = None
                rec.failure_count = 0
        rec.updated_at = _now(now)
        return rec

    def delete(self, webhook_id: str) -> WebhookRecord:
        rec = self.get(webhook_id)
        del self.subscriptions[rec.webhook_id]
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
    ) -> list[dict[str, Any]]:
        items = list(self.events)
        if type:
            items = [e for e in items if event_matches(type, str(e.get("type") or "")) or e.get("type") == type]
        if inbox_id:
            items = [e for e in items if e.get("inbox_id") == inbox_id]
        if before is not None:
            items = [e for e in items if int(e.get("created_at") or 0) < before]
        if after is not None:
            items = [e for e in items if int(e.get("created_at") or 0) > after]
        items.reverse()
        return items[:limit]

    # ---- delivery ---------------------------------------------------------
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
        for rec in list(self.subscriptions.values()):
            if not rec.matches(event_type, inbox_id):
                continue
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
            thread = threading.Thread(
                target=_deliver,
                args=(rec, delivery, raw, created_at, persist, attempts, wait, limit, delays),
                daemon=True,
                name=f"webhook-{rec.webhook_id}",
            )
            thread.start()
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
        rec.deliveries.append(delivery)
        if len(rec.deliveries) > MAX_DELIVERIES:
            del rec.deliveries[:-MAX_DELIVERIES]
        rec.last_delivery_at = ts
        rec.last_status = delivery["status"]
        return delivery


def _post(rec: WebhookRecord, delivery: dict[str, Any], raw: bytes, timestamp: int, timeout: float) -> tuple[int | None, str | None]:
    headers = {
        "Content-Type": "application/json",
        "User-Agent": USER_AGENT,
        "X-Machine-Mail-Id": delivery["delivery_id"],
        "X-Machine-Mail-Event": delivery["event_type"],
        "X-Machine-Mail-Timestamp": str(timestamp),
        "X-Machine-Mail-Signature": sign_delivery(rec.secret, timestamp, raw),
    }
    headers.update(rec.headers)
    request = urllib.request.Request(rec.url, data=raw, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            response.read(1024)
            status = int(getattr(response, "status", 200) or 200)
            if 200 <= status < 300:
                return status, None
            return status, f"HTTP {status}"
    except urllib.error.HTTPError as exc:
        return int(exc.code), f"HTTP {exc.code}"
    except Exception as exc:  # noqa: BLE001 - delivery failures are recorded, never raised
        return None, f"{type(exc).__name__}: {exc}"


def _deliver(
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
