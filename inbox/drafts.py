"""Drafts, scheduled sends and request idempotency for the v1 API.

* **Drafts** are editable messages owned by one inbox. Creating, updating and
  deleting a draft never sends mail; ``send`` composes the message through the
  store (so list checks, spam/security screening and webhooks all apply) and
  marks the draft sent with the resulting thread and message ids.
* **Scheduled sends** queue a send for a future ``send_at``. A daemon thread
  flushes due sends once a second; :meth:`InboxStore.flush_scheduled` does the
  same deterministically (used by tests and on demand).
* **Idempotency** stores the response of a successful mutation under an
  ``Idempotency-Key`` header (or a body ``client_id``) for 24 hours: the same
  key with the same request replays the stored response, a different request
  under the same key is ``409 idempotency_conflict``.

Drafts, scheduled sends and idempotency records live in the store snapshot
under ``drafts``, ``scheduled`` and ``idempotency``.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable

from .errors import ApiError
from .inboxes import validate_client_id

IDEMPOTENCY_TTL = 24 * 3600
MAX_IDEMPOTENCY = 2000
MAX_SCHEDULE_HORIZON = 365 * 24 * 3600
SCHEDULE_POLL_SECONDS = 1.0

DRAFT_FIELDS = (
    "to", "cc", "bcc", "subject", "text", "html", "labels", "headers",
    "attachments", "in_reply_to", "references",
)


def _now(now: int | float | None = None) -> int:
    return int(time.time() if now is None else now)


def _fingerprint(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass
class DraftRecord:
    draft_id: str
    inbox_id: str
    to: list[str] = field(default_factory=list)
    cc: list[str] = field(default_factory=list)
    bcc: list[str] = field(default_factory=list)
    subject: str = ""
    text: str = ""
    html: str | None = None
    labels: list[str] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    attachments: list[str] = field(default_factory=list)
    in_reply_to: str | None = None
    references: list[str] = field(default_factory=list)
    client_id: str | None = None
    created_at: int = 0
    updated_at: int = 0
    status: str = "draft"
    sent_at: int | None = None
    sent_message_id: str | None = None
    sent_thread_id: str | None = None

    def fields(self) -> dict[str, Any]:
        return {name: getattr(self, name) for name in DRAFT_FIELDS}

    def to_dict(self) -> dict[str, Any]:
        return {
            "draft_id": self.draft_id,
            "inbox_id": self.inbox_id,
            "to": list(self.to),
            "cc": list(self.cc),
            "bcc": list(self.bcc),
            "subject": self.subject,
            "text": self.text,
            "html": self.html,
            "labels": list(self.labels),
            "headers": dict(self.headers),
            "attachments": list(self.attachments),
            "in_reply_to": self.in_reply_to,
            "references": list(self.references),
            "client_id": self.client_id,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "status": self.status,
            "sent_at": self.sent_at,
            "sent_message_id": self.sent_message_id,
            "sent_thread_id": self.sent_thread_id,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "DraftRecord":
        return cls(
            draft_id=str(data.get("draft_id") or ""),
            inbox_id=str(data.get("inbox_id") or ""),
            to=[str(a) for a in (data.get("to") or [])],
            cc=[str(a) for a in (data.get("cc") or [])],
            bcc=[str(a) for a in (data.get("bcc") or [])],
            subject=str(data.get("subject") or ""),
            text=str(data.get("text") or ""),
            html=data.get("html") if isinstance(data.get("html"), str) else None,
            labels=[str(l) for l in (data.get("labels") or [])],
            headers={str(k): str(v) for k, v in (data.get("headers") or {}).items()},
            attachments=[str(a) for a in (data.get("attachments") or [])],
            in_reply_to=data.get("in_reply_to") if isinstance(data.get("in_reply_to"), str) else None,
            references=[str(r) for r in (data.get("references") or [])],
            client_id=data.get("client_id") if isinstance(data.get("client_id"), str) else None,
            created_at=int(data.get("created_at") or 0),
            updated_at=int(data.get("updated_at") or 0),
            status=str(data.get("status") or "draft"),
            sent_at=data.get("sent_at") if isinstance(data.get("sent_at"), int) else None,
            sent_message_id=data.get("sent_message_id") if isinstance(data.get("sent_message_id"), str) else None,
            sent_thread_id=data.get("sent_thread_id") if isinstance(data.get("sent_thread_id"), str) else None,
        )


class DraftStore:
    """Snapshot-backed drafts keyed by draft id."""

    def __init__(self) -> None:
        self.drafts: dict[str, DraftRecord] = {}
        self._lock = threading.RLock()

    def to_dict(self) -> dict[str, Any]:
        with self._lock:
            return {"drafts": [d.to_dict() for d in self.drafts.values()]}

    @classmethod
    def from_dict(cls, data: Any) -> "DraftStore":
        store = cls()
        if isinstance(data, dict):
            for item in data.get("drafts") or []:
                if isinstance(item, dict) and item.get("draft_id"):
                    rec = DraftRecord.from_dict(item)
                    store.drafts[rec.draft_id] = rec
        return store

    def create(
        self,
        inbox_id: str,
        fields: dict[str, Any],
        *,
        client_id: Any = None,
        now: int | None = None,
    ) -> tuple[DraftRecord, bool]:
        cid = validate_client_id(client_id)
        ts = _now(now)
        with self._lock:
            if cid is not None:
                for existing in self.drafts.values():
                    if existing.client_id == cid and existing.inbox_id == inbox_id:
                        if existing.fields() == fields:
                            return existing, False
                        raise ApiError("conflict", f"client_id {cid!r} was already used for a different draft.")
            rec = DraftRecord(
                draft_id=f"drf_{uuid.uuid4().hex[:20]}",
                inbox_id=inbox_id,
                client_id=cid,
                created_at=ts,
                updated_at=ts,
                **{name: fields.get(name) for name in DRAFT_FIELDS},
            )
            self.drafts[rec.draft_id] = rec
            return rec, True

    def get(self, draft_id: str) -> DraftRecord:
        with self._lock:
            rec = self.drafts.get(str(draft_id or ""))
        if rec is None:
            raise ApiError("not_found", f"Draft {draft_id!r} was not found.")
        return rec

    def list(self, inbox_id: str, *, limit: int = 50, offset: int = 0) -> tuple[list[DraftRecord], bool]:
        with self._lock:
            items = [d for d in self.drafts.values() if d.inbox_id == inbox_id and d.status == "draft"]
        items.sort(key=lambda d: (d.updated_at, d.draft_id), reverse=True)
        return items[offset : offset + limit], offset + limit < len(items)

    def update(self, draft_id: str, changes: dict[str, Any], *, now: int | None = None) -> DraftRecord:
        with self._lock:
            rec = self.get(draft_id)
            if rec.status != "draft":
                raise ApiError("conflict", f"Draft {draft_id!r} is {rec.status}.")
            if not changes:
                raise ApiError("invalid_request", "An update must include at least one field.")
            for name, value in changes.items():
                if name not in DRAFT_FIELDS:
                    raise ApiError("invalid_parameter", f"Unknown field: {name}.")
                setattr(rec, name, value)
            rec.updated_at = _now(now)
            return rec

    def delete(self, draft_id: str) -> DraftRecord:
        with self._lock:
            rec = self.get(draft_id)
            if rec.status == "sending":
                raise ApiError("conflict", f"Draft {draft_id!r} is being sent.")
            if rec.status == "held":
                raise ApiError(
                    "conflict",
                    f"Draft {draft_id!r} is held for approval.",
                    fix="Approve or reject the hold before deleting the draft.",
                )
            del self.drafts[rec.draft_id]
            return rec

    def claim(self, draft_id: str, *, now: int | None = None) -> DraftRecord:
        """Atomically move a draft from ``draft`` to ``sending`` before composing."""
        with self._lock:
            rec = self.get(draft_id)
            if rec.status != "draft":
                raise ApiError("conflict", f"Draft {draft_id!r} is {rec.status}.")
            rec.status = "sending"
            rec.updated_at = _now(now)
            return rec

    def rollback(self, draft_id: str) -> DraftRecord | None:
        """Return a claimed draft to ``draft`` after a failed send."""
        with self._lock:
            rec = self.drafts.get(str(draft_id or ""))
            if rec is not None and rec.status == "sending":
                rec.status = "draft"
            return rec

    def mark_sent(self, draft_id: str, *, thread_id: str, message_id: str, now: int | None = None) -> DraftRecord:
        with self._lock:
            rec = self.get(draft_id)
            ts = _now(now)
            rec.status = "sent"
            rec.sent_at = ts
            rec.sent_thread_id = thread_id
            rec.sent_message_id = message_id
            rec.updated_at = ts
            return rec


@dataclass
class ScheduledSendRecord:
    schedule_id: str
    inbox_id: str
    send_at: int
    to: list[str] = field(default_factory=list)
    cc: list[str] = field(default_factory=list)
    bcc: list[str] = field(default_factory=list)
    subject: str = ""
    text: str = ""
    html: str | None = None
    labels: list[str] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    attachments: list[str] = field(default_factory=list)
    in_reply_to: str | None = None
    references: list[str] = field(default_factory=list)
    client_id: str | None = None
    status: str = "scheduled"
    created_at: int = 0
    sent_at: int | None = None
    thread_id: str | None = None
    message_id: str | None = None
    error: str | None = None

    def fields(self) -> dict[str, Any]:
        return {name: getattr(self, name) for name in DRAFT_FIELDS}

    def to_dict(self) -> dict[str, Any]:
        return {
            "schedule_id": self.schedule_id,
            "inbox_id": self.inbox_id,
            "send_at": self.send_at,
            "to": list(self.to),
            "cc": list(self.cc),
            "bcc": list(self.bcc),
            "subject": self.subject,
            "text": self.text,
            "html": self.html,
            "labels": list(self.labels),
            "headers": dict(self.headers),
            "attachments": list(self.attachments),
            "in_reply_to": self.in_reply_to,
            "references": list(self.references),
            "client_id": self.client_id,
            "status": self.status,
            "created_at": self.created_at,
            "sent_at": self.sent_at,
            "thread_id": self.thread_id,
            "message_id": self.message_id,
            "error": self.error,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScheduledSendRecord":
        return cls(
            schedule_id=str(data.get("schedule_id") or ""),
            inbox_id=str(data.get("inbox_id") or ""),
            send_at=int(data.get("send_at") or 0),
            to=[str(a) for a in (data.get("to") or [])],
            cc=[str(a) for a in (data.get("cc") or [])],
            bcc=[str(a) for a in (data.get("bcc") or [])],
            subject=str(data.get("subject") or ""),
            text=str(data.get("text") or ""),
            html=data.get("html") if isinstance(data.get("html"), str) else None,
            labels=[str(l) for l in (data.get("labels") or [])],
            headers={str(k): str(v) for k, v in (data.get("headers") or {}).items()},
            attachments=[str(a) for a in (data.get("attachments") or [])],
            in_reply_to=data.get("in_reply_to") if isinstance(data.get("in_reply_to"), str) else None,
            references=[str(r) for r in (data.get("references") or [])],
            client_id=data.get("client_id") if isinstance(data.get("client_id"), str) else None,
            status=str(data.get("status") or "scheduled"),
            created_at=int(data.get("created_at") or 0),
            sent_at=data.get("sent_at") if isinstance(data.get("sent_at"), int) else None,
            thread_id=data.get("thread_id") if isinstance(data.get("thread_id"), str) else None,
            message_id=data.get("message_id") if isinstance(data.get("message_id"), str) else None,
            error=data.get("error") if isinstance(data.get("error"), str) else None,
        )


class ScheduledStore:
    """Snapshot-backed scheduled sends keyed by schedule id."""

    def __init__(self) -> None:
        self.items: dict[str, ScheduledSendRecord] = {}
        self._lock = threading.RLock()

    def to_dict(self) -> dict[str, Any]:
        with self._lock:
            return {"items": [s.to_dict() for s in self.items.values()]}

    @classmethod
    def from_dict(cls, data: Any) -> "ScheduledStore":
        store = cls()
        if isinstance(data, dict):
            for item in data.get("items") or []:
                if isinstance(item, dict) and item.get("schedule_id"):
                    rec = ScheduledSendRecord.from_dict(item)
                    store.items[rec.schedule_id] = rec
        return store

    def schedule(
        self,
        inbox_id: str,
        fields: dict[str, Any],
        *,
        send_at: int,
        client_id: Any = None,
        now: int | None = None,
    ) -> tuple[ScheduledSendRecord, bool]:
        cid = validate_client_id(client_id)
        ts = _now(now)
        with self._lock:
            if cid is not None:
                for existing in self.items.values():
                    if existing.client_id == cid and existing.inbox_id == inbox_id:
                        if existing.fields() == fields and existing.send_at == send_at:
                            return existing, False
                        raise ApiError("conflict", f"client_id {cid!r} was already used for a different scheduled send.")
            rec = ScheduledSendRecord(
                schedule_id=f"sch_{uuid.uuid4().hex[:20]}",
                inbox_id=inbox_id,
                send_at=int(send_at),
                client_id=cid,
                created_at=ts,
                **{name: fields.get(name) for name in DRAFT_FIELDS},
            )
            self.items[rec.schedule_id] = rec
            return rec, True

    def get(self, schedule_id: str) -> ScheduledSendRecord:
        with self._lock:
            rec = self.items.get(str(schedule_id or ""))
        if rec is None:
            raise ApiError("not_found", f"Scheduled send {schedule_id!r} was not found.")
        return rec

    def list(self, inbox_id: str, *, limit: int = 50, offset: int = 0) -> tuple[list[ScheduledSendRecord], bool]:
        with self._lock:
            items = [s for s in self.items.values() if s.inbox_id == inbox_id]
        items.sort(key=lambda s: (s.send_at, s.schedule_id))
        return items[offset : offset + limit], offset + limit < len(items)

    def cancel(self, schedule_id: str, *, now: int | None = None) -> ScheduledSendRecord:
        with self._lock:
            rec = self.get(schedule_id)
            if rec.status != "scheduled":
                raise ApiError("invalid_request", f"Scheduled send {schedule_id!r} is {rec.status}.")
            rec.status = "cancelled"
            rec.sent_at = _now(now)
            return rec

    def claim(self, schedule_id: str) -> ScheduledSendRecord:
        """Atomically move a due schedule from ``scheduled`` to ``sending``."""
        with self._lock:
            rec = self.get(schedule_id)
            if rec.status != "scheduled":
                raise ApiError("invalid_request", f"Scheduled send {schedule_id!r} is {rec.status}.")
            rec.status = "sending"
            return rec

    def due(self, now: int | None = None) -> list[ScheduledSendRecord]:
        ts = _now(now)
        with self._lock:
            items = [s for s in self.items.values() if s.status == "scheduled" and s.send_at <= ts]
        items.sort(key=lambda s: (s.send_at, s.schedule_id))
        return items


class IdempotencyStore:
    """Successful mutation responses keyed by actor + idempotency key (24 h TTL).

    ``reserve`` atomically claims a key before the handler runs, so two
    concurrent requests with the same key cannot both execute: the first gets
    ``reserved``, a concurrent duplicate gets ``pending`` and a completed
    request replays its stored response. ``publish`` stores the response and
    ``release`` frees the claim when the handler fails.
    """

    def __init__(self) -> None:
        self.entries: dict[str, dict[str, Any]] = {}
        self._inflight: dict[str, str] = {}
        self._lock = threading.RLock()

    def to_dict(self) -> dict[str, Any]:
        with self._lock:
            return {"entries": {k: dict(v) for k, v in self.entries.items()}}

    @classmethod
    def from_dict(cls, data: Any) -> "IdempotencyStore":
        store = cls()
        if isinstance(data, dict) and isinstance(data.get("entries"), dict):
            for key, value in data["entries"].items():
                if isinstance(value, dict):
                    store.entries[str(key)] = dict(value)
        return store

    def _prune(self, now: int) -> None:
        expired = [k for k, v in self.entries.items() if int(v.get("expires_at") or 0) <= now]
        for key in expired:
            del self.entries[key]
        while len(self.entries) > MAX_IDEMPOTENCY:
            oldest = min(self.entries, key=lambda k: int(self.entries[k].get("created_at") or 0))
            del self.entries[oldest]

    def _conflict(self) -> ApiError:
        return ApiError(
            "idempotency_conflict",
            "The idempotency key was already used for a different request.",
            fix="Use a new key for a different request.",
        )

    def lookup(self, actor: str, key: str, fingerprint: str, *, now: int | None = None) -> tuple[int, Any] | None:
        ts = _now(now)
        with self._lock:
            self._prune(ts)
            entry = self.entries.get(f"{actor}:{key}")
            if entry is None:
                return None
            if entry.get("fingerprint") != fingerprint:
                raise self._conflict()
            return int(entry.get("status") or 200), entry.get("payload")

    def reserve(
        self, actor: str, key: str, fingerprint: str, *, now: int | None = None
    ) -> tuple[str, tuple[int, Any] | None]:
        """Claim ``key``: ``("replay", response)``, ``("pending", None)`` or ``("reserved", None)``."""
        ts = _now(now)
        with self._lock:
            self._prune(ts)
            full = f"{actor}:{key}"
            entry = self.entries.get(full)
            if entry is not None:
                if entry.get("fingerprint") != fingerprint:
                    raise self._conflict()
                return "replay", (int(entry.get("status") or 200), entry.get("payload"))
            inflight = self._inflight.get(full)
            if inflight is not None:
                if inflight != fingerprint:
                    raise self._conflict()
                return "pending", None
            self._inflight[full] = fingerprint
            return "reserved", None

    def publish(
        self, actor: str, key: str, fingerprint: str, status: int, payload: Any, *, now: int | None = None
    ) -> None:
        ts = _now(now)
        with self._lock:
            full = f"{actor}:{key}"
            self.entries[full] = {
                "fingerprint": fingerprint,
                "status": int(status),
                "payload": payload,
                "created_at": ts,
                "expires_at": ts + IDEMPOTENCY_TTL,
            }
            self._inflight.pop(full, None)
            self._prune(ts)

    def release(self, actor: str, key: str, fingerprint: str) -> None:
        with self._lock:
            full = f"{actor}:{key}"
            if self._inflight.get(full) == fingerprint:
                del self._inflight[full]

    def store(
        self, actor: str, key: str, fingerprint: str, status: int, payload: Any, *, now: int | None = None
    ) -> None:
        self.publish(actor, key, fingerprint, status, payload, now=now)


def request_fingerprint(method: str, path: str, body: Any) -> str:
    return _fingerprint({"method": method.upper(), "path": path, "body": body})


_SCHEDULER_LOCK = threading.Lock()


def start_scheduler(store: Any) -> None:
    """Start the daemon thread that flushes due scheduled sends (once per store)."""
    with _SCHEDULER_LOCK:
        if getattr(store, "_scheduler_started", False):
            return
        store._scheduler_started = True

    def loop() -> None:
        while True:
            time.sleep(SCHEDULE_POLL_SECONDS)
            try:
                store.flush_scheduled()
            except Exception:  # noqa: BLE001 - the scheduler must never die
                pass

    thread = threading.Thread(target=loop, daemon=True, name="inbox-scheduler")
    thread.start()
