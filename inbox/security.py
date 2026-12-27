"""Security verdicts for inbound mail: prompt-injection screening, monitor and hold.

Every inbound message gets a verdict:

* ``allow`` — nothing suspicious; delivered normally.
* ``monitor`` — spam heuristics or failed sender authentication; delivered
  with the ``spam``/``unauthenticated`` label and a ``security.monitored``
  event.
* ``hold`` — prompt-injection content detected; the message is stored with
  the ``held`` label, hidden from normal reads, and fires
  ``message.received.held``. A key holding the opt-in ``security_release``
  permission can release it with a reason, recorded as a manual override.

Verdicts, release records and security events live in the store snapshot
under the ``security`` key.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from postboxd.injection_guard import scan_text

from .errors import ApiError
from .spam import auth_is_unauthenticated, scan_message

VERDICTS = ("allow", "monitor", "hold")
STATUSES = ("none", "monitored", "held", "released")
FEEDBACK_TYPES = ("false_positive", "false_negative", "confirmed")
MAX_EVENTS = 500
MAX_FEEDBACK = 1000
MAX_REASON = 1000


def _now(now: int | float | None = None) -> int:
    return int(time.time() if now is None else now)


@dataclass
class SecurityVerdict:
    message_id: str
    thread_id: str
    inbox_id: str
    verdict: str = "allow"
    status: str = "none"
    score: int = 0
    reasons: list[str] = field(default_factory=list)
    categories: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    created_at: int = 0
    updated_at: int = 0
    released_at: int | None = None
    released_by: str | None = None
    release_reason: str | None = None
    manual_override: bool = False
    feedback: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "message_id": self.message_id,
            "thread_id": self.thread_id,
            "inbox_id": self.inbox_id,
            "verdict": self.verdict,
            "status": self.status,
            "score": self.score,
            "reasons": list(self.reasons),
            "categories": list(self.categories),
            "evidence": list(self.evidence),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "released_at": self.released_at,
            "released_by": self.released_by,
            "release_reason": self.release_reason,
            "manual_override": self.manual_override,
            "feedback": [dict(f) for f in self.feedback],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SecurityVerdict":
        return cls(
            message_id=str(data.get("message_id") or ""),
            thread_id=str(data.get("thread_id") or ""),
            inbox_id=str(data.get("inbox_id") or ""),
            verdict=str(data.get("verdict") or "allow"),
            status=str(data.get("status") or "none"),
            score=int(data.get("score") or 0),
            reasons=[str(r) for r in (data.get("reasons") or [])],
            categories=[str(c) for c in (data.get("categories") or [])],
            evidence=[str(e) for e in (data.get("evidence") or [])],
            created_at=int(data.get("created_at") or 0),
            updated_at=int(data.get("updated_at") or 0),
            released_at=data.get("released_at") if isinstance(data.get("released_at"), int) else None,
            released_by=data.get("released_by") if isinstance(data.get("released_by"), str) else None,
            release_reason=data.get("release_reason") if isinstance(data.get("release_reason"), str) else None,
            manual_override=bool(data.get("manual_override")),
            feedback=[dict(f) for f in (data.get("feedback") or []) if isinstance(f, dict)],
        )


def evaluate_security(
    subject: str,
    body: str,
    *,
    html: str | None = None,
    headers: dict[str, str] | None = None,
    attachments: list[dict[str, Any]] | None = None,
    auth: dict[str, Any] | None = None,
) -> SecurityVerdict:
    """Classify one inbound message as ``allow``, ``monitor`` or ``hold``."""
    text = "\n".join(part for part in (subject or "", body or "", html or "") if part)
    guard = scan_text(text)
    spam = scan_message(subject, body, html=html, headers=headers, attachments=attachments)
    reasons: list[str] = []
    if guard.blocked:
        for category in guard.categories:
            reasons.append(f"prompt_injection:{category}")
    for reason in spam.reasons:
        if reason not in reasons:
            reasons.append(reason)
    if guard.blocked:
        verdict = "hold"
    elif spam.is_spam:
        verdict = "monitor"
    elif auth is not None and auth_is_unauthenticated(auth):
        verdict = "monitor"
        reasons.append("auth:unauthenticated")
    else:
        verdict = "allow"
    return SecurityVerdict(
        message_id="",
        thread_id="",
        inbox_id="",
        verdict=verdict,
        status="none",
        score=spam.score,
        reasons=reasons,
        categories=list(guard.categories),
        evidence=list(guard.evidence),
    )


class SecurityStore:
    """Snapshot-backed verdicts, release records and security events."""

    def __init__(self) -> None:
        self.verdicts: dict[str, SecurityVerdict] = {}
        self.events: list[dict[str, Any]] = []

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdicts": [v.to_dict() for v in self.verdicts.values()],
            "events": list(self.events[-MAX_EVENTS:]),
        }

    @classmethod
    def from_dict(cls, data: Any) -> "SecurityStore":
        store = cls()
        if isinstance(data, dict):
            for item in data.get("verdicts") or []:
                if isinstance(item, dict) and item.get("message_id"):
                    rec = SecurityVerdict.from_dict(item)
                    store.verdicts[rec.message_id] = rec
            store.events = [dict(e) for e in (data.get("events") or []) if isinstance(e, dict)][-MAX_EVENTS:]
        return store

    def _event(
        self,
        kind: str,
        verdict: SecurityVerdict,
        *,
        actor: str = "",
        detail: str = "",
        now: int | None = None,
    ) -> dict[str, Any]:
        event = {
            "type": kind,
            "message_id": verdict.message_id,
            "thread_id": verdict.thread_id,
            "inbox_id": verdict.inbox_id,
            "verdict": verdict.verdict,
            "status": verdict.status,
            "actor": actor,
            "detail": detail,
            "created_at": _now(now),
        }
        self.events.append(event)
        if len(self.events) > MAX_EVENTS:
            del self.events[:-MAX_EVENTS]
        return event

    def record(self, verdict: SecurityVerdict, *, now: int | None = None) -> SecurityVerdict:
        ts = _now(now)
        verdict.created_at = verdict.created_at or ts
        verdict.updated_at = ts
        if verdict.verdict == "hold":
            verdict.status = "held"
        elif verdict.verdict == "monitor":
            verdict.status = "monitored"
        else:
            verdict.status = "none"
        self.verdicts[verdict.message_id] = verdict
        if verdict.verdict == "hold":
            self._event("security.held", verdict, detail="; ".join(verdict.reasons[:3]), now=ts)
        elif verdict.verdict == "monitor":
            self._event("security.monitored", verdict, detail="; ".join(verdict.reasons[:3]), now=ts)
        return verdict

    def get(self, message_id: str) -> SecurityVerdict | None:
        return self.verdicts.get(str(message_id or ""))

    def mark_unauthenticated(self, message_id: str, *, now: int | None = None) -> SecurityVerdict | None:
        """Upgrade an ``allow`` verdict to ``monitor`` when sender auth fails."""
        rec = self.verdicts.get(str(message_id or ""))
        if rec is None or rec.verdict != "allow":
            return rec
        ts = _now(now)
        rec.verdict = "monitor"
        rec.status = "monitored"
        if "auth:unauthenticated" not in rec.reasons:
            rec.reasons.append("auth:unauthenticated")
        rec.updated_at = ts
        self._event("security.monitored", rec, detail="auth:unauthenticated", now=ts)
        return rec

    def release(self, message_id: str, *, reason: str, actor: str, now: int | None = None) -> SecurityVerdict:
        rec = self.verdicts.get(str(message_id or ""))
        if rec is None:
            raise ApiError("not_found", f"No security verdict for message {message_id!r}.")
        if rec.status != "held":
            raise ApiError("invalid_request", f"Message {message_id!r} is not held.")
        ts = _now(now)
        rec.status = "released"
        rec.released_at = ts
        rec.released_by = actor
        rec.release_reason = reason
        rec.manual_override = True
        rec.updated_at = ts
        self._event("security.released", rec, actor=actor, detail=reason, now=ts)
        return rec

    def add_feedback(
        self, message_id: str, *, type: str, note: str, actor: str, now: int | None = None
    ) -> SecurityVerdict:
        rec = self.verdicts.get(str(message_id or ""))
        if rec is None:
            raise ApiError("not_found", f"No security verdict for message {message_id!r}.")
        if type not in FEEDBACK_TYPES:
            raise ApiError("invalid_parameter", f"type must be one of {', '.join(FEEDBACK_TYPES)}.")
        ts = _now(now)
        rec.feedback.append({"type": type, "note": note, "actor": actor, "created_at": ts})
        if len(rec.feedback) > MAX_FEEDBACK:
            del rec.feedback[:-MAX_FEEDBACK]
        rec.updated_at = ts
        self._event("security.feedback", rec, actor=actor, detail=f"{type}: {note}" if note else type, now=ts)
        return rec

    def list_events(
        self,
        *,
        inbox_id: str | None = None,
        type: str | None = None,
        limit: int = 50,
        before: int | None = None,
    ) -> list[dict[str, Any]]:
        items = list(self.events)
        if inbox_id is not None:
            items = [e for e in items if e.get("inbox_id") == inbox_id]
        if type:
            items = [e for e in items if e.get("type") == type]
        if before is not None:
            items = [e for e in items if int(e.get("created_at") or 0) < before]
        items.reverse()
        return items[:limit]
