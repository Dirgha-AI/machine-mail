"""Outbound send guard: budgets, rate ceiling, loop detection, kill switch and holds.

Every outbound send (a new message to an external recipient or a reply) is
evaluated against a policy — organization-wide with optional per-inbox
overrides:

* ``enabled`` / ``paused`` — the kill switch: ``paused`` refuses every send
  with reason ``guard_paused``.
* ``max_recipients_per_message`` — refuse with ``recipient_limit``.
* ``max_sends_per_hour`` / ``max_sends_per_day`` — refuse with
  ``rate_ceiling`` / ``daily_budget``.
* ``max_messages_per_thread_per_hour`` — loop detection: when the inbox has
  already sent that many messages to the same recipient in the last hour the
  send is held for approval with reason ``loop_detected``.

A decision has the shape ``{"decision": "allow" | "hold_for_approval" |
"refuse", "reason": "<token>", "message": "...", "evidence": {...}}``.
Refused sends return ``403 message_rejected`` with the decision; held sends
return ``202`` with a ``hold_id`` and are stored until a key with
``guard_update`` approves (the message is then sent) or rejects them.

Policies and holds live in the store snapshot under ``guard``.
"""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from .errors import ApiError

DECISIONS = ("allow", "hold_for_approval", "refuse")
POLICY_FIELDS = (
    "enabled",
    "paused",
    "max_sends_per_hour",
    "max_sends_per_day",
    "max_recipients_per_message",
    "max_messages_per_thread_per_hour",
)
DEFAULT_POLICY: dict[str, Any] = {
    "enabled": True,
    "paused": False,
    "max_sends_per_hour": None,
    "max_sends_per_day": None,
    "max_recipients_per_message": None,
    "max_messages_per_thread_per_hour": 10,
}
MAX_HOLDS = 500


def _now(now: int | float | None = None) -> int:
    return int(time.time() if now is None else now)


def validate_policy(changes: Any) -> dict[str, Any]:
    if not isinstance(changes, dict):
        raise ApiError("invalid_parameter", "policy must be an object.")
    unknown = set(changes) - set(POLICY_FIELDS)
    if unknown:
        raise ApiError("invalid_parameter", f"Unknown policy field(s): {', '.join(sorted(unknown))}.")
    out: dict[str, Any] = {}
    for name, value in changes.items():
        if name in ("enabled", "paused"):
            if not isinstance(value, bool):
                raise ApiError("invalid_parameter", f"{name} must be a boolean.")
            out[name] = value
        else:
            if value is None:
                out[name] = None
                continue
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ApiError("invalid_parameter", f"{name} must be a non-negative integer or null.")
            out[name] = value
    return out


@dataclass
class GuardDecision:
    decision: str
    reason: str
    message: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "reason": self.reason,
            "message": self.message,
            "evidence": dict(self.evidence),
        }


@dataclass
class HoldRecord:
    hold_id: str
    inbox_id: str
    decision: dict[str, Any]
    fields: dict[str, Any] = field(default_factory=dict)
    status: str = "pending"
    created_at: int = 0
    decided_at: int | None = None
    decided_by: str | None = None
    reason: str | None = None
    thread_id: str | None = None
    message_id: str | None = None
    error: str | None = None
    source_type: str | None = None
    source_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "hold_id": self.hold_id,
            "inbox_id": self.inbox_id,
            "decision": dict(self.decision),
            "fields": dict(self.fields),
            "status": self.status,
            "created_at": self.created_at,
            "decided_at": self.decided_at,
            "decided_by": self.decided_by,
            "reason": self.reason,
            "thread_id": self.thread_id,
            "message_id": self.message_id,
            "error": self.error,
            "source_type": self.source_type,
            "source_id": self.source_id,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "HoldRecord":
        return cls(
            hold_id=str(data.get("hold_id") or ""),
            inbox_id=str(data.get("inbox_id") or ""),
            decision=dict(data.get("decision") or {}),
            fields=dict(data.get("fields") or {}),
            status=str(data.get("status") or "pending"),
            created_at=int(data.get("created_at") or 0),
            decided_at=data.get("decided_at") if isinstance(data.get("decided_at"), int) else None,
            decided_by=data.get("decided_by") if isinstance(data.get("decided_by"), str) else None,
            reason=data.get("reason") if isinstance(data.get("reason"), str) else None,
            thread_id=data.get("thread_id") if isinstance(data.get("thread_id"), str) else None,
            message_id=data.get("message_id") if isinstance(data.get("message_id"), str) else None,
            error=data.get("error") if isinstance(data.get("error"), str) else None,
            source_type=data.get("source_type") if isinstance(data.get("source_type"), str) else None,
            source_id=data.get("source_id") if isinstance(data.get("source_id"), str) else None,
        )


class GuardStore:
    """Snapshot-backed send guard policies and approval holds."""

    def __init__(self) -> None:
        self.org_policy: dict[str, Any] = dict(DEFAULT_POLICY)
        self.inbox_policies: dict[str, dict[str, Any]] = {}
        self.holds: dict[str, HoldRecord] = {}

    def to_dict(self) -> dict[str, Any]:
        return {
            "org_policy": dict(self.org_policy),
            "inbox_policies": {k: dict(v) for k, v in self.inbox_policies.items()},
            "holds": [h.to_dict() for h in self.holds.values()],
        }

    @classmethod
    def from_dict(cls, data: Any) -> "GuardStore":
        store = cls()
        if isinstance(data, dict):
            if isinstance(data.get("org_policy"), dict):
                store.org_policy = {**DEFAULT_POLICY, **data["org_policy"]}
            for key, value in (data.get("inbox_policies") or {}).items():
                if isinstance(value, dict):
                    store.inbox_policies[str(key)] = dict(value)
            for item in data.get("holds") or []:
                if isinstance(item, dict) and item.get("hold_id"):
                    rec = HoldRecord.from_dict(item)
                    store.holds[rec.hold_id] = rec
        return store

    def policy_for(self, inbox_id: str | None) -> dict[str, Any]:
        policy = dict(DEFAULT_POLICY)
        policy.update(self.org_policy)
        if inbox_id and inbox_id in self.inbox_policies:
            policy.update(self.inbox_policies[inbox_id])
        # The organization kill switch is authoritative: an inbox override can
        # pause its own inbox but can never unpause a paused organization.
        policy["paused"] = bool(self.org_policy.get("paused")) or bool(policy.get("paused"))
        return policy

    def update_policy(self, changes: dict[str, Any], *, inbox_id: str | None = None) -> dict[str, Any]:
        clean = validate_policy(changes)
        if not clean:
            raise ApiError("invalid_request", "An update must include at least one policy field.")
        if inbox_id:
            current = dict(self.inbox_policies.get(inbox_id) or {})
            current.update(clean)
            self.inbox_policies[inbox_id] = current
            return self.policy_for(inbox_id)
        self.org_policy.update(clean)
        return self.policy_for(None)

    def evaluate(
        self,
        inbox_id: str | None,
        recipients: list[str],
        subject: str,
        *,
        sent_last_hour: int = 0,
        sent_last_day: int = 0,
        recipient_recent: int = 0,
        now: int | None = None,
    ) -> GuardDecision:
        policy = self.policy_for(inbox_id)
        if not policy.get("enabled", True):
            return GuardDecision("allow", "guard_disabled", "The send guard is disabled.", {"policy": policy})
        if policy.get("paused"):
            return GuardDecision(
                "refuse", "guard_paused", "Sending is paused by the send guard kill switch.", {"policy": policy}
            )
        max_recipients = policy.get("max_recipients_per_message")
        if max_recipients is not None and len(recipients) > max_recipients:
            return GuardDecision(
                "refuse",
                "recipient_limit",
                f"Message has {len(recipients)} recipients; the limit is {max_recipients}.",
                {"recipients": len(recipients), "limit": max_recipients},
            )
        max_hour = policy.get("max_sends_per_hour")
        if max_hour is not None and sent_last_hour >= max_hour:
            return GuardDecision(
                "refuse",
                "rate_ceiling",
                f"Hourly send budget reached ({sent_last_hour}/{max_hour}).",
                {"sent_last_hour": sent_last_hour, "limit": max_hour},
            )
        max_day = policy.get("max_sends_per_day")
        if max_day is not None and sent_last_day >= max_day:
            return GuardDecision(
                "refuse",
                "daily_budget",
                f"Daily send budget reached ({sent_last_day}/{max_day}).",
                {"sent_last_day": sent_last_day, "limit": max_day},
            )
        loop_limit = policy.get("max_messages_per_thread_per_hour")
        if loop_limit is not None and recipient_recent >= loop_limit:
            return GuardDecision(
                "hold_for_approval",
                "loop_detected",
                f"{recipient_recent} messages already sent to this recipient in the last hour (limit {loop_limit}); held for approval.",
                {"recipient_recent": recipient_recent, "limit": loop_limit, "recipients": list(recipients)},
            )
        return GuardDecision("allow", "ok", "Allowed by the send guard.", {"policy": policy})

    def _prune_holds(self) -> None:
        """Drop the oldest decided holds until the store is within ``MAX_HOLDS``."""
        if len(self.holds) <= MAX_HOLDS:
            return
        decided = sorted(
            (h for h in self.holds.values() if h.status != "pending"),
            key=lambda h: (h.created_at, h.hold_id),
        )
        for hold in decided:
            if len(self.holds) <= MAX_HOLDS:
                break
            self.holds.pop(hold.hold_id, None)

    def add_hold(
        self,
        inbox_id: str,
        fields: dict[str, Any],
        decision: GuardDecision,
        *,
        now: int | None = None,
        source_type: str | None = None,
        source_id: str | None = None,
    ) -> HoldRecord:
        rec = HoldRecord(
            hold_id=f"hld_{uuid.uuid4().hex[:20]}",
            inbox_id=inbox_id,
            decision=decision.to_dict(),
            fields=dict(fields),
            status="pending",
            created_at=_now(now),
            source_type=source_type,
            source_id=source_id,
        )
        self.holds[rec.hold_id] = rec
        self._prune_holds()
        if len(self.holds) > MAX_HOLDS:
            # Every remaining hold is pending: refuse the new one so the cap holds.
            self.holds.pop(rec.hold_id, None)
            raise ApiError(
                "limit_exceeded",
                f"Too many pending holds (limit {MAX_HOLDS}); decide existing holds first.",
            )
        return rec

    def claim_hold(self, hold_id: str) -> HoldRecord:
        """Atomically move a hold from ``pending`` to ``approving`` before sending."""
        rec = self.get_hold(hold_id)
        if rec.status != "pending":
            raise ApiError("invalid_request", f"Hold {hold_id!r} is {rec.status}.")
        rec.status = "approving"
        return rec

    def get_hold(self, hold_id: str) -> HoldRecord:
        rec = self.holds.get(str(hold_id or ""))
        if rec is None:
            raise ApiError("not_found", f"Hold {hold_id!r} was not found.")
        return rec

    def list_holds(
        self, *, status: str | None = None, inbox_id: str | None = None, limit: int = 50
    ) -> list[HoldRecord]:
        items = list(self.holds.values())
        if status:
            items = [h for h in items if h.status == status]
        if inbox_id:
            items = [h for h in items if h.inbox_id == inbox_id]
        items.sort(key=lambda h: (h.created_at, h.hold_id), reverse=True)
        return items[:limit]
