"""Key-change quarantine and contact pinning for the Inbox verification UX.

The inbox remembers the fingerprint it first saw for a sender. When a later
message presents a different key the change is *staged*, never applied
silently: the thread shows a split view (old key vs new key) with two explicit
decisions.

* ``keep``   - keep the pinned key and treat the new key as rejected.
* ``accept`` - trust the new key and move the pin.

A pending change renders as a ``failed`` badge for a key mismatch / split view
and ``unverified`` for an ordinary contact change; a clean pin renders
``verified``; an old pin can render ``stale`` when asked for freshness. Every
badge carries a word and an icon, never colour alone.
"""

from __future__ import annotations

import time
from typing import Any

from postboxd.verification import normalize_fingerprint, verification_badge

__all__ = [
    "CHANGE_ACTIONS",
    "CHANGE_REASONS",
    "VerificationCenter",
    "quarantine_view",
]

CHANGE_REASONS: dict[str, str] = {
    "contact_change": "The sender presented a different key than the one pinned earlier.",
    "key_mismatch": "The presented key does not match the key-transparency entry.",
    "split_view": "Two tree heads disagree about this sender's key history.",
}

CHANGE_ACTIONS: dict[str, str] = {
    "keep": "Keep the pinned key and reject the new one.",
    "accept": "Accept the new key and update the pin.",
}


def _short(fingerprint: str) -> str:
    text = str(fingerprint or "")
    if len(text) <= 24:
        return text or "(none)"
    return f"{text[:12]}…{text[-8:]}"


def _key_side(fingerprint: str, key: str = "", label: str = "") -> dict[str, str]:
    return {
        "fingerprint": str(fingerprint or ""),
        "short": _short(fingerprint),
        "key": str(key or ""),
        "label": str(label or ""),
    }


def quarantine_view(change: dict[str, Any]) -> dict[str, Any]:
    """Render-friendly split view of one staged key change (old vs new key)."""
    reason = str(change.get("reason") or "contact_change")
    reason = reason if reason in CHANGE_REASONS else "contact_change"
    state = str(change.get("state") or "pending")
    if state == "accepted":
        badge = verification_badge("verified", detail="New key accepted; the pin was updated.", source="quarantine")
    elif state == "kept":
        badge = verification_badge("verified", detail="Old key kept; the new key was rejected.", source="quarantine")
    elif reason in ("key_mismatch", "split_view"):
        badge = verification_badge("failed", detail=CHANGE_REASONS[reason], source="quarantine")
    else:
        badge = verification_badge("unverified", detail=CHANGE_REASONS[reason], source="quarantine")
    return {
        "id": change.get("id"),
        "address": change.get("address"),
        "reason": reason,
        "reason_text": CHANGE_REASONS[reason],
        "state": state,
        "title": f"Key change for {change.get('address')}",
        "badge": badge,
        "old": dict(change.get("old") or _key_side("")),
        "new": dict(change.get("new") or _key_side("")),
        "kt_seq": change.get("kt_seq"),
        "detected_at": change.get("detected_at"),
        "decided_at": change.get("decided_at"),
        "action": change.get("action"),
        "actions": [
            {"id": action_id, "label": "Keep old key" if action_id == "keep" else "Accept new key", "description": text}
            for action_id, text in CHANGE_ACTIONS.items()
        ]
        if state == "pending"
        else [],
    }


class VerificationCenter:
    """Pinned sender keys plus the queue of staged key changes.

    Serializable with ``to_dict`` / ``from_dict`` so the inbox can persist it
    alongside threads. All decisions are explicit and recorded with a timestamp;
    nothing changes a pin implicitly.
    """

    def __init__(
        self,
        pins: dict[str, dict[str, Any]] | None = None,
        changes: list[dict[str, Any]] | None = None,
    ) -> None:
        self.pins: dict[str, dict[str, Any]] = {
            str(address): dict(pin) for address, pin in (pins or {}).items()
        }
        self.changes: list[dict[str, Any]] = [dict(change) for change in (changes or [])]

    # -- pinning ------------------------------------------------------------
    def pin(self, address: str, fingerprint: str, key: str = "", label: str = "", now: int | None = None) -> dict[str, Any]:
        """Pin a sender key, replacing any previous pin."""
        address = str(address or "").strip()
        fingerprint = normalize_fingerprint(fingerprint)
        if not address:
            raise ValueError("pin requires a non-empty address")
        if not fingerprint:
            raise ValueError("pin requires a non-empty fingerprint")
        pin = {
            "address": address,
            "fingerprint": fingerprint,
            "key": str(key or ""),
            "label": str(label or ""),
            "pinned_at": int(time.time()) if now is None else int(now),
        }
        self.pins[address] = pin
        return dict(pin)

    # -- observing new keys -------------------------------------------------
    def observe(
        self,
        address: str,
        fingerprint: str,
        key: str = "",
        *,
        reason: str = "contact_change",
        kt_seq: int | None = None,
        label: str = "",
        now: int | None = None,
    ) -> dict[str, Any] | None:
        """Compare a presented key with the pin; stage a change when they differ.

        Returns the pending change (existing or new) on a mismatch and None when
        the key is new-and-pinned or matches the pin. A revoked/unknown reason
        degrades to ``contact_change``.
        """
        address = str(address or "").strip()
        fingerprint = normalize_fingerprint(fingerprint)
        if not address:
            raise ValueError("observe requires a non-empty address")
        if not fingerprint:
            raise ValueError("observe requires a non-empty fingerprint")
        if reason not in CHANGE_REASONS:
            reason = "contact_change"
        ts = int(time.time()) if now is None else int(now)
        pin = self.pins.get(address)
        if pin is None:
            self.pin(address, fingerprint, key, label, now=ts)
            return None
        if pin.get("fingerprint") == fingerprint:
            return None
        for change in self.changes:
            if (
                change.get("address") == address
                and change.get("state") == "pending"
                and (change.get("new") or {}).get("fingerprint") == fingerprint
            ):
                return quarantine_view(change)
        change = {
            "id": f"kc-{len(self.changes) + 1:03d}",
            "address": address,
            "reason": reason,
            "old": _key_side(pin.get("fingerprint", ""), pin.get("key", ""), pin.get("label", "")),
            "new": _key_side(fingerprint, key, label),
            "kt_seq": kt_seq,
            "detected_at": ts,
            "decided_at": None,
            "state": "pending",
            "action": None,
        }
        self.changes.append(change)
        return quarantine_view(change)

    # -- reviewing ----------------------------------------------------------
    def pending(self, address: str | None = None) -> list[dict[str, Any]]:
        return [
            quarantine_view(change)
            for change in self.changes
            if change.get("state") == "pending"
            and (address is None or change.get("address") == address)
        ]

    def decide(self, address: str, action: str, now: int | None = None) -> dict[str, Any]:
        """Resolve the latest pending change for an address; raises ValueError.

        ``keep`` leaves the pin untouched, ``accept`` moves it to the new key.
        The decision and timestamp are recorded on the change.
        """
        if action not in CHANGE_ACTIONS:
            raise ValueError(f"unknown verification action: {action!r}")
        pending = [c for c in self.changes if c.get("address") == address and c.get("state") == "pending"]
        if not pending:
            raise KeyError(f"no pending key change for {address}")
        change = pending[-1]
        if action == "accept":
            self.pins[address] = {
                "address": address,
                "fingerprint": change["new"]["fingerprint"],
                "key": change["new"].get("key", ""),
                "label": change["new"].get("label", ""),
                "pinned_at": int(time.time()) if now is None else int(now),
            }
        change["state"] = "accepted" if action == "accept" else "kept"
        change["action"] = action
        change["decided_at"] = int(time.time()) if now is None else int(now)
        return quarantine_view(change)

    # -- display ------------------------------------------------------------
    def view_for(
        self,
        address: str,
        *,
        stale_after_seconds: int | None = None,
        now: int | None = None,
    ) -> dict[str, Any]:
        """Badge + pending split view for a sender, for the thread JSON."""
        now_ts = int(time.time()) if now is None else int(now)
        pending = self.pending(address)
        pin = self.pins.get(address)
        if pending:
            change = pending[-1]
            return {
                "address": address,
                "badge": change["badge"],
                "pin": dict(pin) if pin else None,
                "pending": change,
            }
        if pin is None:
            badge = verification_badge("unverified", detail="No pinned key for this sender yet.", source="contact")
        elif stale_after_seconds is not None and now_ts - int(pin.get("pinned_at", now_ts)) > int(stale_after_seconds):
            badge = verification_badge("stale", detail="The pinned key has not been re-checked recently.", source="contact")
        else:
            badge = verification_badge("verified", detail="The presented key matches the pinned key.", source="contact")
        return {"address": address, "badge": badge, "pin": dict(pin) if pin else None, "pending": None}

    # -- persistence --------------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        return {"pins": {address: dict(pin) for address, pin in self.pins.items()}, "changes": [dict(c) for c in self.changes]}

    @classmethod
    def from_dict(cls, data: Any) -> "VerificationCenter":
        if not isinstance(data, dict):
            return cls()
        pins = data.get("pins")
        changes = data.get("changes")
        return cls(
            pins if isinstance(pins, dict) else None,
            changes if isinstance(changes, list) else None,
        )
