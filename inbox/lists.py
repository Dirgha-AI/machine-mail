"""Allow and block lists for the send, receive and reply directions.

Six list types: direction (``send``, ``receive``, ``reply``) x type
(``allow``, ``block``). Each entry is a full address or a domain. Lists are
scoped to the organization or one inbox; the narrower scope wins: when an
inbox-level list decides a message (a block match, an allow match, or an
allow list that does not match), the organization lists are not consulted.

Reply lists apply only to inbound mail that is a reply to an earlier outbound
message; non-replies use the receive lists only. The two branches are
separate, so an empty reply list allows every reply.

Semantics:

* A **block** match blocks the message.
* An **allow** list takes effect as soon as it has an entry: any address that
  does not match an allow entry is blocked for that direction.
* Inbound mail that is blocked is still stored, labelled ``blocked``, and
  fires ``message.received.blocked`` instead of ``message.received``.
* Outbound mail to a blocked recipient is refused before send with
  ``403 message_rejected``.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Any

from .errors import ApiError

DIRECTIONS = ("send", "receive", "reply")
TYPES = ("allow", "block")

_ADDRESS_ENTRY_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9._+-]{0,62}[a-z0-9])?@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_DOMAIN_ENTRY_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")


def _now(now: int | float | None = None) -> int:
    return int(time.time() if now is None else now)


def normalise_entry(entry: Any) -> str:
    """Validate and normalise one list entry (an address or a domain)."""
    if not isinstance(entry, str):
        raise ApiError("invalid_parameter", "entry must be an address or a domain.")
    text = entry.strip().lower()
    if not text or len(text) > 254:
        raise ApiError("invalid_parameter", f"entry is not valid: {entry!r}.")
    if "@" in text:
        if not _ADDRESS_ENTRY_RE.match(text):
            raise ApiError("invalid_parameter", f"entry is not a valid address: {entry!r}.")
        return text
    if not _DOMAIN_ENTRY_RE.match(text):
        raise ApiError("invalid_parameter", f"entry is not a valid domain: {entry!r}.")
    return text


def entry_matches(entry: str, address: str) -> bool:
    """True when ``address`` matches a list entry (exact address or domain)."""
    addr = str(address or "").strip().lower()
    if not addr:
        return False
    if "@" in entry:
        return addr == entry
    domain = addr.rsplit("@", 1)[-1]
    return domain == entry or domain.endswith("." + entry)


@dataclass
class ListEntry:
    direction: str
    type: str
    entry: str
    reason: str = ""
    scope: str = "org"
    inbox_id: str | None = None
    created_at: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "direction": self.direction,
            "type": self.type,
            "entry": self.entry,
            "reason": self.reason,
            "scope": self.scope,
            "inbox_id": self.inbox_id,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ListEntry":
        return cls(
            direction=str(data.get("direction") or ""),
            type=str(data.get("type") or ""),
            entry=str(data.get("entry") or ""),
            reason=str(data.get("reason") or ""),
            scope=str(data.get("scope") or "org"),
            inbox_id=data.get("inbox_id") if isinstance(data.get("inbox_id"), str) else None,
            created_at=int(data.get("created_at") or 0),
        )


class ListStore:
    """Organization and inbox allow/block lists (snapshot-backed)."""

    def __init__(self) -> None:
        self.entries: list[ListEntry] = []

    def to_dict(self) -> dict[str, Any]:
        return {"entries": [e.to_dict() for e in self.entries]}

    @classmethod
    def from_dict(cls, data: Any) -> "ListStore":
        store = cls()
        if isinstance(data, dict):
            for item in data.get("entries") or []:
                if isinstance(item, dict) and item.get("direction") in DIRECTIONS and item.get("type") in TYPES:
                    store.entries.append(ListEntry.from_dict(item))
        return store

    # ---- CRUD -------------------------------------------------------------
    def add(
        self,
        direction: str,
        type: str,
        entry: Any,
        *,
        reason: str = "",
        scope: str = "org",
        inbox_id: str | None = None,
        now: int | None = None,
    ) -> ListEntry:
        if direction not in DIRECTIONS:
            raise ApiError("invalid_parameter", f"direction must be one of {', '.join(DIRECTIONS)}.")
        if type not in TYPES:
            raise ApiError("invalid_parameter", f"type must be one of {', '.join(TYPES)}.")
        if scope not in ("org", "inbox"):
            raise ApiError("invalid_parameter", "scope must be org or inbox.")
        if scope == "inbox" and not inbox_id:
            raise ApiError("missing_parameter", "inbox_id is required for an inbox-scoped list.")
        if scope == "org":
            inbox_id = None
        normalised = normalise_entry(entry)
        if not isinstance(reason, str) or len(reason) > 500:
            raise ApiError("invalid_parameter", "reason must be a string of at most 500 characters.")
        for existing in self.entries:
            if (
                existing.direction == direction
                and existing.type == type
                and existing.entry == normalised
                and existing.scope == scope
                and existing.inbox_id == inbox_id
            ):
                raise ApiError("conflict", f"{normalised!r} is already on the {direction} {type} list.")
        rec = ListEntry(
            direction=direction,
            type=type,
            entry=normalised,
            reason=reason,
            scope=scope,
            inbox_id=inbox_id,
            created_at=_now(now),
        )
        self.entries.append(rec)
        return rec

    def get(self, direction: str, type: str, entry: str, *, scope: str = "org", inbox_id: str | None = None) -> ListEntry:
        normalised = normalise_entry(entry)
        for existing in self.entries:
            if (
                existing.direction == direction
                and existing.type == type
                and existing.entry == normalised
                and existing.scope == scope
                and existing.inbox_id == (inbox_id if scope == "inbox" else None)
            ):
                return existing
        raise ApiError("not_found", f"{normalised!r} is not on the {direction} {type} list.")

    def remove(self, direction: str, type: str, entry: str, *, scope: str = "org", inbox_id: str | None = None) -> ListEntry:
        rec = self.get(direction, type, entry, scope=scope, inbox_id=inbox_id)
        self.entries.remove(rec)
        return rec

    def list(self, direction: str, type: str, *, scope: str = "org", inbox_id: str | None = None) -> list[ListEntry]:
        if direction not in DIRECTIONS:
            raise ApiError("invalid_parameter", f"direction must be one of {', '.join(DIRECTIONS)}.")
        if type not in TYPES:
            raise ApiError("invalid_parameter", f"type must be one of {', '.join(TYPES)}.")
        return [
            e
            for e in self.entries
            if e.direction == direction
            and e.type == type
            and e.scope == scope
            and (e.inbox_id == inbox_id if scope == "inbox" else True)
        ]

    # ---- evaluation -------------------------------------------------------
    def _eval_scope(self, direction: str, address: str, *, scope: str, inbox_id: str | None) -> tuple[str | None, str]:
        """Decision from one scope: ('block'|'allow'|None, reason)."""
        scoped = [
            e
            for e in self.entries
            if e.direction == direction
            and e.scope == scope
            and (e.inbox_id == inbox_id if scope == "inbox" else True)
        ]
        for e in scoped:
            if e.type == "block" and entry_matches(e.entry, address):
                return "block", e.reason or f"blocked by {e.entry}"
        allow = [e for e in scoped if e.type == "allow"]
        if allow:
            for e in allow:
                if entry_matches(e.entry, address):
                    return "allow", ""
            return "block", f"not in allow list ({allow[0].entry})"
        return None, ""

    def evaluate_inbound(self, sender: str, *, is_reply: bool, inbox_id: str | None = None) -> tuple[str, str]:
        """Evaluate receive or reply lists for one inbound sender.

        Returns ``(decision, reason)`` where decision is ``"allow"``,
        ``"block"`` or ``"none"`` (no list decided).
        """
        direction = "reply" if is_reply else "receive"
        if inbox_id:
            decision, reason = self._eval_scope(direction, sender, scope="inbox", inbox_id=inbox_id)
            if decision is not None:
                return decision, reason
        decision, reason = self._eval_scope(direction, sender, scope="org", inbox_id=None)
        if decision is not None:
            return decision, reason
        return "none", ""

    def evaluate_outbound(self, recipients: list[str], *, inbox_id: str | None = None) -> tuple[str, str, str]:
        """Evaluate send lists for every recipient.

        Returns ``(decision, recipient, reason)``; the first blocked recipient
        decides. ``decision`` is ``"block"`` or ``"allow"``.
        """
        for recipient in recipients:
            if inbox_id:
                decision, reason = self._eval_scope("send", recipient, scope="inbox", inbox_id=inbox_id)
                if decision == "block":
                    return "block", recipient, reason
                if decision == "allow":
                    continue
            decision, reason = self._eval_scope("send", recipient, scope="org", inbox_id=None)
            if decision == "block":
                return "block", recipient, reason
        return "allow", "", ""
