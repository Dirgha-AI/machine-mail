"""Inbox store: threads, gate rules for actions, and stats.

The gate is the point of the product: approving a typed intent is only
possible for a verified machine whose capability covers the command and whose
message is not quarantined. Untrusted prose can never unlock an action.
"""
from __future__ import annotations

import threading
from typing import Any

from .demo import ORG, QUARANTINED, VERIFIED_MACHINE, build_demo_threads
from .triage import QUARANTINED as TRIAGE_QUARANTINED
from .triage import postage_is_locked, triage_message

ALLOWED_ACTIONS = {"approve", "reject", "refund", "slash"}


class InboxStore:
    def __init__(self, org: str = ORG, threads: list[dict] | None = None) -> None:
        self._lock = threading.Lock()
        self.org = org
        self.threads: list[dict] = threads if threads is not None else build_demo_threads()
        self.events: list[dict[str, Any]] = []

    # ---- reads -----------------------------------------------------------
    def state(self) -> dict[str, Any]:
        with self._lock:
            return {
                "org": self.org,
                "stats": self._stats(),
                "threads": [self._thread_summary(t) for t in self.threads],
            }

    def thread(self, thread_id: str) -> dict[str, Any] | None:
        with self._lock:
            for t in self.threads:
                if t["id"] == thread_id:
                    out = dict(t)
                    out["messages"] = [dict(m) for m in t["messages"]]
                    out["triage"] = triage_message(t["messages"][-1]).to_dict()
                    return out
            return None

    def _stats(self) -> dict[str, Any]:
        total = len(self.threads)
        verified = sum(1 for t in self.threads if t.get("trust") == VERIFIED_MACHINE)
        quarantined = sum(1 for t in self.threads if t.get("trust") == QUARANTINED)
        refunded = 0
        slashed = 0
        for t in self.threads:
            for m in t["messages"]:
                p = m.get("postage") or {}
                if p.get("state") == "ACCEPTED_REFUNDED":
                    refunded += int(p.get("amount_sats", 0))
                elif p.get("state") == "FORFEITED_SLASHED":
                    slashed += int(p.get("amount_sats", 0))
        scores = [int(t.get("trust_score", 0)) for t in self.threads]
        return {
            "threads": total,
            "verified": verified,
            "quarantined": quarantined,
            "sats_refunded": refunded,
            "sats_slashed": slashed,
            "avg_trust_score": round(sum(scores) / total, 1) if total else 0,
            "events": len(self.events),
        }

    def _thread_summary(self, t: dict[str, Any]) -> dict[str, Any]:
        last = t["messages"][-1] if t.get("messages") else {}
        tri = triage_message(last).to_dict()
        return {
            "id": t["id"],
            "subject": t["subject"],
            "from": t["from"],
            "from_did": t.get("from_did", ""),
            "trust": t.get("trust"),
            "trust_score": t.get("trust_score", 0),
            "created_at": t.get("created_at"),
            "intent": last.get("intent", ""),
            "classification": tri["classification"],
            "suggested_action": tri["suggested_action"],
            "quarantined": tri["quarantined"],
            "postage": last.get("postage"),
        }

    # ---- actions (the gate) ---------------------------------------------
    def apply_action(self, thread_id: str, action: str) -> tuple[int, dict[str, Any]]:
        if action not in ALLOWED_ACTIONS:
            return 400, {"error": f"unknown action: {action}"}
        with self._lock:
            thread = next((t for t in self.threads if t["id"] == thread_id), None)
            if thread is None:
                return 404, {"error": "thread not found"}
            message = thread["messages"][-1]
            tri = triage_message(message)
            postage = message.get("postage")

            if action == "approve":
                if tri.quarantined or thread.get("trust") != VERIFIED_MACHINE:
                    return 403, {
                        "error": "gate: typed intent cannot be approved",
                        "reason": tri.rationale,
                        "flags": tri.flags,
                    }
                command = (message.get("typed_intent") or {}).get("command", "")
                capability = message.get("capability", "")
                if capability and command != capability:
                    return 403, {"error": "gate: capability does not cover the command"}
                thread["status"] = "APPROVED"
                if postage_is_locked(postage):
                    postage["state"] = "ACCEPTED_REFUNDED"
                self._event(thread_id, "approve", "typed intent approved")
                return 200, {"ok": True, "status": "APPROVED", "thread": self._thread_summary(thread)}

            if action == "reject":
                thread["status"] = "REJECTED"
                if postage_is_locked(postage):
                    postage["state"] = "ACCEPTED_REFUNDED"
                self._event(thread_id, "reject", "message rejected; postage refunded if bonded")
                return 200, {"ok": True, "status": "REJECTED", "thread": self._thread_summary(thread)}

            if action == "slash":
                if postage and postage.get("state") == "LOCKED":
                    postage["state"] = "FORFEITED_SLASHED"
                thread["status"] = "SLASHED"
                self._event(thread_id, "slash", "postage bond forfeited to the treasury")
                return 200, {"ok": True, "status": "SLASHED", "thread": self._thread_summary(thread)}

            # refund: return a locked bond without a verdict on the content
            if postage and postage.get("state") == "LOCKED":
                postage["state"] = "ACCEPTED_REFUNDED"
            self._event(thread_id, "refund", "postage bond refunded")
            return 200, {"ok": True, "status": thread.get("status", "OPEN"), "thread": self._thread_summary(thread)}

    def _event(self, thread_id: str, action: str, detail: str) -> None:
        self.events.append({"thread_id": thread_id, "action": action, "detail": detail})

    def reset(self) -> None:
        with self._lock:
            self.threads = build_demo_threads()
            self.events.clear()
