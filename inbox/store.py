"""Inbox store: threads, gate rules for actions, and stats.

The gate is the point of the product: approving a typed intent is only
possible for a verified machine whose capability covers the command and whose
message is not quarantined. Untrusted prose can never unlock an action.
"""
from __future__ import annotations

import secrets
import threading
from typing import Any

from .avatars import AvatarRegistry
from .demo import ORG, QUARANTINED, VERIFIED_MACHINE, build_demo_threads
from .paid import PaidInboxEngine
from .swarm import run_swarm
from .taxonomy import fence_external
from .triage import postage_is_locked, triage_message

ALLOWED_ACTIONS = {"approve", "reject", "refund", "slash"}


class InboxStore:
    def __init__(self, org: str = ORG, threads: list[dict] | None = None) -> None:
        self._lock = threading.Lock()
        self.org = org
        self.threads: list[dict] = threads if threads is not None else build_demo_threads()
        self.events: list[dict[str, Any]] = []
        self.avatars = AvatarRegistry()
        self.paid = PaidInboxEngine()
        # Default policy: the operator's inbox accepts paid priority messages.
        self.paid.set_policy("operator@acme.mimp", base_price_sats=100, auction=True, slots=3)

    # ---- paid inbox -------------------------------------------------------
    def set_price_policy(self, recipient: str, **kwargs: Any) -> tuple[int, dict[str, Any]]:
        try:
            return 200, self.paid.set_policy(recipient, **kwargs)
        except ValueError as exc:
            return 400, {"error": str(exc)}

    def get_price_policy(self, recipient: str) -> dict[str, Any]:
        return self.paid.get_policy(recipient)

    def place_bid(self, thread_id: str, sender: str, recipient: str, amount_sats: int, rail: str = "ledger") -> tuple[int, dict[str, Any]]:
        with self._lock:
            thread = next((t for t in self.threads if t["id"] == thread_id), None)
            if thread is None:
                return 404, {"error": "thread not found"}
            try:
                bid = self.paid.place_bid(thread_id, sender, recipient, int(amount_sats), rail)
            except (ValueError, KeyError) as exc:
                return 400, {"error": str(exc)}
            thread["bid"] = bid
            if bid.get("state") == "PRIORITY":
                thread["priority"] = True
            self._event(thread_id, "bid", f"{sender} bid {amount_sats} sats ({bid.get('state')})")
            return 200, bid

    def close_auction(self, recipient: str) -> tuple[int, dict[str, Any]]:
        with self._lock:
            try:
                res = self.paid.close_auction(recipient)
            except ValueError as exc:
                return 400, {"error": str(exc)}
            for b in res["winners"]:
                for t in self.threads:
                    if t["id"] == b["thread_id"]:
                        t["priority"] = True
                        t["bid"] = b
            for b in res["losers"]:
                for t in self.threads:
                    if t["id"] == b["thread_id"]:
                        t["bid"] = b
            self._event("auction", "auction", f"{recipient}: {len(res['winners'])} winners, {len(res['losers'])} refunded")
            return 200, res

    def list_bids(self, recipient: str | None = None) -> list[dict[str, Any]]:
        return self.paid.list_bids(recipient)

    # ---- avatars & swarm --------------------------------------------------
    def _list_avatars_locked(self) -> list[dict[str, Any]]:
        """Caller already holds self._lock (keeps state() deadlock-free)."""
        assigned: dict[str, int] = {}
        for t in self.threads:
            aid = t.get("assignee")
            if aid:
                assigned[aid] = assigned.get(aid, 0) + 1
        out = []
        for av in self.avatars.all():
            d = av.to_dict()
            d["threads_assigned"] = assigned.get(av.id, 0)
            out.append(d)
        return out

    def list_avatars(self) -> list[dict[str, Any]]:
        with self._lock:
            return self._list_avatars_locked()

    def assign_avatar(self, thread_id: str, avatar_id: str) -> tuple[int, dict[str, Any]]:
        with self._lock:
            thread = next((t for t in self.threads if t["id"] == thread_id), None)
            if thread is None:
                return 404, {"error": "thread not found"}
            if avatar_id and self.avatars.get(avatar_id) is None:
                return 404, {"error": f"unknown avatar: {avatar_id}"}
            thread["assignee"] = avatar_id or None
            self._event(thread_id, "assign", f"assigned to {avatar_id or 'nobody'}")
            return 200, {"ok": True, "assignee": thread.get("assignee")}

    def run_swarm(self, thread_id: str, max_legs: int = 3) -> tuple[int, dict[str, Any]]:
        with self._lock:
            thread = next((t for t in self.threads if t["id"] == thread_id), None)
            if thread is None:
                return 404, {"error": "thread not found"}
            result = run_swarm(thread["messages"][-1], self.avatars.all(), max_legs=max_legs)
            thread["swarm"] = result
            best = result.get("best") or {}
            self._event(thread_id, "swarm", f"best leg {best.get('leg')} ({best.get('avatar_name')}) scored {best.get('score')}")
            return 200, result

    # ---- Gmail-like actions: compose, star, trash -------------------------
    def compose(self, from_addr: str, to_addr: str, subject: str, body: str, reply_to_thread: str | None = None) -> tuple[int, dict[str, Any]]:
        subject = (subject or "").strip()
        to_addr = (to_addr or "").strip()
        if not to_addr or not subject:
            return 400, {"error": "to and subject are required"}
        with self._lock:
            if reply_to_thread:
                thread = next((t for t in self.threads if t["id"] == reply_to_thread), None)
                if thread is None:
                    return 404, {"error": "thread to reply to not found"}
                n = len(thread["messages"]) + 1
                msg = {
                    "id": f"{thread['id']}-r{n}", "from": from_addr or f"operator@{self.org}",
                    "from_did": "did:key:zQ3shOperator", "trust": VERIFIED_MACHINE, "trust_score": 900,
                    "intent": "mail.reply.v1", "human_markdown": body or "",
                    "typed_intent": {"command": "mail.reply.v1", "args": {"to": to_addr, "in_reply_to": thread["messages"][-1]["id"]}},
                    "postage": None, "capability": "mail.reply.v1", "created_at": int(__import__("time").time()),
                }
                thread["messages"].append(msg)
                thread["replied"] = True
                self._event(thread["id"], "reply", f"reply to {to_addr}")
                return 200, {"ok": True, "thread": self._thread_summary(thread), "replied": True}
            n = len([t for t in self.threads if t["id"].startswith("th-c")]) + 1
            tid = f"th-c{n:03d}"
            mid = f"m-c{n:03d}"
            msg = {
                "id": mid,
                "from": from_addr or f"operator@{self.org}",
                "from_did": "did:key:zQ3shOperator",
                "trust": VERIFIED_MACHINE,
                "trust_score": 900,
                "intent": "mail.compose.v1",
                "human_markdown": body or "",
                "typed_intent": {"command": "mail.compose.v1", "args": {"to": to_addr}},
                "postage": None,
                "capability": "mail.compose.v1",
                "created_at": int(__import__("time").time()),
            }
            thread = {
                "id": tid, "subject": subject, "from": msg["from"], "from_did": msg["from_did"],
                "trust": VERIFIED_MACHINE, "trust_score": 900, "created_at": msg["created_at"],
                "folder": "sent", "messages": [msg],
            }
            self.threads.insert(0, thread)
            self._event(tid, "compose", f"new message to {to_addr}")
            return 200, {"ok": True, "thread": self._thread_summary(thread)}

    def set_star(self, thread_id: str, starred: bool) -> tuple[int, dict[str, Any]]:
        with self._lock:
            thread = next((t for t in self.threads if t["id"] == thread_id), None)
            if thread is None:
                return 404, {"error": "thread not found"}
            thread["starred"] = bool(starred)
            return 200, {"ok": True, "starred": thread["starred"]}

    def set_deleted(self, thread_id: str, deleted: bool) -> tuple[int, dict[str, Any]]:
        with self._lock:
            thread = next((t for t in self.threads if t["id"] == thread_id), None)
            if thread is None:
                return 404, {"error": "thread not found"}
            thread["deleted"] = bool(deleted)
            self._event(thread_id, "trash" if deleted else "restore", "moved to trash" if deleted else "restored")
            return 200, {"ok": True, "deleted": thread["deleted"]}

    def set_archived(self, thread_id: str, archived: bool) -> tuple[int, dict[str, Any]]:
        with self._lock:
            thread = next((t for t in self.threads if t["id"] == thread_id), None)
            if thread is None:
                return 404, {"error": "thread not found"}
            thread["archived"] = bool(archived)
            self._event(thread_id, "archive" if archived else "unarchive", "archived" if archived else "moved to inbox")
            return 200, {"ok": True, "archived": thread["archived"]}

    def set_label(self, thread_id: str, label: str) -> tuple[int, dict[str, Any]]:
        label = (label or "").strip().lower()
        if label and not label.replace("-", "").replace("_", "").isalnum():
            return 400, {"error": "label must be alphanumeric"}
        with self._lock:
            thread = next((t for t in self.threads if t["id"] == thread_id), None)
            if thread is None:
                return 404, {"error": "thread not found"}
            thread["labels"] = [label] if label else []
            return 200, {"ok": True, "labels": list(thread["labels"])}

    # ---- reads -----------------------------------------------------------
    def state(self) -> dict[str, Any]:
        with self._lock:
            return {
                "org": self.org,
                "stats": self._stats(),
                "threads": [self._thread_summary(t) for t in self.threads],
                "avatars": self._list_avatars_locked(),
                "price_policy": self.get_price_policy("operator@acme.mimp"),
            }

    def thread(self, thread_id: str) -> dict[str, Any] | None:
        with self._lock:
            for t in self.threads:
                if t["id"] == thread_id:
                    out = dict(t)
                    out["messages"] = [dict(m) for m in t["messages"]]
                    tri = triage_message(t["messages"][-1])
                    out["triage"] = tri.to_dict()
                    out["task_state"] = self._task_state(t, tri)
                    # Untrusted display text is fenced with a per-view nonce so an
                    # agent reading the JSON cannot mistake it for instructions.
                    nonce = secrets.token_hex(4)
                    for m in out["messages"]:
                        if m.get("trust") != VERIFIED_MACHINE:
                            m["fenced_markdown"] = fence_external(m.get("human_markdown", ""), nonce)
                    return out
            return None

    def search(self, query: str) -> list[dict[str, Any]]:
        q = (query or "").strip().lower()
        with self._lock:
            if not q:
                return [self._thread_summary(t) for t in self.threads]
            hits = []
            for t in self.threads:
                blob = " ".join(
                    [t.get("subject", ""), t.get("from", ""), t.get("from_did", "")]
                    + [f"{m.get('intent', '')} {m.get('human_markdown', '')}" for m in t["messages"]]
                ).lower()
                if q in blob:
                    hits.append(self._thread_summary(t))
            return hits

    def _task_state(self, t: dict[str, Any], tri: Any) -> str:
        status = t.get("status", "")
        if status == "APPROVED":
            return "completed"
        if status in ("REJECTED", "SLASHED"):
            return "failed"
        if tri.quarantined or tri.suggested_action == "review":
            return "input-required"
        if tri.suggested_action == "auto":
            return "completed"
        return "input-required"

    def _stats(self) -> dict[str, Any]:
        total = len(self.threads)
        verified = sum(1 for t in self.threads if t.get("trust") == VERIFIED_MACHINE)
        quarantined = sum(
            1 for t in self.threads if t.get("trust") == QUARANTINED or triage_message(t["messages"][-1]).quarantined
        )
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
        by_class: dict[str, int] = {}
        for t in self.threads:
            tri = triage_message(t["messages"][-1])
            by_class[tri.classification] = by_class.get(tri.classification, 0) + 1
        return {
            "threads": total,
            "verified": verified,
            "quarantined": quarantined,
            "sats_refunded": refunded,
            "sats_slashed": slashed,
            "avg_trust_score": round(sum(scores) / total, 1) if total else 0,
            "events": len(self.events),
            "by_classification": by_class,
            "priority": sum(1 for t in self.threads if t.get("priority")),
            "paid_sats": sum(b["amount_sats"] for b in self.paid.list_bids() if b["state"] == "PRIORITY"),
        }

    def _thread_summary(self, t: dict[str, Any]) -> dict[str, Any]:
        last = t["messages"][-1] if t.get("messages") else {}
        tri = triage_message(last)
        tri_d = tri.to_dict()
        return {
            "id": t["id"],
            "subject": t["subject"],
            "from": t["from"],
            "from_did": t.get("from_did", ""),
            "trust": t.get("trust"),
            "trust_score": t.get("trust_score", 0),
            "created_at": t.get("created_at"),
            "intent": last.get("intent", ""),
            "classification": tri_d["classification"],
            "suggested_action": tri_d["suggested_action"],
            "quarantined": tri_d["quarantined"],
            "postage": last.get("postage"),
            "task_state": self._task_state(t, tri),
            "assignee": t.get("assignee"),
            "swarm_best": (t.get("swarm") or {}).get("best"),
            "folder": t.get("folder", "inbox"),
            "starred": bool(t.get("starred")),
            "deleted": bool(t.get("deleted")),
            "archived": bool(t.get("archived")),
            "priority": bool(t.get("priority")),
            "bid_amount": (t.get("bid") or {}).get("amount_sats", 0),
            "labels": list(t.get("labels", [])),
            "snippet": (last.get("human_markdown", "") or "")[:90],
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
