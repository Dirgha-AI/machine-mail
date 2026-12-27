"""Inbox store: threads, gate rules for actions, and stats.

The gate is the point of the product: approving a typed intent is only
possible for a verified machine whose capability covers the command and whose
message is not quarantined. Untrusted prose can never unlock an action.
"""
from __future__ import annotations

import os
import queue
import secrets
import sqlite3
import threading
from email.utils import getaddresses
from typing import Any

from . import notify as webhook
from .attachments import AttachmentStore
from .avatars import AvatarRegistry
from .demo import ORG, QUARANTINED, VERIFIED_MACHINE, build_demo_threads
from .drafts import DraftStore, IdempotencyStore, ScheduledStore, start_scheduler
from .fts import FtsIndex, clamp_limit, fts5_available, scan_search
from .errors import ApiError
from .guard import MAX_HOLDS, GuardDecision, GuardStore
from .inboxes import InboxRegistry
from .lists import ListStore
from .migrations import SCHEMA_VERSION, migrate_snapshot
from .paid import AbundanceRail, Bid, LocalLedgerRail, PaidInboxEngine, default_rails
from .persistence import SqlitePersistence
from .security import SecurityStore, SecurityVerdict, evaluate_security
from .spam import auth_is_unauthenticated, scan_message
from .swarm import run_swarm
from .taxonomy import fence_external
from .triage import postage_is_locked, triage_message
from .verification import VerificationCenter
from .webhooks import RESTRICTED_LABEL_PERMISSIONS, WebhookStore, event_permissions, public_labels

ALLOWED_ACTIONS = {"approve", "reject", "refund", "slash"}

#: Top-level snapshot keys this build writes and restores. Any other key found
#: in a snapshot is carried through unchanged (see ``_extra_snapshot``).
_KNOWN_SNAPSHOT_KEYS = frozenset(
    {
        "schema_version", "schema_history", "org", "threads", "events", "outbox",
        "next_uid", "paid", "avatars", "verification", "inboxes", "lists", "security",
        "webhooks", "drafts", "scheduled", "idempotency", "guard",
    }
)


def thread_labels(thread: dict[str, Any]) -> list[str]:
    """Every label on a thread: explicit labels plus the trash flag."""
    out: list[str] = []
    for raw in list(thread.get("labels") or []) + ([thread.get("label")] if thread.get("label") else []):
        label = str(raw or "").strip().lower()
        if label and label not in out:
            out.append(label)
    if thread.get("deleted") and "trash" not in out:
        out.append("trash")
    return out


def message_labels(thread: dict[str, Any], message: dict[str, Any]) -> list[str]:
    """Every label on a message: its own labels when set, else the thread's."""
    if "labels" in message and isinstance(message.get("labels"), list):
        out: list[str] = []
        for raw in message["labels"]:
            label = str(raw or "").strip().lower()
            if label and label not in out:
                out.append(label)
        return out
    return thread_labels(thread)


def _message_timestamp(thread: dict[str, Any], message: dict[str, Any]) -> int:
    """UNIX timestamp used to number legacy messages (message, then thread)."""
    for raw in (message.get("created_at"), thread.get("created_at")):
        try:
            return int(raw)
        except (TypeError, ValueError):
            continue
    return 0


# ---------------------------------------------------------------------------
# Ownership: which mailbox identity does a thread belong to?
# ---------------------------------------------------------------------------
#
# This inbox is a single store shared by several device identities (one
# app-password identity per device/user, e.g. ``phone@dirgha.mail`` and
# ``laptop@dirgha.mail``). Historically every thread was visible to everyone;
# the helpers below give each thread an owner and each view a rule, so the IMAP
# gateway can scope its mailboxes to the authenticated identity.
#
# Ownership model
# ---------------
# * A thread is *addressed to* every address in its ``to`` field and in each
#   message's ``to`` field (a reply can add a recipient).
# * A thread is *sent by* every address in its ``from`` field and in each
#   message's ``from`` field.
# * A thread with no top-level ``to`` is a **legacy thread** (the demo seed
#   ``th-001``..``th-006`` and pre-ownership snapshots): it belongs to the
#   default owner, ``INBOX_OWNER`` from the environment when set, otherwise
#   ``laptop@{store.org}``. A reply's own ``to`` does not end its legacy status.
# * :func:`thread_owner` reports the mailbox a thread chiefly belongs to (first
#   recipient, else the default owner). :func:`thread_owned_by` answers the
#   visibility question used by the gateway: recipient, sender or legacy owner.

#: Environment variable overriding the owner of legacy (recipient-less) threads.
INBOX_OWNER_ENV = "INBOX_OWNER"


def address_keys(value: Any) -> list[str]:
    """Normalised addr-specs from a store field (``"A <a@b>, c@d"`` -> a@b, c@d).

    Store fields hold a single address in practice; headers may carry a list,
    which is why this parses instead of splitting on the last ``@``. Keys are
    lower-cased so comparisons are case-insensitive. Anything unparsable is
    kept, lower-cased, as its own key (a bare ``laptop`` is still a name).
    """
    text = str(value or "").strip()
    if not text:
        return []
    keys: list[str] = []
    for _display, addr in getaddresses([text]):
        key = (addr or "").strip().lower()
        if key and key not in keys:
            keys.append(key)
    if not keys:
        fallback = text.strip("<>").strip().lower()
        if fallback:
            keys.append(fallback)
    return keys


def address_key(value: Any) -> str:
    """Single normalised identity from a field (first parsed address)."""
    keys = address_keys(value)
    return keys[0] if keys else ""


def default_owner(org: str) -> str:
    """Mailbox identity that owns legacy threads with no recipient."""
    configured = (os.environ.get(INBOX_OWNER_ENV) or "").strip()
    return (configured or f"laptop@{org}").lower()


def thread_is_legacy(thread: dict[str, Any]) -> bool:
    """True when a thread has no *top-level* recipient (demo / pre-ownership mail).

    Replies carry their own ``to``; a message-level recipient must not turn a
    legacy thread into a normal one, or answering a demo thread would move it
    out of the owner's INBOX.
    """
    return not address_keys(thread.get("to"))


def thread_recipients(thread: dict[str, Any]) -> list[str]:
    """Every identity a thread was delivered to (thread ``to`` + message ``to``)."""
    out = address_keys(thread.get("to"))
    for message in thread.get("messages") or []:
        if not isinstance(message, dict):
            continue
        for key in address_keys(message.get("to")):
            if key not in out:
                out.append(key)
    return out


def thread_senders(thread: dict[str, Any]) -> list[str]:
    """Every identity that authored a message in the thread (``from`` fields)."""
    out = address_keys(thread.get("from"))
    for message in thread.get("messages") or []:
        if not isinstance(message, dict):
            continue
        for key in address_keys(message.get("from")):
            if key not in out:
                out.append(key)
    return out


def thread_owner(thread: dict[str, Any], store: Any = None) -> str:
    """Mailbox identity a thread chiefly belongs to.

    The first top-level recipient when the thread has one, else the default
    owner of legacy (recipient-less) threads. This is not a visibility decision
    on its own: a Sent copy addressed to an external recipient belongs to *its
    sender* for mailbox purposes, which is why :func:`thread_owned_by` also
    accepts senders.
    """
    if not thread_is_legacy(thread):
        return address_keys(thread.get("to"))[0]
    return default_owner(getattr(store, "org", ORG) if store is not None else ORG)


def thread_owned_by(thread: dict[str, Any], user: str | None, store: Any = None) -> bool:
    """True when ``user`` may see ``thread`` in a shared view (Trash/Archive/...).

    ``user`` is ``None`` for an unauthenticated/admin session, which owns
    everything (the historical behaviour). Otherwise a thread is visible to a
    user who is a recipient, an author, or — for a legacy thread with no
    top-level recipient — the default owner.
    """
    if not user:
        return True
    me = address_key(user)
    if not me:
        return True
    if me in thread_recipients(thread):
        return True
    if me in thread_senders(thread):
        return True
    return thread_is_legacy(thread) and me == thread_owner(thread, store)


#: Internal alias kept for call sites that mirror the gateway's private style.
_thread_owned_by = thread_owned_by


class InboxStore:
    def __init__(self, org: str = ORG, threads: list[dict] | None = None, db_path: str | None = None) -> None:
        self._lock = threading.Lock()
        self.org = org
        self._subscribers: list["queue.Queue[str]"] = []
        self.persistence = SqlitePersistence(db_path) if db_path else None
        self.attachments = AttachmentStore(self.persistence)
        self.threads: list[dict] = []
        self.events: list[dict[str, Any]] = []
        # Persisted outbound queue: one entry per message whose relay attempt
        # failed transiently (see inbox.outbound.flush_outbox). Empty unless a
        # relay is configured, so local-only inboxes carry no extra state.
        self.outbox: list[dict[str, Any]] = []
        # Durable per-message UID counter: never reused, monotonic for the life
        # of the store, shared by every mailbox view (IMAP UIDs are per-account
        # unique in this gateway, so a message keeps one UID wherever it is shown).
        self._next_uid = 0
        # Audit trail of schema migrations applied to this database (empty unless
        # an older snapshot was upgraded; see inbox.migrations).
        self._schema_history: list[dict[str, Any]] = []
        self.avatars = AvatarRegistry()
        self.verification = VerificationCenter()
        self.paid = PaidInboxEngine(default_rails())
        # Default policy: the operator's inbox accepts paid priority messages.
        self.paid.set_policy("laptop@dirgha.mail", base_price_sats=100, auction=True, slots=3)
        # Inbox resources, scoped API keys and settings for the v1 API. The
        # default owner is registered lazily so a fresh store is usable at once.
        self.inboxes = InboxRegistry(org, default_owner=default_owner(org))
        # Allow/block lists for the send, receive and reply directions.
        self.lists = ListStore()
        # Security verdicts (allow/monitor/hold), releases and security events.
        self.security = SecurityStore()
        # Webhook subscriptions, deliveries and the typed event log.
        self.webhooks = WebhookStore()
        # Drafts, scheduled sends and idempotency records for the v1 API.
        self.drafts = DraftStore()
        self.scheduled = ScheduledStore()
        self.idempotency = IdempotencyStore()
        # Outbound send guard: policies, budgets, loop detection and holds.
        self.guard = GuardStore()
        # Top-level snapshot keys this build does not know (a newer build's
        # state) are carried through a save instead of being dropped.
        self._extra_snapshot: dict[str, Any] = {}
        snapshot = self.persistence.load_snapshot() if self.persistence else None
        # Snapshots written by an older build are migrated forward in memory
        # (and written back once, below) before any state is restored, so the
        # rest of this class only ever sees the current layout. A snapshot from a
        # *newer* build raises ValueError here rather than being half-read.
        migrated: list[dict[str, Any]] = []
        if snapshot:
            try:
                snapshot, migrated = migrate_snapshot(snapshot)
            except ValueError:
                # A snapshot from a newer build: refuse it cleanly instead of
                # half-reading it, and do not leave the database handle open.
                if self.persistence is not None:
                    self.persistence.close()
                raise
            self._restore(snapshot)
        else:
            self.threads = threads if threads is not None else build_demo_threads()
        # Legacy snapshots/fixtures carry no ``uid`` on their messages: assign
        # them in chronological order once, so UIDs are stable from here on.
        upgraded = self._assign_missing_uids()
        # Full-text index: a derived FTS5 table in the persistence DB (rebuilt
        # from the loaded threads whenever the corpus fingerprint differs).
        # In-memory stores and SQLite builds without FTS5 use scan_search().
        self._fts: FtsIndex | None = None
        if self.persistence is not None and fts5_available():
            try:
                self._fts = FtsIndex(self.persistence._conn, self.persistence._lock)
                self._fts.sync(self.threads)
            except sqlite3.Error:
                self._fts = None
        self.inboxes.ensure_default()
        reconciled = self._reconcile_inflight()
        if not snapshot or upgraded or migrated or reconciled:
            # A legacy snapshot upgraded to durable UIDs (or to the current
            # schema) is written back at once, so the migration happens once.
            self._persist()
        # Restored scheduled sends must run even when no new schedule is created
        # (started after reconciliation so recovered records are not re-sent).
        if any(rec.status == "scheduled" for rec in self.scheduled.items.values()):
            start_scheduler(self)

    # ---- persistence ------------------------------------------------------
    def _snapshot(self) -> dict[str, Any]:
        lr = self.paid.rails.get("ledger")
        ledger = {"balances": dict(lr.balances), "state": dict(lr._state), "held": dict(lr.held)} if isinstance(lr, LocalLedgerRail) else {}
        ab = self.paid.rails.get("abundance")
        abundance = ab.snapshot_state() if isinstance(ab, AbundanceRail) else {}
        return {
            # Schema of *this document* (see inbox.migrations). Bumped 1 -> 2 when
            # next_uid/outbox/events became guaranteed fields and 2 -> 3 when the
            # v1 API state (inboxes, API keys, settings) became a guaranteed field;
            # an older build refuses a newer value instead of mis-reading it.
            "schema_version": SCHEMA_VERSION,
            "schema_history": list(self._schema_history),
            "org": self.org,
            "threads": self.threads,
            "events": self.events,
            "outbox": self.outbox,
            # Highest-assigned UID + 1; restores the monotonic allocator across
            # restarts so trashed/deleted messages never hand their UID back.
            "next_uid": self._next_uid,
            "paid": {
                "policies": {k: v.to_dict() for k, v in self.paid.policies.items()},
                "bids": [b.to_dict() for b in self.paid.bids.values()],
                "ledger": ledger,
                "abundance": abundance,
                "withdrawals": list(self.paid.withdrawals),
            },
            "avatars": {
                "memory": {a.id: list(a.memory) for a in self.avatars.all()},
                "budgets": {a.id: {"budget_sats": a.budget_sats, "spent_sats": a.spent_sats} for a in self.avatars.all()},
            },
            "verification": self.verification.to_dict(),
            "inboxes": self.inboxes.to_dict(),
            "lists": self.lists.to_dict(),
            "security": self.security.to_dict(),
            "webhooks": self.webhooks.to_dict(),
            "drafts": self.drafts.to_dict(),
            "scheduled": self.scheduled.to_dict(),
            "idempotency": self.idempotency.to_dict(),
            "guard": self.guard.to_dict(),
            **{k: v for k, v in self._extra_snapshot.items() if k not in _KNOWN_SNAPSHOT_KEYS},
        }

    def _restore(self, snap: dict[str, Any]) -> None:
        history = snap.get("schema_history")
        self._schema_history = list(history) if isinstance(history, list) else []
        self.org = snap.get("org", self.org)
        self._extra_snapshot = {
            k: v for k, v in snap.items() if k not in _KNOWN_SNAPSHOT_KEYS
        }
        self.threads = snap.get("threads") or []
        self.events = snap.get("events") or []
        self.outbox = list(snap.get("outbox") or [])
        self._next_uid = int(snap.get("next_uid") or 0)
        paid = snap.get("paid") or {}
        self.paid = PaidInboxEngine(default_rails())
        for pol in (paid.get("policies") or {}).values():
            self.paid.set_policy(
                pol["recipient"], base_price_sats=pol["base_price_sats"], auction=pol["auction"], slots=pol["slots"],
                window_seconds=pol["window_seconds"], free_senders=pol.get("free_senders"), refund_on_reply=pol.get("refund_on_reply", True),
            )
        for b in paid.get("bids") or []:
            self.paid.bids[b["bid_id"]] = Bid(
                b["bid_id"], b["thread_id"], b["sender"], b["recipient"], b["amount_sats"], b["rail"], b["state"], b["created_at"]
            )
        lr = self.paid.rails.get("ledger")
        ledger = paid.get("ledger") or {}
        if isinstance(lr, LocalLedgerRail):
            lr.balances = dict(ledger.get("balances") or {})
            lr._state = dict(ledger.get("state") or {})
            lr.held = dict(ledger.get("held") or {})
        ab = self.paid.rails.get("abundance")
        if isinstance(ab, AbundanceRail):
            ab.restore_state(paid.get("abundance") or {})
        self.paid.withdrawals = list(paid.get("withdrawals") or [])
        av_snap = snap.get("avatars") or {}
        for aid, mem in (av_snap.get("memory") or {}).items():
            av = self.avatars.get(aid)
            if av is not None:
                av.memory = list(mem)
        for aid, b in (av_snap.get("budgets") or {}).items():
            av = self.avatars.get(aid)
            if av is not None:
                av.budget_sats = int(b.get("budget_sats", 0))
                av.spent_sats = int(b.get("spent_sats", 0))
        self.verification = VerificationCenter.from_dict(snap.get("verification"))
        self.inboxes = InboxRegistry.from_dict(
            self.org, snap.get("inboxes"), default_owner=default_owner(self.org)
        )
        self.lists = ListStore.from_dict(snap.get("lists"))
        self.security = SecurityStore.from_dict(snap.get("security"))
        self.webhooks = WebhookStore.from_dict(snap.get("webhooks"))
        self.drafts = DraftStore.from_dict(snap.get("drafts"))
        self.scheduled = ScheduledStore.from_dict(snap.get("scheduled"))
        self.idempotency = IdempotencyStore.from_dict(snap.get("idempotency"))
        self.guard = GuardStore.from_dict(snap.get("guard"))

    def _persist(self) -> None:
        if self.persistence is not None:
            self.persistence.save_snapshot(self._snapshot())
            self._sync_meta_schema_version()
        self._fts_sync()
        self._notify()

    def _sync_meta_schema_version(self) -> None:
        """Keep ``meta.schema_version`` level with the snapshot schema.

        ``inbox.persistence`` seeds that row from its own (legacy) constant, so a
        store writing schema-2 documents would otherwise leave the database's
        self-description stale - and ``scripts/backup_restore.py`` copies that
        row into every backup manifest. Cosmetic only: a failure never blocks a
        save, because the snapshot itself is the source of truth.
        """
        persistence = self.persistence
        if persistence is None:
            return
        try:
            with persistence._lock, persistence._conn:
                persistence._conn.execute(
                    "INSERT INTO meta(key, value) VALUES ('schema_version', ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (str(SCHEMA_VERSION),),
                )
        except sqlite3.Error:
            pass

    def _fts_sync(self) -> None:
        """Keep the derived FTS5 index in step with the thread list."""
        if self._fts is None:
            return
        try:
            self._fts.sync(self.threads)
        except sqlite3.Error:
            # The snapshot is the source of truth; a failed index refresh heals
            # on the next mutation or on reopen (fingerprint mismatch).
            pass

    # ---- durable per-message UIDs -----------------------------------------
    def _assign_missing_uids(self) -> bool:
        """Give every message a stable positive ``uid``; return True if changed.

        Caller holds ``self._lock``. Messages that already carry a valid UID keep
        it (old UIDs never shift). Legacy messages without one are numbered in
        chronological order, so a snapshot written before durable UIDs existed
        yields the same view order it had before, and the counter ends up at
        ``max(uid) + 1``.
        """
        highest = max(0, int(self._next_uid or 0) - 1)
        used: set[int] = set()
        missing: list[tuple[tuple[int, int, int], dict[str, Any]]] = []
        changed = False
        for ti, thread in enumerate(self.threads):
            messages = thread.get("messages")
            if messages is None:
                thread["messages"] = messages = []
                changed = True
            for mi, message in enumerate(messages):
                if not isinstance(message, dict):
                    continue
                if not isinstance(message.get("flags"), dict):
                    message["flags"] = {}
                    changed = True
                uid = message.get("uid")
                if isinstance(uid, int) and uid > 0 and uid not in used:
                    used.add(uid)
                    highest = max(highest, uid)
                    continue
                if "uid" in message:
                    message.pop("uid", None)
                    changed = True
                missing.append(((_message_timestamp(thread, message), ti, mi), message))
        missing.sort(key=lambda item: item[0])
        for _key, message in missing:
            highest += 1
            message["uid"] = highest
            changed = True
        self._next_uid = max(int(self._next_uid or 0), highest + 1)
        return changed

    def ensure_uids(self) -> None:
        """Assign UIDs to messages added behind the store's back (tolerant read)."""
        with self._lock:
            if self._assign_missing_uids() and self.persistence is not None:
                self.persistence.save_snapshot(self._snapshot())

    def uidnext(self) -> int:
        """Predicted next UID: the durable counter, never lower than max(uid)+1."""
        with self._lock:
            self._assign_missing_uids()
            return max(1, int(self._next_uid or 1))

    def message_by_uid(self, uid: int) -> dict[str, Any] | None:
        """The message carrying ``uid`` (any folder, including trash)."""
        with self._lock:
            self._assign_missing_uids()
            for thread in self.threads:
                for message in thread.get("messages") or []:
                    if isinstance(message, dict) and int(message.get("uid") or 0) == int(uid):
                        return message
            return None

    def _new_uid_locked(self) -> int:
        """Allocate the next durable UID (caller holds ``self._lock``)."""
        self._assign_missing_uids()
        uid = max(1, int(self._next_uid or 1))
        self._next_uid = uid + 1
        return uid

    def set_message_flags(
        self,
        thread_id: str,
        changes: dict[str, bool],
        *,
        message_id: str | None = None,
        uid: int | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Merge per-message IMAP flags (seen/flagged/answered/deleted) and persist."""
        with self._lock:
            thread = next((t for t in self.threads if t["id"] == thread_id), None)
            if thread is None:
                return 404, {"error": "thread not found"}
            for message in thread.get("messages") or []:
                if not isinstance(message, dict):
                    continue
                if message_id is not None:
                    if str(message.get("id")) != str(message_id):
                        continue
                elif uid is not None and int(message.get("uid") or 0) != int(uid):
                    continue
                merged = dict(message.get("flags") or {})
                for key, value in changes.items():
                    merged[str(key).lower()] = bool(value)
                message["flags"] = merged
                self._persist()
                return 200, {"ok": True, "flags": dict(merged)}
            return 404, {"error": "message not found"}

    def expunge_deleted(self, thread_ids: set[str] | None = None) -> int:
        """Drop trashed threads and \\Deleted messages for good (IMAP EXPUNGE).

        ``thread_ids`` restricts the purge to those threads, so an IMAP session
        scoped to one identity cannot destroy another identity's trash.
        """
        with self._lock:
            removed = 0
            kept: list[dict] = []
            for thread in self.threads:
                if thread_ids is not None and str(thread.get("id")) not in thread_ids:
                    kept.append(thread)
                    continue
                messages = thread.get("messages") or []
                if thread.get("deleted"):
                    removed += len(messages) or 1
                    continue
                survivors = [
                    m for m in messages
                    if not (isinstance(m, dict) and (m.get("flags") or {}).get("deleted"))
                ]
                removed += len(messages) - len(survivors)
                if messages and not survivors:
                    continue  # every message of the thread was deleted
                thread["messages"] = survivors
                kept.append(thread)
            if removed:
                self.threads = kept
                self._event("expunge", "expunge", f"{removed} message(s) expunged")
                self._persist()
            return removed

    # ---- outbound delivery state ------------------------------------------
    def set_delivery(self, thread_id: str, delivery: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """Record the last relay attempt on a thread (``thread["delivery"]``)."""
        with self._lock:
            thread = next((t for t in self.threads if t["id"] == thread_id), None)
            if thread is None:
                return 404, {"error": "thread not found"}
            thread["delivery"] = dict(delivery)
            status = str(delivery.get("status") or "unknown")
            self._event(thread_id, "delivery", f"relay {status} ({delivery.get('relay') or 'local'})")
            self._persist()
            return 200, {"ok": True, "delivery": dict(thread["delivery"])}

    def queue_outbound(self, entry: dict[str, Any]) -> None:
        """Add (or replace) one persisted outbox entry, keyed by thread id."""
        with self._lock:
            thread_id = str(entry.get("thread_id") or "")
            if not thread_id:
                return
            self.outbox = [e for e in self.outbox if str(e.get("thread_id")) != thread_id]
            self.outbox.append(dict(entry))
            self._persist()

    def dequeue_outbound(self, thread_id: str) -> None:
        """Drop a thread's queued delivery attempt, if any."""
        with self._lock:
            kept = [e for e in self.outbox if str(e.get("thread_id")) != str(thread_id)]
            if len(kept) != len(self.outbox):
                self.outbox = kept
                self._persist()

    # ---- live updates (Server-Sent Events subscribers) --------------------
    def subscribe(self) -> "queue.Queue[str]":
        q: "queue.Queue[str]" = queue.Queue(maxsize=32)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: "queue.Queue[str]") -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def _notify(self) -> None:
        for q in list(self._subscribers):
            try:
                q.put_nowait("changed")
            except queue.Full:
                pass

    def close(self) -> None:
        self._fts = None
        if self.persistence is not None:
            self.persistence.close()

    # ---- paid inbox -------------------------------------------------------
    def set_price_policy(self, recipient: str, **kwargs: Any) -> tuple[int, dict[str, Any]]:
        with self._lock:
            try:
                out = self.paid.set_policy(recipient, **kwargs)
            except ValueError as exc:
                return 400, {"error": str(exc)}
            self._persist()
            return 200, out

    def get_price_policy(self, recipient: str) -> dict[str, Any]:
        return self.paid.get_policy(recipient)

    def place_bid(
        self,
        thread_id: str,
        sender: str,
        recipient: str,
        amount_sats: int,
        rail: str = "ledger",
        *,
        bid_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        with self._lock:
            thread = next((t for t in self.threads if t["id"] == thread_id), None)
            if thread is None:
                return 404, {"error": "thread not found"}
            try:
                bid = self.paid.place_bid(
                    thread_id,
                    sender,
                    recipient,
                    int(amount_sats),
                    rail,
                    bid_id=bid_id,
                    idempotency_key=idempotency_key,
                )
            except (ValueError, KeyError) as exc:
                return 400, {"error": str(exc)}
            except RuntimeError as exc:
                out: dict[str, Any] = {"error": str(exc)}
                if getattr(exc, "reason_code", None):
                    out["reason_code"] = exc.reason_code
                if getattr(exc, "reason", None):
                    out["reason"] = exc.reason
                return 402, out
            thread["bid"] = bid
            if bid.get("state") == "PRIORITY":
                thread["priority"] = True
            self._event(thread_id, "bid", f"{sender} bid {amount_sats} sats ({bid.get('state')})")
            self._persist()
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
            self._persist()
            return 200, res

    def list_bids(self, recipient: str | None = None) -> list[dict[str, Any]]:
        return self.paid.list_bids(recipient)

    def earnings(self, recipient: str) -> dict[str, Any]:
        return self.paid.earnings(recipient)

    def withdraw(self, recipient: str, amount_sats: int | None = None) -> tuple[int, dict[str, Any]]:
        with self._lock:
            try:
                receipt = self.paid.withdraw(recipient, amount_sats)
            except ValueError as exc:
                return 400, {"error": str(exc)}
            self._event("payout", "withdraw", f"{recipient} withdrew {receipt['amount_sats']} sats ({receipt['receipt_id']})")
            self._persist()
            return 200, receipt

    def receipts(self, recipient: str | None = None) -> list[dict[str, Any]]:
        return self.paid.receipts(recipient)

    def _apply_rail_settlement_locked(self, bid_id: str) -> dict[str, Any] | None:
        bid = self.paid.on_rail_settled(bid_id)
        if bid is None:
            return None
        for t in self.threads:
            if t["id"] == bid["thread_id"]:
                t["bid"] = bid
                if bid.get("state") == "PRIORITY":
                    t["priority"] = True
        return bid

    def handle_fiat_webhook(self, payload: bytes, signature: str, secret: str, provider: str = "stripe") -> tuple[int, dict[str, Any]]:
        rail = self.paid.rails.get("fiat")
        if rail is None:
            return 500, {"error": "fiat rail not configured"}
        try:
            res = rail.handle_webhook(payload, signature, secret, provider)
        except PermissionError as exc:
            return 401, {"error": str(exc)}
        except (ValueError, KeyError) as exc:
            return 400, {"error": str(exc)}
        with self._lock:
            bid = self._apply_rail_settlement_locked(res["bid_id"]) if res.get("bid_id") else None
            if bid is not None:
                self._event(bid["thread_id"], "bid", f"{provider} settled ({bid.get('state')})")
            self._persist()
        return 200, {"ok": True, **res, "bid": bid}

    def handle_x402_settled(self, invoice_id: str, tx_hash: str = "") -> tuple[int, dict[str, Any]]:
        rail = self.paid.rails.get("x402")
        if rail is None:
            return 500, {"error": "x402 rail not configured"}
        try:
            res = rail.mark_settled(invoice_id, tx_hash)
        except KeyError as exc:
            return 404, {"error": str(exc)}
        with self._lock:
            bid = self._apply_rail_settlement_locked(res["bid_id"]) if res.get("bid_id") else None
            if bid is not None:
                self._event(bid["thread_id"], "bid", f"x402 settled ({bid.get('state')})")
            self._persist()
        return 200, {"ok": True, **res, "bid": bid}

    # ---- avatar budgets ---------------------------------------------------
    def set_avatar_budget(self, avatar_id: str, budget_sats: int) -> tuple[int, dict[str, Any]]:
        with self._lock:
            if self.avatars.get(avatar_id) is None:
                return 404, {"error": f"unknown avatar: {avatar_id}"}
            if budget_sats < 0:
                return 400, {"error": "budget_sats must be >= 0"}
            self.avatars.set_budget(avatar_id, int(budget_sats))
            self._persist()
            return 200, {"ok": True, "avatar": self.avatars.get(avatar_id).to_dict()}

    def avatar_spend(self, avatar_id: str, sats: int) -> tuple[int, dict[str, Any]]:
        with self._lock:
            try:
                allowed, remaining = self.avatars.spend(avatar_id, int(sats))
            except KeyError as exc:
                return 404, {"error": str(exc)}
            except ValueError as exc:
                return 400, {"error": str(exc)}
            if not allowed:
                return 409, {"error": "budget exceeded", "remaining_sats": remaining}
            self._event(avatar_id, "spend", f"avatar spent {sats} sats")
            self._persist()
            return 200, {"ok": True, "remaining_sats": remaining, "avatar": self.avatars.get(avatar_id).to_dict()}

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
            self._persist()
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
            self._persist()
            return 200, result

    # ---- MIMP bridge ------------------------------------------------------
    def import_mimp_rumor(self, rumor: dict[str, Any], trust: str = "UNVERIFIED_LEGACY", trust_score: int = 350) -> tuple[int, dict[str, Any]]:
        """Import a MIMP/NIP-17 rumor as a thread, or append a reply to its parent thread."""
        from .bridge import from_mimp_rumor

        if not isinstance(rumor, dict) or not rumor.get("id"):
            return 400, {"error": "rumor must be an object with an id"}
        msg = from_mimp_rumor(rumor, trust=trust, trust_score=trust_score)
        with self._lock:
            reply_to = str(msg.get("reply_to") or "")
            parent_thread = None
            if reply_to:
                for candidate in self.threads:
                    if candidate.get("id") == reply_to or any(
                        str(m.get("id", "")) == reply_to
                        for m in candidate.get("messages", []) or []
                    ):
                        parent_thread = candidate
                        break
            if parent_thread is not None:
                msg["id"] = msg["id"] or f"m-imp-{len(parent_thread['messages']) + 1:03d}"
                msg.setdefault("flags", {})
                msg["uid"] = self._new_uid_locked()
                verdict = scan_message(
                    str(parent_thread.get("subject") or ""), str(msg.get("human_markdown") or ""),
                    attachments=msg.get("attachments"),
                )
                if verdict.is_virus:
                    return 400, {"error": f"message rejected: {verdict.virus_reason}", "code": "message_rejected"}
                imp_labels = list(msg.get("labels") or [])
                sender_addr = str(msg.get("from") or parent_thread.get("from") or "")
                target_inbox = self.inboxes._find(str(parent_thread.get("to") or "")) or self.inboxes.ensure_default()
                decision, _reason = self.lists.evaluate_inbound(
                    sender_addr, is_reply=True, inbox_id=target_inbox.inbox_id
                )
                if decision == "block" and "blocked" not in imp_labels:
                    imp_labels.append("blocked")
                if verdict.is_spam and "spam" not in imp_labels:
                    imp_labels.append("spam")
                security = evaluate_security(
                    str(parent_thread.get("subject") or ""), str(msg.get("human_markdown") or ""),
                    attachments=msg.get("attachments"),
                )
                if security.verdict == "hold" and "held" not in imp_labels:
                    imp_labels.append("held")
                if imp_labels:
                    msg["labels"] = imp_labels
                parent_thread["messages"].append(msg)
                if msg.get("subject"):
                    parent_thread["subject"] = msg["subject"]
                parent_thread["created_at"] = min(
                    int(parent_thread.get("created_at") or msg["created_at"]),
                    int(msg.get("created_at") or 0),
                )
                tid = parent_thread["id"]
                security.message_id = str(msg["id"])
                security.thread_id = tid
                security.inbox_id = target_inbox.inbox_id
                self.security.record(security)
                self._event(tid, "import", "imported reply rumor")
                self._persist()
                return 200, {"ok": True, "thread": self._thread_summary(parent_thread), "replied": True}
            n = len([t for t in self.threads if t["id"].startswith("th-imp-")]) + 1
            tid = f"th-imp-{n:03d}"
            msg["id"] = msg["id"] or f"m-imp-{n:03d}"
            msg.setdefault("flags", {})
            msg["uid"] = self._new_uid_locked()
            is_nip17 = int(rumor.get("kind", 0) or 0) in (14, 15)
            thread_subject = (
                (msg.get("subject") or msg.get("intent")) if is_nip17 else msg.get("intent")
            ) or f"Imported {msg['id'][:8]}"
            verdict = scan_message(
                thread_subject, str(msg.get("human_markdown") or ""), attachments=msg.get("attachments")
            )
            if verdict.is_virus:
                return 400, {"error": f"message rejected: {verdict.virus_reason}", "code": "message_rejected"}
            imp_labels = list(msg.get("labels") or [])
            sender_addr = str(msg.get("from") or "unknown@dirgha.mail")
            target_inbox = self.inboxes._find(str(msg.get("to") or "")) or self.inboxes.ensure_default()
            decision, _reason = self.lists.evaluate_inbound(
                sender_addr, is_reply=bool(reply_to), inbox_id=target_inbox.inbox_id
            )
            if decision == "block" and "blocked" not in imp_labels:
                imp_labels.append("blocked")
            if verdict.is_spam and "spam" not in imp_labels:
                imp_labels.append("spam")
            security = evaluate_security(
                thread_subject, str(msg.get("human_markdown") or ""), attachments=msg.get("attachments")
            )
            if security.verdict == "hold" and "held" not in imp_labels:
                imp_labels.append("held")
            if imp_labels:
                msg["labels"] = imp_labels
            thread = {
                "id": tid,
                "subject": thread_subject,
                "from": msg.get("from") or "unknown@dirgha.mail",
                "from_did": msg.get("from_did", ""),
                "trust": trust,
                "trust_score": int(trust_score),
                "created_at": int(msg.get("created_at") or 0),
                "messages": [msg],
            }
            if imp_labels:
                thread["labels"] = list(imp_labels)
            self.threads.insert(0, thread)
            security.message_id = str(msg["id"])
            security.thread_id = tid
            security.inbox_id = target_inbox.inbox_id
            self.security.record(security)
            self._event(tid, "import", "imported MIMP rumor")
            self._persist()
            return 200, {"ok": True, "thread": self._thread_summary(thread)}

    # ---- attachments ------------------------------------------------------
    def attach(self, filename: str, mime: str, data_b64: str) -> tuple[int, dict[str, Any]]:
        return self.attachments.put_b64(filename, mime, data_b64)

    def store_attachment(
        self, filename: str, mime: str, data: bytes
    ) -> tuple[int, dict[str, Any]]:
        """Store raw attachment bytes (content-addressed) from an inbound MIME part."""
        return self.attachments.put(filename, mime, data)

    def get_attachment_bytes(self, content_hash: str) -> bytes | None:
        """Decoded bytes for an attachment hash, or ``None`` when unknown."""
        record = self.attachments.get(content_hash)
        if record is None:
            return None
        data = record.get("data")
        return data if isinstance(data, bytes) else None

    def _attachment_metas(self, hashes: list[str] | None) -> tuple[int, list[dict[str, Any]]]:
        metas: list[dict[str, Any]] = []
        for h in hashes or []:
            meta = self.attachments.meta(str(h))
            if meta is None:
                return 400, [{"error": f"unknown attachment: {h}"}]
            metas.append(meta)
        return 200, metas

    # ---- Gmail-like actions: compose, star, trash -------------------------
    def _persist_from_thread(self) -> None:
        with self._lock:
            self._persist()

    def emit_event(self, event_type: str, data: dict[str, Any], *, inbox_id: str | None = None) -> list[str]:
        """Record a typed event and enqueue webhook deliveries (never raises)."""
        try:
            return self.webhooks.dispatch(
                event_type, data, inbox_id=inbox_id, persist=self._persist_from_thread
            )
        except Exception:  # a webhook must never break mail handling
            return []

    def _local_recipient_inbox_ids(self, message: dict[str, Any]) -> list[str]:
        """Every local inbox addressed by a message's To, Cc or Bcc."""
        recipients = set(
            address_keys(message.get("to"))
            + address_keys(message.get("cc"))
            + address_keys(message.get("bcc"))
        )
        ids: list[str] = []
        for inbox in self.inboxes.inboxes.values():
            if recipients & {a.lower() for a in inbox.addresses()}:
                ids.append(inbox.inbox_id)
        return ids

    def _inbox_ids_for_thread(self, thread: dict[str, Any]) -> list[str | None]:
        """Every inbox a thread event belongs to: sender for outbound, all local recipients for inbound."""
        try:
            messages = thread.get("messages") or []
            if str(thread.get("folder") or "") == "sent":
                for message in reversed(messages):
                    sender = self.inboxes._find(str(message.get("from") or ""))
                    if sender is not None:
                        return [sender.inbox_id]
            ids: list[str] = []
            for message in messages:
                for inbox_id in self._local_recipient_inbox_ids(message):
                    if inbox_id not in ids:
                        ids.append(inbox_id)
            if ids:
                return ids
            for inbox in self.inboxes.inboxes.values():
                addresses = {a.lower() for a in inbox.addresses()}
                for message in messages:
                    keys = (
                        address_keys(message.get("from"))
                        + address_keys(message.get("to"))
                        + address_keys(message.get("cc"))
                        + address_keys(message.get("bcc"))
                    )
                    if any(key in addresses for key in keys):
                        return [inbox.inbox_id]
        except Exception:
            return [None]
        return [None]

    def _inbox_id_for_thread(self, thread: dict[str, Any]) -> str | None:
        return self._inbox_ids_for_thread(thread)[0]

    def _event_inbox_ids(self, event_type: str, thread: dict[str, Any], message: dict[str, Any]) -> list[str | None]:
        """Inboxes an event belongs to: sender for outbound/replies, recipients for inbound."""
        outbound = event_type in ("message.replied", "message.sent") or str(thread.get("folder") or "") == "sent"
        if outbound:
            sender = self.inboxes._find(str(message.get("from") or thread.get("from") or ""))
            return [sender.inbox_id if sender is not None else None]
        recipients = set(
            address_keys(message.get("to") or thread.get("to"))
            + address_keys(message.get("cc") or thread.get("cc"))
            + address_keys(message.get("bcc"))
        )
        ids: list[str] = []
        for inbox in self.inboxes.inboxes.values():
            if recipients & {a.lower() for a in inbox.addresses()}:
                ids.append(inbox.inbox_id)
        return ids or [None]

    def _emit_new_mail(self, event: str, thread: dict[str, Any], message: dict[str, Any]) -> None:
        """Fire the outbound new-mail webhook for a just-committed message.

        Fire-and-forget: :mod:`inbox.notify` enqueues on a daemon thread and
        swallows every failure, so delivery never depends on a webhook receiver
        (and is a no-op when ``INBOX_NEW_MAIL_WEBHOOK`` is unset). The same
        event is also recorded in the typed event log and dispatched to any
        matching v1 webhook subscriptions.
        """
        try:
            webhook.notify_new_mail(
                event=event,
                thread_id=str(thread.get("id") or ""),
                message_id=str(message.get("id") or ""),
                from_addr=str(message.get("from") or thread.get("from") or ""),
                to_addr=str(message.get("to") or thread.get("to") or ""),
                subject=str(thread.get("subject") or ""),
                body=str(message.get("human_markdown") or ""),
                created_at=int(message.get("created_at") or 0),
                folder=str(thread.get("folder") or "inbox"),
            )
        except Exception:  # a webhook must never break mail delivery
            pass
        canonical = {"new_mail": "message.received", "new_reply": "message.replied"}.get(event, event)
        labels = list(message.get("labels") or [])
        snippet = str(message.get("human_markdown") or "")[:200]
        allowed = event_permissions(canonical)
        hidden = [
            label for label in labels
            if label in RESTRICTED_LABEL_PERMISSIONS and RESTRICTED_LABEL_PERMISSIONS[label] not in allowed
        ]
        if hidden:
            # The event's permission gate does not cover every restricted label
            # on this message: drop those labels and withhold the body snippet.
            labels = [label for label in labels if label not in hidden]
            snippet = ""
        data = {
            "thread_id": str(thread.get("id") or ""),
            "message_id": str(message.get("id") or ""),
            "from": str(message.get("from") or thread.get("from") or ""),
            "to": str(message.get("to") or thread.get("to") or ""),
            "subject": str(thread.get("subject") or ""),
            "snippet": snippet,
            "folder": str(thread.get("folder") or "inbox"),
            "labels": labels,
        }
        for inbox_id in self._event_inbox_ids(canonical, thread, message):
            self.emit_event(canonical, data, inbox_id=inbox_id)

    def _outbound_list_error(self, sender: str, recipients: list[str]) -> tuple[int, dict[str, Any]] | None:
        """Check deactivation and send lists before an outbound message is stored."""
        sender_inbox = self.inboxes._find(sender)
        if sender_inbox is not None and sender_inbox.is_deactivated():
            return 403, {"error": f"inbox deactivated: {sender_inbox.inbox_id}", "code": "inbox_deactivated"}
        decision, recipient, reason = self.lists.evaluate_outbound(
            recipients, inbox_id=sender_inbox.inbox_id if sender_inbox is not None else None
        )
        if decision == "block":
            return 403, {
                "error": f"message rejected: Recipient(s) blocked: {recipient} ({reason})",
                "code": "message_rejected",
            }
        return None

    def _inbound_classification(
        self, sender: str, to_addr: str, subject: str, body: str, *, html: str | None,
        headers: dict[str, str] | None, attachments: list[dict[str, Any]] | None,
        is_reply: bool, labels: list[str],
    ) -> tuple[list[str], str, tuple[int, dict[str, Any]] | None, SecurityVerdict | None]:
        """Classify inbound mail: malware rejection, spam, list labels, security verdict."""
        verdict = scan_message(subject, body, html=html, headers=headers, attachments=attachments)
        if verdict.is_virus:
            return labels, "", (400, {
                "error": f"message rejected: {verdict.virus_reason}",
                "code": "message_rejected",
                "reason": "virus_detected",
            }), None
        target_inbox = self.inboxes._find(to_addr) or self.inboxes.ensure_default()
        decision, _reason = self.lists.evaluate_inbound(
            sender, is_reply=is_reply, inbox_id=target_inbox.inbox_id
        )
        out = list(labels)
        event = "new_mail"
        if decision == "block":
            if "blocked" not in out:
                out.append("blocked")
            event = "message.received.blocked"
        if verdict.is_spam:
            if "spam" not in out:
                out.append("spam")
            if event == "new_mail":
                event = "message.received.spam"
        security = evaluate_security(subject, body, html=html, headers=headers, attachments=attachments)
        if security.verdict == "hold":
            if "held" not in out:
                out.append("held")
            event = "message.received.held"
        elif security.verdict == "monitor" and event == "new_mail":
            event = "message.received.monitored"
        return out, event, None, security

    def mark_unauthenticated(self, thread_id: str) -> bool:
        """Label the latest message in a thread ``unauthenticated`` (auth failed).

        Earlier messages keep their own labels (pinned explicitly when they had
        none) so a failed check on new mail never hides authenticated history.
        """
        with self._lock:
            thread = next((t for t in self.threads if t["id"] == thread_id), None)
            if thread is None:
                return False
            messages = thread.get("messages") or []
            if not messages:
                return False
            for message in messages[:-1]:
                if not isinstance(message.get("labels"), list):
                    message["labels"] = list(thread.get("labels") or [])
            latest = messages[-1]
            labels = list(latest.get("labels") or thread.get("labels") or [])
            if "unauthenticated" not in labels:
                labels.append("unauthenticated")
            latest["labels"] = labels
            self._sync_thread_labels_locked(thread)
            self._event(thread_id, "unauthenticated", "sender authentication failed")
            self.security.mark_unauthenticated(str(latest.get("id") or ""))
            self._persist()
            self._emit_new_mail("message.received.unauthenticated", thread, latest)
            return True

    def compose(self, from_addr: str, to_addr: str, subject: str, body: str, reply_to_thread: str | None = None,
                attachments: list[str] | None = None, folder: str | None = None, *,
                cc: str | None = None, bcc: str | None = None, html: str | None = None,
                labels: list[str] | None = None, headers: dict[str, str] | None = None,
                in_reply_to: str | None = None, references: list[str] | None = None,
                from_name: str | None = None, inbound: bool = False,
                origin: tuple[str, str] | None = None,
                skip_guard: bool = False, guard_source: tuple[str, str] | None = None) -> tuple[int, dict[str, Any]]:
        """Compose a new thread or reply.

        ``folder`` (optional) pins the new thread's folder ("inbox"/"sent"/
        "drafts"); by default local ``@org`` recipients land in INBOX and
        external recipients in Sent. The reply path is unaffected by ``folder``.
        Every new message gets a durable ``uid`` from the store allocator and an
        empty per-message ``flags`` dict (so it arrives UNSEEN).

        The keyword-only fields carry the richer v1 API surface (cc/bcc, HTML
        body, labels, custom headers, threading headers and a display name)
        without changing the behaviour of the legacy callers that omit them.
        ``inbound=True`` marks mail delivered from outside (MX, SMTP relay,
        APPEND to INBOX): it skips the outbound deactivation/send-list checks
        that every locally authored message runs over To, Cc and Bcc.
        ``origin`` links a message to the draft, scheduled send or approval
        that produced it (``{"type": ..., "id": ...}`` on the message), so an
        interrupted send can be reconciled on startup instead of repeated.
        ``skip_guard=True`` bypasses the send guard (used when an approved hold
        is sent); ``guard_source`` records the draft or scheduled send a hold
        belongs to.
        """
        subject = (subject or "").strip()
        to_addr = (to_addr or "").strip()
        if not to_addr or not subject:
            return 400, {"error": "to and subject are required"}
        explicit_folder: str | None = None
        if folder is not None:
            explicit_folder = str(folder).strip().lower()
            if explicit_folder not in ("inbox", "sent", "drafts"):
                return 400, {"error": "folder must be inbox, sent or drafts"}
        clean_labels = []
        for raw in labels or []:
            label = str(raw or "").strip().lower()
            if label and label not in clean_labels:
                clean_labels.append(label)
        clean_headers = {str(k): str(v) for k, v in (headers or {}).items() if str(k).strip()}
        with self._lock:
            code, metas = self._attachment_metas(attachments)
            if code != 200:
                return 400, metas[0]
            if reply_to_thread:
                thread = next((t for t in self.threads if t["id"] == reply_to_thread), None)
                if thread is None:
                    return 404, {"error": "thread to reply to not found"}
                reply_sender = from_addr or f"laptop@{self.org}"
                reply_recipients = address_keys(to_addr) + address_keys(cc) + address_keys(bcc)
                blocked = self._outbound_list_error(reply_sender, reply_recipients)
                if blocked is not None:
                    return blocked
                if not skip_guard:
                    guard_fields = {
                        "to": address_keys(to_addr), "cc": address_keys(cc), "bcc": address_keys(bcc),
                        "subject": subject, "text": body or "", "html": html,
                        "labels": list(clean_labels), "headers": dict(clean_headers),
                        "attachments": [str(m.get("hash")) for m in metas if isinstance(m, dict) and m.get("hash")],
                        "in_reply_to": in_reply_to or (thread["messages"][-1]["id"] if thread.get("messages") else None),
                        "references": list(references or []), "reply_to_thread": thread["id"],
                    }
                    guard_result = self._guard_check(
                        reply_sender, reply_recipients, subject, guard_fields, source=guard_source
                    )
                    if guard_result is not None:
                        return guard_result
                n = len(thread["messages"]) + 1
                parent_id = in_reply_to or thread["messages"][-1]["id"]
                msg = {
                    "id": f"{thread['id']}-r{n}", "from": from_addr or f"laptop@{self.org}",
                    "to": to_addr,
                    "subject": subject,
                    "from_did": "did:key:zQ3shOperator", "trust": VERIFIED_MACHINE, "trust_score": 900,
                    "intent": "mail.reply.v1", "human_markdown": body or "",
                    "typed_intent": {"command": "mail.reply.v1", "args": {"to": to_addr, "in_reply_to": parent_id}},
                    "postage": None, "capability": "mail.reply.v1", "created_at": int(__import__("time").time()),
                    "attachments": metas,
                    "uid": self._new_uid_locked(),
                    "flags": {},
                }
                if cc:
                    msg["cc"] = cc
                if bcc:
                    msg["bcc"] = bcc
                if html is not None:
                    msg["html"] = html
                if clean_labels:
                    msg["labels"] = list(clean_labels)
                    merged = list(thread.get("labels") or [])
                    for label in clean_labels:
                        if label not in merged:
                            merged.append(label)
                    thread["labels"] = merged
                if clean_headers:
                    msg["headers"] = dict(clean_headers)
                msg["in_reply_to"] = parent_id
                refs = list(references or [])
                if parent_id not in refs:
                    refs.append(parent_id)
                msg["references"] = refs
                if from_name:
                    msg["from_name"] = from_name
                if origin is not None:
                    msg["origin"] = {"type": origin[0], "id": origin[1]}
                thread["messages"].append(msg)
                thread["replied"] = True
                self._event(thread["id"], "reply", f"reply to {to_addr}")
                # A reply is new mail too: fire the outbound webhook (no-op unless
                # INBOX_NEW_MAIL_WEBHOOK is configured; never blocks this call).
                self._emit_new_mail("new_reply", thread, msg)
                self._persist()
                return 200, {"ok": True, "thread": self._thread_summary(thread), "replied": True, "message": msg}
            sender = from_addr or f"laptop@{self.org}"
            local_recipient = to_addr.lower().endswith("@" + self.org.lower())
            target_folder = explicit_folder if explicit_folder is not None else (
                "inbox" if local_recipient else "sent"
            )
            event_name = "new_mail"
            security_verdict: SecurityVerdict | None = None
            if not inbound:
                blocked = self._outbound_list_error(
                    sender, address_keys(to_addr) + address_keys(cc) + address_keys(bcc)
                )
                if blocked is not None:
                    return blocked
                if target_folder == "sent" and not skip_guard:
                    guard_fields = {
                        "to": address_keys(to_addr), "cc": address_keys(cc), "bcc": address_keys(bcc),
                        "subject": subject, "text": body or "", "html": html,
                        "labels": list(clean_labels), "headers": dict(clean_headers),
                        "attachments": [str(m.get("hash")) for m in metas if isinstance(m, dict) and m.get("hash")],
                        "in_reply_to": in_reply_to, "references": list(references or []),
                        "folder": target_folder,
                    }
                    guard_result = self._guard_check(
                        sender, address_keys(to_addr) + address_keys(cc) + address_keys(bcc), subject, guard_fields,
                        source=guard_source,
                    )
                    if guard_result is not None:
                        return guard_result
            if target_folder == "inbox":
                clean_labels, event_name, rejected, security_verdict = self._inbound_classification(
                    sender, to_addr, subject, body or "", html=html, headers=clean_headers,
                    attachments=metas, is_reply=bool(in_reply_to or references), labels=clean_labels,
                )
                if rejected is not None:
                    return rejected
            now_ts = int(__import__("time").time())
            # Idempotency: ignore an identical re-submit within 10s (double-click,
            # or a client that both submits over SMTP and APPENDs the same copy).
            for t in self.threads:
                if t.get("deleted") or str(t.get("folder") or "inbox").strip().lower() != target_folder:
                    continue
                msgs = t.get("messages") or []
                if not msgs:
                    continue
                m0 = msgs[0]
                if (
                    t.get("from") == sender
                    and (t.get("to") or m0.get("to")) == to_addr
                    and t.get("subject") == subject
                    and m0.get("human_markdown") == (body or "")
                    and abs(now_ts - int(m0.get("created_at") or 0)) <= 10
                ):
                    return 200, {"ok": True, "thread": self._thread_summary(t), "deduped": True}
            n = len([t for t in self.threads if t["id"].startswith("th-c")]) + 1
            tid = f"th-c{n:03d}"
            mid = f"m-c{n:03d}"
            msg = {
                "id": mid,
                "from": sender,
                "to": to_addr,
                "from_did": "did:key:zQ3shOperator",
                "trust": VERIFIED_MACHINE,
                "trust_score": 900,
                "intent": "mail.compose.v1",
                "human_markdown": body or "",
                "typed_intent": {"command": "mail.compose.v1", "args": {"to": to_addr}},
                "postage": None,
                "capability": "mail.compose.v1",
                "created_at": int(__import__("time").time()),
                "attachments": metas,
                "uid": self._new_uid_locked(),
                "flags": {},
            }
            if cc:
                msg["cc"] = cc
            if bcc:
                msg["bcc"] = bcc
            if html is not None:
                msg["html"] = html
            if clean_labels:
                msg["labels"] = list(clean_labels)
            if clean_headers:
                msg["headers"] = dict(clean_headers)
            if in_reply_to:
                msg["in_reply_to"] = in_reply_to
            if references:
                msg["references"] = list(references)
            if from_name:
                msg["from_name"] = from_name
            if origin is not None:
                msg["origin"] = {"type": origin[0], "id": origin[1]}
            thread = {
                "id": tid, "subject": subject, "from": msg["from"], "to": to_addr,
                "from_did": msg["from_did"],
                "trust": VERIFIED_MACHINE, "trust_score": 900, "created_at": msg["created_at"],
                "folder": target_folder,
                "messages": [msg],
            }
            if cc:
                thread["cc"] = cc
            if clean_labels:
                thread["labels"] = list(clean_labels)
                self._sync_thread_labels_locked(thread)
            self.threads.insert(0, thread)
            self._event(tid, "compose", f"new message to {to_addr}")
            if security_verdict is not None:
                security_verdict.message_id = mid
                security_verdict.thread_id = tid
                target_inbox = self.inboxes._find(to_addr) or self.inboxes.ensure_default()
                security_verdict.inbox_id = target_inbox.inbox_id
                self.security.record(security_verdict)
                if security_verdict.verdict == "hold":
                    self.emit_event("security.held", security_verdict.to_dict(), inbox_id=security_verdict.inbox_id)
                elif security_verdict.verdict == "monitor":
                    self.emit_event("security.monitored", security_verdict.to_dict(), inbox_id=security_verdict.inbox_id)
            # Only mail that lands in INBOX is a delivery: a compose saved to
            # Sent (external recipient) or Drafts must not wake a consumer.
            if target_folder == "inbox":
                self._emit_new_mail(event_name, thread, msg)
            elif target_folder == "sent":
                sender_inbox = self.inboxes._find(sender)
                sender_inbox_id = sender_inbox.inbox_id if sender_inbox is not None else None
                self.emit_event(
                    "message.sent",
                    {
                        "thread_id": tid,
                        "message_id": mid,
                        "from": sender,
                        "to": to_addr,
                        "subject": subject,
                        "snippet": (body or "")[:200],
                        "folder": target_folder,
                        "labels": public_labels(msg.get("labels") or []),
                    },
                    inbox_id=sender_inbox_id,
                )
                # Local Cc/Bcc recipients still receive the message: emit their
                # inbound events independently of the outbound Sent event.
                received_data = {
                    "thread_id": tid,
                    "message_id": mid,
                    "from": sender,
                    "to": to_addr,
                    "subject": subject,
                    "snippet": (body or "")[:200],
                    "folder": target_folder,
                    "labels": public_labels(msg.get("labels") or []),
                }
                for inbox_id in self._local_recipient_inbox_ids(msg):
                    if inbox_id != sender_inbox_id:
                        self.emit_event("message.received", received_data, inbox_id=inbox_id)
            self._persist()
            return 200, {"ok": True, "thread": self._thread_summary(thread), "message": msg}

    def _guard_counts(self, inbox: Any, recipients: list[str], now: int) -> tuple[int, int, int]:
        """(sent last hour, sent last day, sent to these recipients last hour)."""
        addresses = {a.lower() for a in inbox.addresses()}
        hour_ago = now - 3600
        day_ago = now - 86400
        sent_hour = sent_day = recipient_recent = 0
        targets = {r.lower() for r in recipients}
        for thread in self.threads:
            folder = str(thread.get("folder") or "inbox").strip().lower()
            for message in thread.get("messages") or []:
                outbound = folder == "sent" or str(message.get("intent") or "") == "mail.reply.v1"
                if not outbound:
                    continue
                sender_keys = address_keys(message.get("from"))
                if not any(key in addresses for key in sender_keys):
                    continue
                ts = int(message.get("created_at") or 0)
                if ts > now:
                    continue
                if ts >= day_ago:
                    sent_day += 1
                if ts >= hour_ago:
                    sent_hour += 1
                    to_keys = set(
                        address_keys(message.get("to"))
                        + address_keys(message.get("cc"))
                        + address_keys(message.get("bcc"))
                    )
                    if targets & to_keys:
                        recipient_recent += 1
        return sent_hour, sent_day, recipient_recent

    def _guard_check(
        self, sender: str, recipients: list[str], subject: str, fields: dict[str, Any],
        *, source: tuple[str, str] | None = None,
    ) -> tuple[int, dict[str, Any]] | None:
        """Evaluate the send guard; returns a refusal/hold response or None to allow."""
        now = int(__import__("time").time())
        inbox = self.inboxes._find(sender)
        inbox_id = inbox.inbox_id if inbox is not None else None
        sent_hour, sent_day, recipient_recent = (
            self._guard_counts(inbox, recipients, now) if inbox is not None else (0, 0, 0)
        )
        decision = self.guard.evaluate(
            inbox_id, recipients, subject,
            sent_last_hour=sent_hour, sent_last_day=sent_day, recipient_recent=recipient_recent, now=now,
        )
        if decision.decision == "allow":
            return None
        if decision.decision == "refuse":
            self.emit_event(
                "guard.refused",
                {"inbox_id": inbox_id, "decision": decision.to_dict(), "recipients": recipients, "subject": subject},
                inbox_id=inbox_id,
            )
            self._persist()
            return 403, {
                "error": f"message rejected: {decision.message}",
                "code": "message_rejected",
                "reason": decision.reason,
                "decision": decision.to_dict(),
            }
        try:
            hold = self.guard.add_hold(
                inbox_id or "", fields, decision, now=now,
                source_type=source[0] if source else None, source_id=source[1] if source else None,
            )
        except ApiError as exc:
            refusal = GuardDecision("refuse", "hold_limit", exc.message, {"limit": MAX_HOLDS})
            self.emit_event(
                "guard.refused",
                {"inbox_id": inbox_id, "decision": refusal.to_dict(), "recipients": recipients, "subject": subject},
                inbox_id=inbox_id,
            )
            self._persist()
            return 403, {
                "error": f"message rejected: {exc.message}",
                "code": "message_rejected",
                "reason": "hold_limit",
                "decision": refusal.to_dict(),
            }
        self.emit_event(
            "guard.held",
            {"hold_id": hold.hold_id, "inbox_id": inbox_id, "decision": decision.to_dict()},
            inbox_id=inbox_id,
        )
        self._persist()
        return 202, {"ok": True, "held": True, "hold_id": hold.hold_id, "decision": decision.to_dict()}

    def _apply_hold_source_locked(self, hold: Any, ts: int) -> None:
        """Update the draft or scheduled send a hold belongs to (caller holds the lock)."""
        if hold.source_type == "draft" and hold.source_id:
            rec = self.drafts.drafts.get(hold.source_id)
            if rec is not None:
                if hold.status == "approved":
                    self.drafts.mark_sent(hold.source_id, thread_id=hold.thread_id, message_id=hold.message_id, now=ts)
                elif rec.status == "held":
                    rec.status = "draft"
                    rec.updated_at = ts
        elif hold.source_type == "scheduled" and hold.source_id:
            rec = self.scheduled.items.get(hold.source_id)
            if rec is not None and rec.status == "held":
                rec.sent_at = ts
                if hold.status == "approved":
                    rec.status = "sent"
                    rec.thread_id = hold.thread_id
                    rec.message_id = hold.message_id
                else:
                    rec.status = "failed"
                    rec.error = hold.error or ("hold rejected" if hold.status == "rejected" else "hold failed")

    def _hold_source_error_locked(self, hold: Any) -> str | None:
        """Why a hold's source draft/scheduled send can no longer be decided, if it cannot."""
        if hold.source_type == "draft":
            rec = self.drafts.drafts.get(hold.source_id or "")
            if rec is None:
                return "source draft was not found"
            if rec.status != "held":
                return f"source draft is {rec.status}"
        elif hold.source_type == "scheduled":
            rec = self.scheduled.items.get(hold.source_id or "")
            if rec is None:
                return "source scheduled send was not found"
            if rec.status != "held":
                return f"source scheduled send is {rec.status}"
        return None

    def approve_hold(self, hold_id: str, actor: str, reason: str = "") -> tuple[int, dict[str, Any]]:
        """Send a held message (bypassing the guard) and mark the hold approved."""
        with self._lock:
            hold = self.guard.get_hold(hold_id)
            if hold.status != "pending":
                raise ApiError("invalid_request", f"Hold {hold_id!r} is {hold.status}.")
            source_error = self._hold_source_error_locked(hold)
            if source_error is not None:
                ts = int(__import__("time").time())
                hold.status = "failed"
                hold.error = source_error
                hold.decided_at = ts
                hold.decided_by = actor
                hold.reason = reason
                self._apply_hold_source_locked(hold, ts)
                self._persist()
                failed_hold = hold
            else:
                failed_hold = None
                hold = self.guard.claim_hold(hold_id)
                ts = int(__import__("time").time())
                hold.decided_at = ts
                hold.decided_by = actor
                hold.reason = reason
                # Persist the claim before composing: a crash after the send
                # leaves an ``approving`` hold that startup reconciliation
                # matches against the message carrying its origin link.
                self._persist()
                fields = dict(hold.fields)
                inbox = self.inboxes._find(hold.inbox_id)
                inbox_email = inbox.email if inbox is not None else None
                display_name = inbox.display_name if inbox is not None else ""
                inbox_id = hold.inbox_id
        if failed_hold is not None:
            self.emit_event(
                "guard.failed", {"hold_id": hold_id, "error": failed_hold.error, "actor": actor},
                inbox_id=failed_hold.inbox_id,
            )
            return 403, {"error": failed_hold.error, "code": "message_rejected", "hold": failed_hold.to_dict()}
        if inbox_email is None:
            with self._lock:
                hold = self.guard.holds[hold_id]
                ts = int(__import__("time").time())
                hold.status = "failed"
                hold.error = "inbox not found"
                hold.decided_at = ts
                hold.decided_by = actor
                hold.reason = reason
                self._apply_hold_source_locked(hold, ts)
                self._persist()
            self.emit_event(
                "guard.failed", {"hold_id": hold_id, "error": hold.error, "actor": actor}, inbox_id=inbox_id
            )
            return 403, {"error": hold.error, "code": "message_rejected", "hold": hold.to_dict()}
        kwargs: dict[str, Any] = {
            "attachments": fields.get("attachments") or None,
            "cc": ", ".join(fields.get("cc") or []) or None,
            "bcc": ", ".join(fields.get("bcc") or []) or None,
            "html": fields.get("html"),
            "labels": fields.get("labels") or None,
            "headers": fields.get("headers") or None,
            "in_reply_to": fields.get("in_reply_to"),
            "references": fields.get("references") or None,
            "from_name": display_name or None,
            "skip_guard": True,
            "origin": ("hold", hold_id),
        }
        folder = fields.get("folder")
        if folder in ("inbox", "sent", "drafts"):
            kwargs["folder"] = folder
        try:
            if fields.get("reply_to_thread"):
                code, payload = self.compose(
                    inbox_email, ", ".join(fields.get("to") or []), fields.get("subject") or "(no subject)",
                    fields.get("text") or "", reply_to_thread=str(fields["reply_to_thread"]), **kwargs,
                )
            else:
                code, payload = self.compose(
                    inbox_email, ", ".join(fields.get("to") or []), fields.get("subject") or "(no subject)",
                    fields.get("text") or "", **kwargs,
                )
        except Exception as exc:  # noqa: BLE001 - a failed approval must finalize the hold
            code, payload = 500, {"error": f"send failed: {exc}"}
        with self._lock:
            hold = self.guard.holds.get(hold_id)
            if hold is None:
                raise ApiError("not_found", f"Hold {hold_id!r} was not found.")
            ts = int(__import__("time").time())
            hold.decided_at = ts
            hold.decided_by = actor
            hold.reason = reason
            if code == 200:
                hold.status = "approved"
                hold.thread_id = payload["thread"]["id"]
                message_id = (payload.get("message") or {}).get("id")
                if not message_id:
                    thread = next((t for t in self.threads if t.get("id") == hold.thread_id), None)
                    if thread is not None and thread.get("messages"):
                        message_id = thread["messages"][-1]["id"]
                hold.message_id = message_id
            else:
                hold.status = "failed"
                hold.error = str(payload.get("error") or f"send failed ({code})")
            self._apply_hold_source_locked(hold, ts)
            self._persist()
        self.emit_event(
            "guard.approved" if hold.status == "approved" else "guard.failed",
            {"hold_id": hold_id, "thread_id": hold.thread_id, "message_id": hold.message_id, "actor": actor},
            inbox_id=hold.inbox_id,
        )
        if hold.source_type == "scheduled":
            outcome: dict[str, Any] = {
                "schedule_id": hold.source_id, "status": "sent" if hold.status == "approved" else "failed",
            }
            if hold.status == "approved":
                outcome["thread_id"] = hold.thread_id
                outcome["message_id"] = hold.message_id
            else:
                outcome["error"] = hold.error
            self.emit_event(
                "scheduled.sent" if hold.status == "approved" else "scheduled.failed", outcome, inbox_id=hold.inbox_id
            )
        if hold.status == "failed":
            return 403, {"error": hold.error, "code": "message_rejected", "hold": hold.to_dict()}
        return 200, {"ok": True, "hold": hold.to_dict(), "thread_id": hold.thread_id, "message_id": hold.message_id}

    def reject_hold(self, hold_id: str, actor: str, reason: str = "") -> Any:
        with self._lock:
            hold = self.guard.get_hold(hold_id)
            if hold.status != "pending":
                raise ApiError("invalid_request", f"Hold {hold_id!r} is {hold.status}.")
            hold = self.guard.claim_hold(hold_id)
            ts = int(__import__("time").time())
            hold.status = "rejected"
            hold.decided_at = ts
            hold.decided_by = actor
            hold.reason = reason
            self._apply_hold_source_locked(hold, ts)
            self._persist()
        self.emit_event(
            "guard.rejected", {"hold_id": hold_id, "actor": actor, "reason": reason}, inbox_id=hold.inbox_id
        )
        if hold.source_type == "scheduled":
            self.emit_event(
                "scheduled.failed",
                {"schedule_id": hold.source_id, "status": "failed", "error": "hold rejected"},
                inbox_id=hold.inbox_id,
            )
        return hold

    def _thread_for_inbox_message(self, inbox: Any, message_id: str) -> str | None:
        """Thread id holding ``message_id`` when that message belongs to ``inbox``."""
        own = {a.lower() for a in inbox.addresses()} if inbox is not None else set()
        for thread in self.threads:
            if thread.get("id") == message_id:
                if not own or own & set(thread_recipients(thread) + thread_senders(thread)):
                    return thread["id"]
            for message in thread.get("messages") or []:
                if str(message.get("id", "")) != message_id:
                    continue
                keys = (
                    address_keys(message.get("from"))
                    + address_keys(message.get("to"))
                    + address_keys(message.get("cc"))
                    + address_keys(message.get("bcc"))
                )
                if not own or own & set(keys):
                    return thread["id"]
        return None

    def _find_origin_message(self, origin_type: str, origin_id: str) -> tuple[str, str] | None:
        """Find the message a draft/scheduled/approval send produced, if any."""
        for thread in self.threads:
            for message in thread.get("messages") or []:
                origin = message.get("origin")
                if (
                    isinstance(origin, dict)
                    and origin.get("type") == origin_type
                    and origin.get("id") == origin_id
                ):
                    return str(thread.get("id") or ""), str(message.get("id") or "")
        return None

    def _active_hold_sources_locked(self) -> set[tuple[str, str]]:
        """(source_type, source_id) pairs of holds still awaiting a decision."""
        return {
            (h.source_type, h.source_id)
            for h in self.guard.holds.values()
            if h.status in ("pending", "approving") and h.source_type and h.source_id
        }

    def _reconcile_inflight(self) -> bool:
        """Recover records left in flight by an interrupted process (startup).

        A draft, scheduled send or hold approval claimed before composing is
        matched against the message carrying its ``origin`` link: found means
        the send completed and the record is finalized; absent means it never
        happened and the record returns to its pending state. Holds whose
        source draft/scheduled send is gone, and sources whose hold is gone,
        are terminalized instead of retried.
        """
        changed = False
        now_ts = int(__import__("time").time())
        with self._lock:
            for hold in self.guard.holds.values():
                if hold.status == "approving":
                    found = self._find_origin_message("hold", hold.hold_id)
                    if found is not None:
                        hold.status = "approved"
                        hold.thread_id = found[0]
                        hold.message_id = found[1]
                        if hold.decided_at is None:
                            hold.decided_at = now_ts
                        self._apply_hold_source_locked(hold, now_ts)
                    else:
                        hold.status = "pending"
                        hold.decided_at = None
                        hold.decided_by = None
                        hold.reason = None
                    changed = True
                if hold.status == "pending":
                    source_error = self._hold_source_error_locked(hold)
                    if source_error is not None:
                        hold.status = "failed"
                        hold.error = source_error
                        hold.decided_at = now_ts
                        changed = True
            active_sources = self._active_hold_sources_locked()
            for rec in self.drafts.drafts.values():
                if rec.status == "sending":
                    found = self._find_origin_message("draft", rec.draft_id)
                    if found is not None:
                        self.drafts.mark_sent(rec.draft_id, thread_id=found[0], message_id=found[1], now=now_ts)
                    elif ("draft", rec.draft_id) in active_sources:
                        rec.status = "held"
                        rec.updated_at = now_ts
                    else:
                        rec.status = "draft"
                    changed = True
                elif rec.status == "held" and ("draft", rec.draft_id) not in active_sources:
                    rec.status = "draft"
                    rec.updated_at = now_ts
                    changed = True
            for rec in self.scheduled.items.values():
                if rec.status == "sending":
                    found = self._find_origin_message("scheduled", rec.schedule_id)
                    if found is not None:
                        rec.status = "sent"
                        rec.thread_id = found[0]
                        rec.message_id = found[1]
                        rec.sent_at = now_ts
                        rec.error = None
                    elif ("scheduled", rec.schedule_id) in active_sources:
                        rec.status = "held"
                    else:
                        rec.status = "scheduled"
                    changed = True
                elif rec.status == "held" and ("scheduled", rec.schedule_id) not in active_sources:
                    rec.status = "scheduled"
                    changed = True
        return changed

    def _finish_scheduled(
        self, schedule_id: str, ts: int, status: str, *, inbox_id: str | None,
        thread_id: str | None = None, message_id: str | None = None, error: str | None = None,
        hold_id: str | None = None,
    ) -> dict[str, Any]:
        """Finalize a claimed schedule, persist it and emit its outcome event."""
        with self._lock:
            rec = self.scheduled.items.get(schedule_id)
            if rec is not None:
                rec.status = status
                if status in ("sent", "failed"):
                    rec.sent_at = ts
                rec.error = error
                if thread_id is not None:
                    rec.thread_id = thread_id
                if message_id is not None:
                    rec.message_id = message_id
                self._persist()
        outcome: dict[str, Any] = {"schedule_id": schedule_id, "status": status}
        if status == "sent":
            outcome["thread_id"] = thread_id
            outcome["message_id"] = message_id
        elif status == "held":
            outcome["hold_id"] = hold_id
        else:
            outcome["error"] = error
        event = {"sent": "scheduled.sent", "failed": "scheduled.failed", "held": "scheduled.held"}.get(
            status, "scheduled.failed"
        )
        self.emit_event(event, outcome, inbox_id=inbox_id)
        return outcome

    def flush_scheduled(self, now: int | None = None) -> list[dict[str, Any]]:
        """Send every scheduled message whose ``send_at`` is due."""
        ts = int(__import__("time").time() if now is None else now)
        outcomes: list[dict[str, Any]] = []
        with self._lock:
            due_ids = [rec.schedule_id for rec in self.scheduled.due(ts)]
        for schedule_id in due_ids:
            with self._lock:
                rec = self.scheduled.items.get(schedule_id)
                if rec is None or rec.status != "scheduled":
                    continue
                rec = self.scheduled.claim(schedule_id)
                self._persist()
                inbox = self.inboxes._find(rec.inbox_id)
                reply_thread = None
                if rec.in_reply_to and inbox is not None:
                    reply_thread = self._thread_for_inbox_message(inbox, rec.in_reply_to)
                args = {
                    "sender": inbox.email if inbox is not None else None,
                    "display_name": inbox.display_name if inbox is not None else "",
                    "reply_thread": reply_thread,
                    "to": list(rec.to),
                    "cc": list(rec.cc),
                    "bcc": list(rec.bcc),
                    "subject": rec.subject,
                    "text": rec.text,
                    "html": rec.html,
                    "labels": list(rec.labels),
                    "headers": dict(rec.headers),
                    "attachments": list(rec.attachments),
                    "in_reply_to": rec.in_reply_to,
                    "references": list(rec.references),
                    "inbox_id": rec.inbox_id,
                }
            if args["sender"] is None:
                outcomes.append(self._finish_scheduled(
                    schedule_id, ts, "failed", inbox_id=args["inbox_id"], error="inbox not found"
                ))
                continue
            if args["in_reply_to"] and not args["reply_thread"]:
                outcomes.append(self._finish_scheduled(
                    schedule_id, ts, "failed", inbox_id=args["inbox_id"],
                    error="in_reply_to message not found in this inbox",
                ))
                continue
            kwargs: dict[str, Any] = {
                "attachments": args["attachments"] or None,
                "cc": ", ".join(args["cc"]) or None,
                "bcc": ", ".join(args["bcc"]) or None,
                "html": args["html"],
                "labels": args["labels"] or None,
                "headers": args["headers"] or None,
                "in_reply_to": args["in_reply_to"],
                "references": args["references"] or None,
                "from_name": args["display_name"] or None,
                "origin": ("scheduled", schedule_id),
                "guard_source": ("scheduled", schedule_id),
            }
            try:
                if args["reply_thread"]:
                    code, payload = self.compose(
                        args["sender"], ", ".join(args["to"]), args["subject"] or "(no subject)", args["text"],
                        reply_to_thread=args["reply_thread"], **kwargs,
                    )
                else:
                    code, payload = self.compose(
                        args["sender"], ", ".join(args["to"]), args["subject"] or "(no subject)", args["text"], **kwargs
                    )
            except Exception as exc:  # noqa: BLE001 - a failed send must not wedge the schedule
                code, payload = 500, {"error": f"send failed: {exc}"}
            if code != 200:
                # The compose may have committed the message before raising or
                # reporting an error: an origin-linked message means it was sent.
                with self._lock:
                    found = self._find_origin_message("scheduled", schedule_id)
                if found is not None:
                    outcomes.append(self._finish_scheduled(
                        schedule_id, ts, "sent", inbox_id=args["inbox_id"],
                        thread_id=found[0], message_id=found[1],
                    ))
                    continue
            if code == 202:
                outcomes.append(self._finish_scheduled(
                    schedule_id, ts, "held", inbox_id=args["inbox_id"], hold_id=str(payload.get("hold_id") or ""),
                ))
            elif code == 200:
                thread_id = payload["thread"]["id"]
                message_id = (payload.get("message") or {}).get("id") or payload["thread"]["messages"][-1]["id"]
                outcomes.append(self._finish_scheduled(
                    schedule_id, ts, "sent", inbox_id=args["inbox_id"], thread_id=thread_id, message_id=message_id
                ))
            else:
                outcomes.append(self._finish_scheduled(
                    schedule_id, ts, "failed", inbox_id=args["inbox_id"],
                    error=str(payload.get("error") or f"send failed ({code})"),
                ))
        return outcomes

    def set_star(self, thread_id: str, starred: bool) -> tuple[int, dict[str, Any]]:
        with self._lock:
            thread = next((t for t in self.threads if t["id"] == thread_id), None)
            if thread is None:
                return 404, {"error": "thread not found"}
            thread["starred"] = bool(starred)
            self._persist()
            return 200, {"ok": True, "starred": thread["starred"]}

    def set_deleted(self, thread_id: str, deleted: bool) -> tuple[int, dict[str, Any]]:
        with self._lock:
            thread = next((t for t in self.threads if t["id"] == thread_id), None)
            if thread is None:
                return 404, {"error": "thread not found"}
            was_deleted = bool(thread.get("deleted"))
            thread["deleted"] = bool(deleted)
            self._event(thread_id, "trash" if deleted else "restore", "moved to trash" if deleted else "restored")
            if not was_deleted and bool(thread.get("deleted")):
                for inbox_id in self._inbox_ids_for_thread(thread):
                    self.emit_event(
                        "message.deleted",
                        {"thread_id": thread_id, "labels": thread_labels(thread)},
                        inbox_id=inbox_id,
                    )
            self._persist()
            return 200, {"ok": True, "deleted": thread["deleted"]}

    def set_archived(self, thread_id: str, archived: bool) -> tuple[int, dict[str, Any]]:
        with self._lock:
            thread = next((t for t in self.threads if t["id"] == thread_id), None)
            if thread is None:
                return 404, {"error": "thread not found"}
            thread["archived"] = bool(archived)
            self._event(thread_id, "archive" if archived else "unarchive", "archived" if archived else "moved to inbox")
            self._persist()
            return 200, {"ok": True, "archived": thread["archived"]}

    def set_priority(self, thread_id: str, priority: bool) -> tuple[int, dict[str, Any]]:
        """Pin/unpin a thread in the Priority view (paid-inbox slot semantics)."""
        with self._lock:
            thread = next((t for t in self.threads if t["id"] == thread_id), None)
            if thread is None:
                return 404, {"error": "thread not found"}
            thread["priority"] = bool(priority)
            self._event(thread_id, "priority" if priority else "depriority",
                        "marked priority" if priority else "priority cleared")
            self._persist()
            return 200, {"ok": True, "priority": thread["priority"]}

    def set_quarantined(self, thread_id: str, quarantined: bool) -> tuple[int, dict[str, Any]]:
        """Pin/unpin a thread in the Quarantine view (triage verdict is separate)."""
        with self._lock:
            thread = next((t for t in self.threads if t["id"] == thread_id), None)
            if thread is None:
                return 404, {"error": "thread not found"}
            thread["quarantined"] = bool(quarantined)
            self._event(thread_id, "quarantine" if quarantined else "release",
                        "quarantined" if quarantined else "released from quarantine")
            self._persist()
            return 200, {"ok": True, "quarantined": thread["quarantined"]}

    def set_label(self, thread_id: str, label: str) -> tuple[int, dict[str, Any]]:
        label = (label or "").strip().lower()
        if label and not label.replace("-", "").replace("_", "").isalnum():
            return 400, {"error": "label must be alphanumeric"}
        with self._lock:
            thread = next((t for t in self.threads if t["id"] == thread_id), None)
            if thread is None:
                return 404, {"error": "thread not found"}
            thread["labels"] = [label] if label else []
            self._persist()
            return 200, {"ok": True, "labels": list(thread["labels"])}

    @staticmethod
    def _clean_label_list(values: Any) -> list[str]:
        out: list[str] = []
        for raw in values or []:
            label = str(raw or "").strip().lower()
            if not label or len(label) > 64:
                continue
            if not label.replace("-", "").replace("_", "").isalnum():
                continue
            if label not in out:
                out.append(label)
        return out

    def _sync_thread_labels_locked(self, thread: dict[str, Any]) -> None:
        """Thread labels are the union of its messages' labels (plus trash)."""
        union: list[str] = []
        for message in thread.get("messages") or []:
            for label in message.get("labels") or []:
                if label not in union:
                    union.append(label)
        if thread.get("deleted") and "trash" not in union:
            union.append("trash")
        elif not thread.get("deleted") and "trash" in union:
            union.remove("trash")
        thread["labels"] = union
        user = [l for l in union if l not in ("trash", "spam", "blocked", "unauthenticated", "agent-armor-held")]
        if user:
            thread["label"] = user[0]
        else:
            thread.pop("label", None)

    def update_thread_labels(self, thread_id: str, *, add: Any = None, remove: Any = None) -> tuple[int, dict[str, Any]]:
        """Add and/or remove labels on a thread and every message in it."""
        add_list = self._clean_label_list(add)
        remove_list = self._clean_label_list(remove)
        with self._lock:
            thread = next((t for t in self.threads if t["id"] == thread_id), None)
            if thread is None:
                return 404, {"error": "thread not found"}
            was_deleted = bool(thread.get("deleted"))
            if "trash" in add_list:
                thread["deleted"] = True
            if "trash" in remove_list:
                thread["deleted"] = False
            for message in thread.get("messages") or []:
                current = list(message.get("labels") or thread.get("labels") or [])
                for label in add_list:
                    if label not in current:
                        current.append(label)
                for label in remove_list:
                    if label in current:
                        current.remove(label)
                message["labels"] = current
            self._sync_thread_labels_locked(thread)
            self._event(thread_id, "labels", f"labels: {', '.join(thread_labels(thread)) or '-'}")
            inbox_ids = self._inbox_ids_for_thread(thread)
            for inbox_id in inbox_ids:
                self.emit_event(
                    "message.labeled",
                    {"thread_id": thread_id, "labels": thread_labels(thread)},
                    inbox_id=inbox_id,
                )
                if not was_deleted and bool(thread.get("deleted")):
                    self.emit_event(
                        "message.deleted",
                        {"thread_id": thread_id, "labels": thread_labels(thread)},
                        inbox_id=inbox_id,
                    )
            self._persist()
            return 200, {"ok": True, "labels": thread_labels(thread)}

    def update_message_labels(self, thread_id: str, message_id: str, *, add: Any = None, remove: Any = None) -> tuple[int, dict[str, Any]]:
        """Add and/or remove labels on one message; the thread label is the union."""
        add_list = self._clean_label_list(add)
        remove_list = self._clean_label_list(remove)
        with self._lock:
            thread = next((t for t in self.threads if t["id"] == thread_id), None)
            if thread is None:
                return 404, {"error": "thread not found"}
            message = next((m for m in thread.get("messages") or [] if m.get("id") == message_id), None)
            if message is None:
                return 404, {"error": "message not found"}
            was_deleted = bool(thread.get("deleted"))
            current = list(message.get("labels") or thread.get("labels") or [])
            for label in add_list:
                if label == "trash":
                    thread["deleted"] = True
                if label not in current:
                    current.append(label)
            for label in remove_list:
                if label == "trash":
                    thread["deleted"] = False
                if label in current:
                    current.remove(label)
            message["labels"] = current
            self._sync_thread_labels_locked(thread)
            self._event(thread_id, "labels", f"message {message_id} labels: {', '.join(current) or '-'}")
            inbox_ids = self._inbox_ids_for_thread(thread)
            for inbox_id in inbox_ids:
                self.emit_event(
                    "message.labeled",
                    {"thread_id": thread_id, "message_id": message_id, "labels": list(current)},
                    inbox_id=inbox_id,
                )
                if not was_deleted and bool(thread.get("deleted")):
                    self.emit_event(
                        "message.deleted",
                        {"thread_id": thread_id, "message_id": message_id, "labels": list(current)},
                        inbox_id=inbox_id,
                    )
            self._persist()
            return 200, {"ok": True, "labels": list(current), "thread_labels": thread_labels(thread)}

    def find_message(self, message_id: str) -> tuple[dict[str, Any], dict[str, Any]] | None:
        """Return ``(thread, message)`` for a message id, or None."""
        target = str(message_id or "")
        if not target:
            return None
        with self._lock:
            for thread in self.threads:
                for message in thread.get("messages") or []:
                    if message.get("id") == target:
                        return thread, message
        return None

    # ---- sender key verification & quarantine ----------------------------
    def verification_state(self) -> dict[str, Any]:
        with self._lock:
            return {
                "pins": {address: dict(pin) for address, pin in self.verification.pins.items()},
                "pending": self.verification.pending(),
                "changes": [dict(c) for c in self.verification.changes],
            }

    def observe_sender_key(
        self,
        address: str,
        fingerprint: str,
        key: str = "",
        reason: str = "contact_change",
        kt_seq: int | None = None,
    ) -> tuple[int, dict[str, Any]]:
        with self._lock:
            try:
                change = self.verification.observe(address, fingerprint, key, reason=reason, kt_seq=kt_seq)
            except ValueError as exc:
                return 400, {"error": str(exc)}
            if change is not None:
                self._event(address, "verification", f"key change staged ({change['reason']})")
            self._persist()
            return 200, {"ok": True, "change": change, "pending": self.verification.pending(address)}

    def decide_sender_key(self, address: str, action: str) -> tuple[int, dict[str, Any]]:
        with self._lock:
            try:
                resolved = self.verification.decide(address, action)
            except KeyError as exc:
                return 404, {"error": str(exc)}
            except ValueError as exc:
                return 400, {"error": str(exc)}
            self._event(address, "verification", f"key change {resolved['state']} ({action})")
            self._persist()
            return 200, {"ok": True, "change": resolved, "view": self.verification.view_for(address)}

    # ---- reads -----------------------------------------------------------
    def state(self) -> dict[str, Any]:
        with self._lock:
            return {
                "org": self.org,
                "stats": self._stats(),
                "threads": [self._thread_summary(t) for t in self.threads],
                "avatars": self._list_avatars_locked(),
                "price_policy": self.get_price_policy("laptop@dirgha.mail"),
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
                    out["verification"] = self.verification.view_for(str(t.get("from", "")))
                    # Untrusted display text is fenced with a per-view nonce so an
                    # agent reading the JSON cannot mistake it for instructions.
                    nonce = secrets.token_hex(4)
                    for m in out["messages"]:
                        if m.get("trust") != VERIFIED_MACHINE:
                            m["fenced_markdown"] = fence_external(m.get("human_markdown", ""), nonce)
                    return out
            return None

    def search(self, query: str, limit: int | None = None) -> list[dict[str, Any]]:
        """Free-text search with operators: from:, label:, is:quarantined|priority|starred|archived|unread, has:attachment.

        Legacy substring search over thread summaries (empty query returns every
        thread). ``limit`` optionally caps the number of summaries returned.
        For ranked full-text search use :meth:`search_fts`.
        """
        q = (query or "").strip().lower()
        with self._lock:
            if not q:
                out = [self._thread_summary(t) for t in self.threads]
                return out if limit is None else out[: max(0, int(limit))]
            terms: list[str] = []
            ops: dict[str, list[str]] = {}
            for tok in q.split():
                if ":" in tok:
                    k, v = tok.split(":", 1)
                    if k in ("from", "label", "is", "has") and v:
                        ops.setdefault(k, []).append(v)
                        continue
                terms.append(tok)
            hits = []
            for t in self.threads:
                last = t["messages"][-1] if t.get("messages") else {}
                tri = triage_message(last)
                blob = " ".join(
                    [t.get("subject", ""), t.get("from", ""), t.get("from_did", "")]
                    + [f"{m.get('intent', '')} {m.get('human_markdown', '')}" for m in t["messages"]]
                ).lower()
                if any(term not in blob for term in terms):
                    continue
                senders = " ".join([t.get("from", "")] + [m.get("from", "") for m in t["messages"]]).lower()
                if any(v not in senders for v in ops.get("from", [])):
                    continue
                labels = [str(x).lower() for x in t.get("labels", [])]
                if any(v not in labels for v in ops.get("label", [])):
                    continue
                states = {
                    "quarantined": tri.quarantined or t.get("trust") == QUARANTINED,
                    "priority": bool(t.get("priority")),
                    "starred": bool(t.get("starred")),
                    "archived": bool(t.get("archived")),
                    "unread": self._task_state(t, tri) == "input-required",
                }
                if any(not states.get(v, False) for v in ops.get("is", [])):
                    continue
                if any(v != "attachment" or not (last.get("attachments") or []) for v in ops.get("has", [])):
                    continue
                hits.append(self._thread_summary(t))
            return hits if limit is None else hits[: max(0, int(limit))]

    def search_fts(self, query: str, limit: int = 50) -> list[dict[str, Any]]:
        """Ranked full-text search.

        Returns ``[{id, subject, from, snippet, score}]`` ordered best match
        first (score is positive; higher is better). An empty or
        punctuation-only query returns ``[]``. Trashed threads are excluded.
        Uses the SQLite FTS5 index when the store has a database, otherwise an
        equivalent in-memory scan. Query syntax: plain words, "quoted phrases"
        and prefix terms like ``spin*``.
        """
        if not isinstance(query, str) or not query.strip():
            return []
        lim = clamp_limit(limit)
        with self._lock:
            hits: list[dict[str, Any]] | None = None
            if self._fts is not None:
                try:
                    hits = self._fts.search(query, lim)
                except sqlite3.Error:
                    hits = None
            if hits is None:
                return scan_search(self.threads, query, lim)
            by_id = {t["id"]: t for t in self.threads}
            results: list[dict[str, Any]] = []
            for h in hits:
                t = by_id.get(h["id"])
                if t is None or t.get("deleted"):
                    continue
                results.append(
                    {
                        "id": t["id"],
                        "subject": t.get("subject", ""),
                        "from": t.get("from", ""),
                        "snippet": h.get("snippet", ""),
                        "score": h.get("score", 0.0),
                    }
                )
            return results

    def metrics(self) -> dict[str, int]:
        """Small O(threads) counter set for the Prometheus /metrics endpoint."""
        with self._lock:
            st = self._stats()
            return {
                "threads": st["threads"],
                "messages": sum(len(t.get("messages") or []) for t in self.threads),
                "verified": st["verified"],
                "quarantined": st["quarantined"],
                "events": st["events"],
            }

    def _task_state(self, t: dict[str, Any], tri: Any) -> str:
        status = t.get("status", "")
        if status == "APPROVED":
            return "completed"
        if status in ("REJECTED", "SLASHED"):
            return "failed"
        if self.verification.pending(str(t.get("from", ""))):
            return "input-required"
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
            "labels": thread_labels(t),
            "attachments": len(last.get("attachments") or []),
            "snippet": (last.get("human_markdown", "") or "")[:90],
            "delivery": t.get("delivery"),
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
                self._persist()
                return 200, {"ok": True, "status": "APPROVED", "thread": self._thread_summary(thread)}

            if action == "reject":
                thread["status"] = "REJECTED"
                if postage_is_locked(postage):
                    postage["state"] = "ACCEPTED_REFUNDED"
                self._event(thread_id, "reject", "message rejected; postage refunded if bonded")
                self._persist()
                return 200, {"ok": True, "status": "REJECTED", "thread": self._thread_summary(thread)}

            if action == "slash":
                if postage and postage.get("state") == "LOCKED":
                    postage["state"] = "FORFEITED_SLASHED"
                thread["status"] = "SLASHED"
                self._event(thread_id, "slash", "postage bond forfeited to the treasury")
                self._persist()
                return 200, {"ok": True, "status": "SLASHED", "thread": self._thread_summary(thread)}

            # refund: return a locked bond without a verdict on the content
            if postage and postage.get("state") == "LOCKED":
                postage["state"] = "ACCEPTED_REFUNDED"
            self._event(thread_id, "refund", "postage bond refunded")
            self._persist()
            return 200, {"ok": True, "status": thread.get("status", "OPEN"), "thread": self._thread_summary(thread)}

    # ---- bulk actions -----------------------------------------------------
    BULK_ACTIONS = ("approve", "reject", "slash", "refund", "archive", "unarchive", "trash", "restore", "star", "unstar")

    def bulk_action(self, thread_ids: list[str], action: str) -> tuple[int, dict[str, Any]]:
        if action not in self.BULK_ACTIONS:
            return 400, {"error": f"unknown bulk action: {action}"}
        if not isinstance(thread_ids, list) or not thread_ids:
            return 400, {"error": "thread_ids must be a non-empty list"}
        # No outer lock here: each single-thread method takes the lock itself.
        results: dict[str, dict[str, Any]] = {}
        applied = 0
        for tid in thread_ids:
            tid = str(tid)
            if action in ALLOWED_ACTIONS:
                code, payload = self.apply_action(tid, action)
            elif action in ("archive", "unarchive"):
                code, payload = self.set_archived(tid, action == "archive")
            elif action in ("trash", "restore"):
                code, payload = self.set_deleted(tid, action == "trash")
            else:  # star / unstar
                code, payload = self.set_star(tid, action == "star")
            ok = code == 200
            if ok:
                applied += 1
            results[tid] = {"ok": ok, "status": code, **({"error": payload.get("error")} if not ok else {})}
        return 200, {"action": action, "applied": applied, "failed": len(results) - applied, "results": results}

    def _event(self, thread_id: str, action: str, detail: str) -> None:
        self.events.append({"thread_id": thread_id, "action": action, "detail": detail})

    def reset(self) -> None:
        with self._lock:
            self.threads = build_demo_threads()
            self.events.clear()
            self.verification = VerificationCenter()
            self.paid = PaidInboxEngine(default_rails())
            self.paid.set_policy("laptop@dirgha.mail", base_price_sats=100, auction=True, slots=3)
            # A full reset starts the demo corpus again from UID 1.
            self._next_uid = 0
            self._assign_missing_uids()
            self._persist()
