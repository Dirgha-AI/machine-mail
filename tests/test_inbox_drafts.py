"""Drafts, scheduled sends and request idempotency."""
from __future__ import annotations

import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

from inbox.api_v1 import ApiV1, AuthContext
from inbox.drafts import (
    DraftStore,
    IdempotencyStore,
    ScheduledStore,
    request_fingerprint,
    start_scheduler,
)
from inbox.errors import ApiError
from inbox.server import InboxHTTPServer
from inbox.store import InboxStore


def _admin() -> AuthContext:
    return AuthContext(kind="admin", actor="test-admin")


class TestDraftStore(unittest.TestCase):
    def setUp(self) -> None:
        self.store = DraftStore()

    def _fields(self, **overrides):
        fields = {
            "to": ["customer@example.com"], "cc": [], "bcc": [], "subject": "Hello",
            "text": "Body", "html": None, "labels": [], "headers": {}, "attachments": [],
            "in_reply_to": None, "references": [],
        }
        fields.update(overrides)
        return fields

    def test_create_get_list_update_delete(self) -> None:
        rec, created = self.store.create("agent@dirgha.mail", self._fields())
        self.assertTrue(created)
        self.assertTrue(rec.draft_id.startswith("drf_"))
        self.assertEqual(rec.status, "draft")
        self.assertIs(self.store.get(rec.draft_id), rec)
        other, _ = self.store.create("other@dirgha.mail", self._fields())
        items, more = self.store.list("agent@dirgha.mail")
        self.assertEqual([d.draft_id for d in items], [rec.draft_id])
        self.assertFalse(more)
        updated = self.store.update(rec.draft_id, {"subject": "Updated", "to": ["b@example.com"]})
        self.assertEqual(updated.subject, "Updated")
        self.assertEqual(updated.to, ["b@example.com"])
        with self.assertRaises(ApiError) as ctx:
            self.store.update(rec.draft_id, {})
        self.assertEqual(ctx.exception.code, "invalid_request")
        with self.assertRaises(ApiError) as ctx:
            self.store.update(rec.draft_id, {"bogus": 1})
        self.assertEqual(ctx.exception.code, "invalid_parameter")
        self.store.delete(rec.draft_id)
        with self.assertRaises(ApiError) as ctx:
            self.store.get(rec.draft_id)
        self.assertEqual(ctx.exception.code, "not_found")
        self.assertEqual(self.store.get(other.draft_id).inbox_id, "other@dirgha.mail")

    def test_client_id_idempotency(self) -> None:
        fields = self._fields()
        first, created = self.store.create("agent@dirgha.mail", fields, client_id="d1")
        self.assertTrue(created)
        again, created2 = self.store.create("agent@dirgha.mail", fields, client_id="d1")
        self.assertFalse(created2)
        self.assertEqual(again.draft_id, first.draft_id)
        with self.assertRaises(ApiError) as ctx:
            self.store.create("agent@dirgha.mail", self._fields(subject="Other"), client_id="d1")
        self.assertEqual(ctx.exception.status, 409)

    def test_mark_sent_blocks_updates(self) -> None:
        rec, _ = self.store.create("agent@dirgha.mail", self._fields())
        sent = self.store.mark_sent(rec.draft_id, thread_id="t1", message_id="m1", now=500)
        self.assertEqual(sent.status, "sent")
        self.assertEqual(sent.sent_at, 500)
        self.assertEqual(sent.sent_thread_id, "t1")
        self.assertEqual(sent.sent_message_id, "m1")
        with self.assertRaises(ApiError) as ctx:
            self.store.update(rec.draft_id, {"subject": "x"})
        self.assertEqual(ctx.exception.code, "conflict")
        items, _ = self.store.list("agent@dirgha.mail")
        self.assertEqual(items, [])

    def test_roundtrip(self) -> None:
        rec, _ = self.store.create("agent@dirgha.mail", self._fields(labels=["support"]))
        restored = DraftStore.from_dict(self.store.to_dict())
        got = restored.get(rec.draft_id)
        self.assertEqual(got.subject, "Hello")
        self.assertEqual(got.labels, ["support"])
        self.assertEqual(got.to, ["customer@example.com"])


class TestScheduledStore(unittest.TestCase):
    def setUp(self) -> None:
        self.store = ScheduledStore()

    def _fields(self, **overrides):
        fields = {
            "to": ["customer@example.com"], "cc": [], "bcc": [], "subject": "Later",
            "text": "Body", "html": None, "labels": [], "headers": {}, "attachments": [],
            "in_reply_to": None, "references": [],
        }
        fields.update(overrides)
        return fields

    def test_schedule_due_cancel(self) -> None:
        rec, created = self.store.schedule("agent@dirgha.mail", self._fields(), send_at=1000, now=100)
        self.assertTrue(created)
        self.assertEqual(rec.status, "scheduled")
        self.assertEqual(self.store.due(now=999), [])
        self.assertEqual([r.schedule_id for r in self.store.due(now=1000)], [rec.schedule_id])
        cancelled = self.store.cancel(rec.schedule_id, now=200)
        self.assertEqual(cancelled.status, "cancelled")
        self.assertEqual(self.store.due(now=2000), [])
        with self.assertRaises(ApiError) as ctx:
            self.store.cancel(rec.schedule_id)
        self.assertEqual(ctx.exception.code, "invalid_request")
        with self.assertRaises(ApiError) as ctx:
            self.store.get("sch_missing")
        self.assertEqual(ctx.exception.code, "not_found")

    def test_client_id_idempotency(self) -> None:
        first, created = self.store.schedule("agent@dirgha.mail", self._fields(), send_at=1000, client_id="s1")
        self.assertTrue(created)
        again, created2 = self.store.schedule("agent@dirgha.mail", self._fields(), send_at=1000, client_id="s1")
        self.assertFalse(created2)
        self.assertEqual(again.schedule_id, first.schedule_id)
        with self.assertRaises(ApiError) as ctx:
            self.store.schedule("agent@dirgha.mail", self._fields(), send_at=2000, client_id="s1")
        self.assertEqual(ctx.exception.status, 409)

    def test_roundtrip(self) -> None:
        rec, _ = self.store.schedule("agent@dirgha.mail", self._fields(), send_at=1000)
        restored = ScheduledStore.from_dict(self.store.to_dict())
        got = restored.get(rec.schedule_id)
        self.assertEqual(got.send_at, 1000)
        self.assertEqual(got.subject, "Later")


class TestIdempotencyStore(unittest.TestCase):
    def test_lookup_store_conflict_expiry(self) -> None:
        store = IdempotencyStore()
        fp = request_fingerprint("POST", "/api/v1/inboxes", {"email": "a@dirgha.mail"})
        self.assertIsNone(store.lookup("admin", "k1", fp, now=100))
        store.store("admin", "k1", fp, 201, {"ok": True}, now=100)
        self.assertEqual(store.lookup("admin", "k1", fp, now=200), (201, {"ok": True}))
        other = request_fingerprint("POST", "/api/v1/inboxes", {"email": "b@dirgha.mail"})
        with self.assertRaises(ApiError) as ctx:
            store.lookup("admin", "k1", other, now=200)
        self.assertEqual(ctx.exception.code, "idempotency_conflict")
        # Different actor does not see the entry.
        self.assertIsNone(store.lookup("api_key:other", "k1", fp, now=200))
        restored = IdempotencyStore.from_dict(store.to_dict())
        self.assertEqual(restored.lookup("admin", "k1", fp, now=200), (201, {"ok": True}))
        # Expires after 24 hours.
        self.assertIsNone(store.lookup("admin", "k1", fp, now=100 + 24 * 3600 + 1))


    def test_reserve_publish_release(self) -> None:
        store = IdempotencyStore()
        fp = request_fingerprint("POST", "/x", {"a": 1})
        other = request_fingerprint("POST", "/x", {"a": 2})
        self.assertEqual(store.reserve("admin", "k", fp, now=100), ("reserved", None))
        self.assertEqual(store.reserve("admin", "k", fp, now=100), ("pending", None))
        with self.assertRaises(ApiError) as ctx:
            store.reserve("admin", "k", other, now=100)
        self.assertEqual(ctx.exception.code, "idempotency_conflict")
        store.publish("admin", "k", fp, 200, {"ok": True}, now=100)
        self.assertEqual(store.reserve("admin", "k", fp, now=100), ("replay", (200, {"ok": True})))
        self.assertEqual(store.reserve("admin", "k2", fp, now=100), ("reserved", None))
        store.release("admin", "k2", fp)
        self.assertEqual(store.reserve("admin", "k2", fp, now=100), ("reserved", None))
        results: list[str] = []
        barrier = threading.Barrier(8)

        def worker() -> None:
            barrier.wait()
            results.append(store.reserve("admin", "race", fp, now=100)[0])

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(results.count("reserved"), 1)
        self.assertEqual(results.count("pending"), 7)


class TestStoreScheduled(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InboxStore()
        self.store.inboxes.create_inbox(email="agent@dirgha.mail")

    def _fields(self, **overrides):
        fields = {
            "to": ["customer@example.com"], "cc": [], "bcc": [], "subject": "Later",
            "text": "Body", "html": None, "labels": [], "headers": {}, "attachments": [],
            "in_reply_to": None, "references": [],
        }
        fields.update(overrides)
        return fields

    def test_flush_sends_due_messages(self) -> None:
        rec, _ = self.store.scheduled.schedule("agent@dirgha.mail", self._fields(), send_at=1000, now=100)
        self.assertEqual(self.store.flush_scheduled(now=999), [])
        outcomes = self.store.flush_scheduled(now=1000)
        self.assertEqual(len(outcomes), 1)
        self.assertEqual(outcomes[0]["status"], "sent")
        self.assertEqual(rec.status, "sent")
        self.assertIsNotNone(rec.thread_id)
        self.assertIsNotNone(rec.message_id)
        thread = self.store.thread(rec.thread_id)
        self.assertEqual(thread["folder"], "sent")
        self.assertEqual(thread["subject"], "Later")
        self.assertIn("scheduled.sent", [e["type"] for e in self.store.webhooks.events])
        # A second flush does not resend.
        self.assertEqual(self.store.flush_scheduled(now=2000), [])

    def test_scheduled_reply_appends_to_thread(self) -> None:
        code, inbound = self.store.compose("friend@example.com", "agent@dirgha.mail", "Hi", "body", folder="inbox")
        self.assertEqual(code, 200)
        tid = inbound["thread"]["id"]
        mid = inbound["message"]["id"]
        rec, _ = self.store.scheduled.schedule(
            "agent@dirgha.mail", self._fields(to=["friend@example.com"], subject="Re: Hi", in_reply_to=mid),
            send_at=1000, now=100,
        )
        outcomes = self.store.flush_scheduled(now=1000)
        self.assertEqual(outcomes[0]["status"], "sent")
        self.assertEqual(rec.thread_id, tid)
        thread = self.store.thread(tid)
        self.assertTrue(thread.get("replied"))
        self.assertEqual(len(thread["messages"]), 2)

    def test_blocked_scheduled_send_fails(self) -> None:
        self.store.lists.add("send", "block", "competitor.com")
        rec, _ = self.store.scheduled.schedule(
            "agent@dirgha.mail", self._fields(to=["ceo@competitor.com"]), send_at=1000, now=100
        )
        outcomes = self.store.flush_scheduled(now=1000)
        self.assertEqual(outcomes[0]["status"], "failed")
        self.assertEqual(rec.status, "failed")
        self.assertIn("blocked", rec.error or "")
        self.assertIn("scheduled.failed", [e["type"] for e in self.store.webhooks.events])

    def test_local_recipient_outbound_policy(self) -> None:
        self.store.inboxes.create_inbox(email="other@dirgha.mail")
        self.store.inboxes.create_inbox(email="third@dirgha.mail")
        self.store.lists.add("send", "block", "other@dirgha.mail", reason="policy")
        code, payload = self.store.compose("agent@dirgha.mail", "other@dirgha.mail", "Hi", "body")
        self.assertEqual(code, 403)
        self.assertEqual(payload["code"], "message_rejected")
        rec, _ = self.store.scheduled.schedule(
            "agent@dirgha.mail", self._fields(to=["other@dirgha.mail"]), send_at=1000, now=100
        )
        outcomes = self.store.flush_scheduled(now=1000)
        self.assertEqual(outcomes[0]["status"], "failed")
        self.assertIn("blocked", rec.error or "")
        self.store.inboxes.update_inbox("third@dirgha.mail", {"deactivated": True})
        code, payload = self.store.compose("third@dirgha.mail", "agent@dirgha.mail", "Hi", "body")
        self.assertEqual(code, 403)
        self.assertEqual(payload["code"], "inbox_deactivated")
        rec, _ = self.store.scheduled.schedule(
            "third@dirgha.mail", self._fields(to=["agent@dirgha.mail"]), send_at=1000, now=100
        )
        outcomes = self.store.flush_scheduled(now=1000)
        self.assertEqual(outcomes[0]["status"], "failed")
        self.assertIn("deactivated", rec.error or "")

    def test_reply_bcc_checked_against_send_lists(self) -> None:
        code, inbound = self.store.compose("friend@example.com", "agent@dirgha.mail", "Hi", "body", folder="inbox")
        self.assertEqual(code, 200)
        tid = inbound["thread"]["id"]
        self.store.lists.add("send", "block", "hidden@competitor.com")
        code, payload = self.store.compose(
            "agent@dirgha.mail", "friend@example.com", "Re: Hi", "body",
            reply_to_thread=tid, bcc="hidden@competitor.com",
        )
        self.assertEqual(code, 403)
        self.assertEqual(payload["code"], "message_rejected")
        self.assertEqual(len(self.store.thread(tid)["messages"]), 1)

    def test_missing_inbox_failure_emits_event(self) -> None:
        rec, _ = self.store.scheduled.schedule("ghost@dirgha.mail", self._fields(), send_at=1000, now=100)
        outcomes = self.store.flush_scheduled(now=1000)
        self.assertEqual(outcomes[0]["status"], "failed")
        self.assertEqual(rec.status, "failed")
        self.assertEqual(rec.error, "inbox not found")
        self.assertIn("scheduled.failed", [e["type"] for e in self.store.webhooks.events])

    def test_scheduled_reply_missing_thread_fails(self) -> None:
        rec, _ = self.store.scheduled.schedule(
            "agent@dirgha.mail", self._fields(in_reply_to="m-missing"), send_at=1000, now=100
        )
        outcomes = self.store.flush_scheduled(now=1000)
        self.assertEqual(outcomes[0]["status"], "failed")
        self.assertEqual(rec.status, "failed")
        self.assertIn("in_reply_to", rec.error or "")
        self.assertIn("scheduled.failed", [e["type"] for e in self.store.webhooks.events])

    def test_concurrent_flush_sends_once(self) -> None:
        rec, _ = self.store.scheduled.schedule(
            "agent@dirgha.mail", self._fields(subject="Once"), send_at=1000, now=100
        )
        original_compose = self.store.compose
        entered = threading.Event()
        release = threading.Event()

        def slow_compose(*args, **kwargs):
            entered.set()
            release.wait(2.0)
            return original_compose(*args, **kwargs)

        self.store.compose = slow_compose  # type: ignore[method-assign]
        batches: list[list[dict]] = []

        def worker() -> None:
            batches.append(self.store.flush_scheduled(now=1000))

        first = threading.Thread(target=worker)
        first.start()
        self.assertTrue(entered.wait(2.0))
        second = threading.Thread(target=worker)
        second.start()
        second.join(2.0)
        release.set()
        first.join(2.0)
        self.store.compose = original_compose  # type: ignore[method-assign]
        self.assertEqual(rec.status, "sent")
        self.assertEqual(len([b for b in batches if b]), 1)
        self.assertEqual(len([t for t in self.store.threads if t.get("subject") == "Once"]), 1)

    def test_scheduler_starts_when_restored_schedules_exist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "inbox.db")
            store = InboxStore(db_path=db)
            store.inboxes.create_inbox(email="agent@dirgha.mail")
            store.scheduled.schedule("agent@dirgha.mail", self._fields(), send_at=10**12)
            store._persist()
            self.assertFalse(getattr(store, "_scheduler_started", False))
            store.close()
            reopened = InboxStore(db_path=db)
            try:
                self.assertTrue(getattr(reopened, "_scheduler_started", False))
                before = threading.active_count()
                start_scheduler(reopened)
                self.assertEqual(threading.active_count(), before)
            finally:
                reopened.close()

    def test_drafts_scheduled_and_idempotency_survive_reopen(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "inbox.db")
            store = InboxStore(db_path=db)
            store.inboxes.create_inbox(email="agent@dirgha.mail")
            draft, _ = store.drafts.create("agent@dirgha.mail", self._fields())
            sched, _ = store.scheduled.schedule("agent@dirgha.mail", self._fields(), send_at=10**12)
            fp = request_fingerprint("POST", "/x", {})
            store.idempotency.store("admin", "k", fp, 200, {"ok": True})
            store._persist()
            store.close()
            reopened = InboxStore(db_path=db)
            self.assertEqual(reopened.drafts.get(draft.draft_id).subject, "Later")
            self.assertEqual(reopened.scheduled.get(sched.schedule_id).send_at, 10**12)
            self.assertEqual(reopened.idempotency.lookup("admin", "k", fp), (200, {"ok": True}))
            reopened.close()


    def test_reconcile_draft_sending_with_and_without_message(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "inbox.db")
            store = InboxStore(db_path=db)
            store.inboxes.create_inbox(email="agent@dirgha.mail")
            sent_draft, _ = store.drafts.create("agent@dirgha.mail", self._fields())
            lost_draft, _ = store.drafts.create("agent@dirgha.mail", self._fields(subject="Lost"))
            store.drafts.claim(sent_draft.draft_id)
            store.drafts.claim(lost_draft.draft_id)
            code, payload = store.compose(
                "agent@dirgha.mail", "customer@example.com", "Later", "Body",
                origin=("draft", sent_draft.draft_id),
            )
            self.assertEqual(code, 200)
            self.assertEqual(payload["message"]["origin"], {"type": "draft", "id": sent_draft.draft_id})
            store._persist()
            store.close()
            reopened = InboxStore(db_path=db)
            try:
                recovered = reopened.drafts.get(sent_draft.draft_id)
                self.assertEqual(recovered.status, "sent")
                self.assertEqual(recovered.sent_thread_id, payload["thread"]["id"])
                self.assertEqual(recovered.sent_message_id, payload["message"]["id"])
                self.assertEqual(reopened.drafts.get(lost_draft.draft_id).status, "draft")
                self.assertEqual(len(reopened.threads), len(store.threads))
            finally:
                reopened.close()

    def test_interrupted_scheduled_send_is_reconciled_on_restart(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "inbox.db")
            store = InboxStore(db_path=db)
            store.inboxes.create_inbox(email="agent@dirgha.mail")
            rec, _ = store.scheduled.schedule("agent@dirgha.mail", self._fields(), send_at=1000, now=100)

            def crash(*args, **kwargs):
                raise KeyboardInterrupt

            original = store._finish_scheduled
            store._finish_scheduled = crash  # type: ignore[method-assign]
            with self.assertRaises(KeyboardInterrupt):
                store.flush_scheduled(now=1000)
            store._finish_scheduled = original  # type: ignore[method-assign]
            self.assertEqual(store.scheduled.get(rec.schedule_id).status, "sending")
            found = store._find_origin_message("scheduled", rec.schedule_id)
            self.assertIsNotNone(found)
            store.close()
            reopened = InboxStore(db_path=db)
            try:
                recovered = reopened.scheduled.get(rec.schedule_id)
                self.assertEqual(recovered.status, "sent")
                self.assertEqual(recovered.thread_id, found[0])
                self.assertEqual(recovered.message_id, found[1])
                self.assertIsNotNone(recovered.sent_at)
                self.assertEqual(len(reopened.threads), len(store.threads))
                self.assertEqual(
                    sum(1 for t in reopened.threads for m in t.get("messages") or []
                        if m.get("origin") == {"type": "scheduled", "id": rec.schedule_id}),
                    1,
                )
            finally:
                reopened.close()

    def test_post_commit_exception_finalizes_scheduled_as_sent(self) -> None:
        rec, _ = self.store.scheduled.schedule("agent@dirgha.mail", self._fields(), send_at=1000, now=100)
        original_compose = self.store.compose

        def compose_then_raise(*args, **kwargs):
            original_compose(*args, **kwargs)
            raise RuntimeError("boom after commit")

        self.store.compose = compose_then_raise  # type: ignore[method-assign]
        outcomes = self.store.flush_scheduled(now=1000)
        self.store.compose = original_compose  # type: ignore[method-assign]
        self.assertEqual(len(outcomes), 1)
        self.assertEqual(outcomes[0]["status"], "sent")
        sent = self.store.scheduled.get(rec.schedule_id)
        self.assertEqual(sent.status, "sent")
        self.assertEqual(sent.thread_id, outcomes[0]["thread_id"])
        self.assertEqual(sent.message_id, outcomes[0]["message_id"])
        self.assertEqual(self.store.flush_scheduled(now=1000), [])
        # A compose that commits and then reports an error is also finalized as sent.
        rec2, _ = self.store.scheduled.schedule("agent@dirgha.mail", self._fields(subject="Second"), send_at=1000, now=100)

        def compose_then_fail(*args, **kwargs):
            original_compose(*args, **kwargs)
            return 500, {"error": "late failure"}

        self.store.compose = compose_then_fail  # type: ignore[method-assign]
        outcomes = self.store.flush_scheduled(now=1000)
        self.store.compose = original_compose  # type: ignore[method-assign]
        self.assertEqual(outcomes[0]["status"], "sent")
        self.assertEqual(self.store.scheduled.get(rec2.schedule_id).status, "sent")

    def test_interrupted_scheduled_claim_returns_to_scheduled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "inbox.db")
            store = InboxStore(db_path=db)
            store.inboxes.create_inbox(email="agent@dirgha.mail")
            rec, _ = store.scheduled.schedule("agent@dirgha.mail", self._fields(), send_at=1000, now=100)

            def crash(*args, **kwargs):
                raise KeyboardInterrupt

            store.compose = crash  # type: ignore[method-assign]
            with self.assertRaises(KeyboardInterrupt):
                store.flush_scheduled(now=1000)
            self.assertEqual(store.scheduled.get(rec.schedule_id).status, "sending")
            store.close()
            reopened = InboxStore(db_path=db)
            try:
                self.assertEqual(reopened.scheduled.get(rec.schedule_id).status, "scheduled")
                self.assertIsNone(reopened._find_origin_message("scheduled", rec.schedule_id))
            finally:
                reopened.close()


class TestDraftsApiV1(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InboxStore()
        self.store.inboxes.create_inbox(email="agent@dirgha.mail")
        self.store.inboxes.create_inbox(email="other@dirgha.mail")
        self.api = ApiV1(self.store)

    def _call(self, method: str, path: str, body: dict | None = None, auth: AuthContext | None = None, query: dict | None = None, headers: dict | None = None):
        return self.api.handle(method, path, query or {}, body or {}, auth or _admin(), headers)

    def _key(self, permissions: dict | None = None, scope: dict | None = None) -> AuthContext:
        rec, token = self.store.inboxes.create_api_key(name="k", scope=scope or {"kind": "org"}, permissions=permissions)
        assert token is not None
        return AuthContext(kind="api_key", key=rec, actor="api_key:k")

    def test_draft_crud_and_send(self) -> None:
        status, draft, _ = self._call(
            "POST", "/api/v1/inboxes/agent@dirgha.mail/drafts",
            {"to": ["customer@example.com"], "subject": "Hello", "text": "Body", "labels": ["support"]},
        )
        self.assertEqual(status, 201)
        did = draft["draft_id"]
        self.assertEqual(draft["status"], "draft")
        _, listing, _ = self._call("GET", "/api/v1/inboxes/agent@dirgha.mail/drafts")
        self.assertEqual(listing["count"], 1)
        _, got, _ = self._call("GET", f"/api/v1/inboxes/agent@dirgha.mail/drafts/{did}")
        self.assertEqual(got["subject"], "Hello")
        _, updated, _ = self._call(
            "PATCH", f"/api/v1/inboxes/agent@dirgha.mail/drafts/{did}", {"subject": "Updated"}
        )
        self.assertEqual(updated["subject"], "Updated")
        status, sent, _ = self._call("POST", f"/api/v1/inboxes/agent@dirgha.mail/drafts/{did}/send")
        self.assertEqual(status, 200)
        self.assertEqual(sent["draft"]["status"], "sent")
        self.assertEqual(sent["message"]["subject"], "Updated")
        self.assertEqual(sent["message"]["to"], ["customer@example.com"])
        self.assertEqual(sent["message"]["labels"], ["support"])
        self.assertEqual(sent["thread_id"], sent["draft"]["sent_thread_id"])
        with self.assertRaises(ApiError) as ctx:
            self._call("POST", f"/api/v1/inboxes/agent@dirgha.mail/drafts/{did}/send")
        self.assertEqual(ctx.exception.status, 409)
        _, listing, _ = self._call("GET", "/api/v1/inboxes/agent@dirgha.mail/drafts")
        self.assertEqual(listing["count"], 0)
        # Delete a fresh draft.
        _, draft2, _ = self._call("POST", "/api/v1/inboxes/agent@dirgha.mail/drafts", {"subject": "Trash me"})
        _, deleted, _ = self._call("DELETE", f"/api/v1/inboxes/agent@dirgha.mail/drafts/{draft2['draft_id']}")
        self.assertTrue(deleted["ok"])
        with self.assertRaises(ApiError) as ctx:
            self._call("GET", f"/api/v1/inboxes/agent@dirgha.mail/drafts/{draft2['draft_id']}")
        self.assertEqual(ctx.exception.status, 404)

    def test_draft_send_validation_and_reply(self) -> None:
        _, empty, _ = self._call("POST", "/api/v1/inboxes/agent@dirgha.mail/drafts", {"subject": "No recipients"})
        with self.assertRaises(ApiError) as ctx:
            self._call("POST", f"/api/v1/inboxes/agent@dirgha.mail/drafts/{empty['draft_id']}/send")
        self.assertEqual(ctx.exception.code, "invalid_parameter")
        code, inbound = self.store.compose("friend@example.com", "agent@dirgha.mail", "Hi", "body", folder="inbox")
        self.assertEqual(code, 200)
        mid = inbound["message"]["id"]
        _, draft, _ = self._call(
            "POST", "/api/v1/inboxes/agent@dirgha.mail/drafts",
            {"to": ["friend@example.com"], "subject": "Re: Hi", "text": "Reply body", "in_reply_to": mid},
        )
        _, sent, _ = self._call("POST", f"/api/v1/inboxes/agent@dirgha.mail/drafts/{draft['draft_id']}/send")
        self.assertEqual(sent["thread_id"], inbound["thread"]["id"])
        self.assertEqual(sent["message"]["in_reply_to"], mid)
        # A draft with a restricted label needs the label permission.
        reader = self._key({"draft_read": True, "draft_create": True})
        with self.assertRaises(ApiError) as ctx:
            self._call("POST", "/api/v1/inboxes/agent@dirgha.mail/drafts", {"subject": "x", "labels": ["spam"]}, auth=reader)
        self.assertEqual(ctx.exception.code, "missing_permission")

    def test_draft_permissions_and_scoping(self) -> None:
        _, draft, _ = self._call("POST", "/api/v1/inboxes/agent@dirgha.mail/drafts", {"subject": "Mine"})
        reader = self._key({"draft_read": True})
        status, _, _ = self._call("GET", "/api/v1/inboxes/agent@dirgha.mail/drafts", auth=reader)
        self.assertEqual(status, 200)
        for method, path, body in (
            ("POST", "/api/v1/inboxes/agent@dirgha.mail/drafts", {"subject": "x"}),
            ("PATCH", f"/api/v1/inboxes/agent@dirgha.mail/drafts/{draft['draft_id']}", {"subject": "y"}),
            ("DELETE", f"/api/v1/inboxes/agent@dirgha.mail/drafts/{draft['draft_id']}", None),
            ("POST", f"/api/v1/inboxes/agent@dirgha.mail/drafts/{draft['draft_id']}/send", None),
        ):
            with self.assertRaises(ApiError) as ctx:
                self._call(method, path, body, auth=reader)
            self.assertEqual(ctx.exception.code, "missing_permission", path)
        scoped = self._key({"draft_read": True}, scope={"kind": "inbox", "inbox_id": "other@dirgha.mail"})
        with self.assertRaises(ApiError) as ctx:
            self._call("GET", f"/api/v1/inboxes/agent@dirgha.mail/drafts/{draft['draft_id']}", auth=scoped)
        self.assertEqual(ctx.exception.code, "forbidden")
        # A draft from another inbox is not found through this inbox.
        _, other_draft, _ = self._call("POST", "/api/v1/inboxes/other@dirgha.mail/drafts", {"subject": "Other"})
        with self.assertRaises(ApiError) as ctx:
            self._call("GET", f"/api/v1/inboxes/agent@dirgha.mail/drafts/{other_draft['draft_id']}")
        self.assertEqual(ctx.exception.status, 404)

    def test_draft_client_id_idempotency(self) -> None:
        body = {"to": ["customer@example.com"], "subject": "Once", "text": "Body", "client_id": "draft-1"}
        status, first, _ = self._call("POST", "/api/v1/inboxes/agent@dirgha.mail/drafts", body)
        self.assertEqual(status, 201)
        status, again, _ = self._call("POST", "/api/v1/inboxes/agent@dirgha.mail/drafts", body)
        self.assertEqual(status, 200)
        self.assertEqual(again["draft_id"], first["draft_id"])
        with self.assertRaises(ApiError) as ctx:
            self._call("POST", "/api/v1/inboxes/agent@dirgha.mail/drafts", {**body, "subject": "Changed"})
        self.assertEqual(ctx.exception.status, 409)

    def test_scheduled_send_routes(self) -> None:
        future = int(time.time()) + 3600
        status, result, _ = self._call(
            "POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send",
            {"to": "customer@example.com", "subject": "Later", "text": "Body", "send_at": future},
        )
        self.assertEqual(status, 202)
        sid = result["scheduled_send_id"]
        self.assertEqual(result["status"], "scheduled")
        self.assertEqual(result["send_at"], future)
        _, listing, _ = self._call("GET", "/api/v1/inboxes/agent@dirgha.mail/scheduled")
        self.assertEqual(listing["count"], 1)
        _, got, _ = self._call("GET", f"/api/v1/inboxes/agent@dirgha.mail/scheduled/{sid}")
        self.assertEqual(got["schedule_id"], sid)
        _, cancelled, _ = self._call("DELETE", f"/api/v1/inboxes/agent@dirgha.mail/scheduled/{sid}")
        self.assertEqual(cancelled["scheduled"]["status"], "cancelled")
        with self.assertRaises(ApiError) as ctx:
            self._call("DELETE", f"/api/v1/inboxes/agent@dirgha.mail/scheduled/{sid}")
        self.assertEqual(ctx.exception.code, "invalid_request")
        for bad in (int(time.time()) - 10, int(time.time()) + 400 * 24 * 3600, "not-a-date"):
            with self.assertRaises(ApiError) as ctx:
                self._call(
                    "POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send",
                    {"to": "customer@example.com", "subject": "x", "text": "y", "send_at": bad},
                )
            self.assertEqual(ctx.exception.code, "invalid_parameter", str(bad))
        # Scheduled send with client_id is idempotent.
        body = {"to": "customer@example.com", "subject": "Once", "text": "Body", "send_at": future, "client_id": "sched-1"}
        status, first, _ = self._call("POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send", body)
        self.assertEqual(status, 202)
        status, again, _ = self._call("POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send", body)
        self.assertEqual(status, 202)
        self.assertEqual(again["scheduled_send_id"], first["scheduled_send_id"])
        # Flushing due sends delivers the message.
        outcomes = self.store.flush_scheduled(now=future + 1)
        self.assertEqual([o["status"] for o in outcomes], ["sent"])
        _, got, _ = self._call("GET", f"/api/v1/inboxes/agent@dirgha.mail/scheduled/{first['scheduled_send_id']}")
        self.assertEqual(got["status"], "sent")
        self.assertIsNotNone(got["thread_id"])

    def test_scheduled_reply_preserves_threading(self) -> None:
        code, inbound = self.store.compose("friend@example.com", "agent@dirgha.mail", "Hi", "body", folder="inbox")
        self.assertEqual(code, 200)
        mid = inbound["message"]["id"]
        future = int(time.time()) + 3600
        status, result, _ = self._call(
            "POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send",
            {"to": "friend@example.com", "subject": "Re: Hi", "text": "Later reply", "send_at": future,
             "in_reply_to": mid, "references": [mid]},
        )
        self.assertEqual(status, 202)
        self.assertEqual(result["scheduled"]["in_reply_to"], mid)
        self.assertEqual(result["scheduled"]["references"], [mid])
        outcomes = self.store.flush_scheduled(now=future + 1)
        self.assertEqual(outcomes[0]["status"], "sent")
        self.assertEqual(outcomes[0]["thread_id"], inbound["thread"]["id"])
        thread = self.store.thread(inbound["thread"]["id"])
        self.assertEqual(len(thread["messages"]), 2)
        self.assertEqual(thread["messages"][-1]["in_reply_to"], mid)
        _, other_inbound = self.store.compose("friend@example.com", "other@dirgha.mail", "Other", "body", folder="inbox")
        with self.assertRaises(ApiError) as ctx:
            self._call(
                "POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send",
                {"to": "friend@example.com", "subject": "Re: Other", "text": "x", "send_at": future,
                 "in_reply_to": other_inbound["message"]["id"]},
            )
        self.assertEqual(ctx.exception.code, "not_found")

    def test_scheduled_retry_after_due_replays_original(self) -> None:
        future = int(time.time()) + 3600
        body = {
            "to": "customer@example.com", "subject": "Later", "text": "Body",
            "send_at": future, "client_id": "sched-retry",
        }
        status, first, _ = self._call("POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send", body)
        self.assertEqual(status, 202)
        outcomes = self.store.flush_scheduled(now=future + 1)
        self.assertEqual(outcomes[0]["status"], "sent")
        status, again, _ = self._call("POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send", body)
        self.assertEqual(status, 202)
        self.assertEqual(again["scheduled_send_id"], first["scheduled_send_id"])
        self.assertEqual(len([t for t in self.store.threads if t.get("subject") == "Later"]), 1)

    def test_send_draft_rechecks_label_permissions(self) -> None:
        _, draft, _ = self._call(
            "POST", "/api/v1/inboxes/agent@dirgha.mail/drafts",
            {"to": ["customer@example.com"], "subject": "Spammy", "text": "Body", "labels": ["spam"]},
        )
        sender = self._key({"draft_send": True, "draft_read": True})
        with self.assertRaises(ApiError) as ctx:
            self._call("POST", f"/api/v1/inboxes/agent@dirgha.mail/drafts/{draft['draft_id']}/send", auth=sender)
        self.assertEqual(ctx.exception.code, "missing_permission")
        self.assertEqual(self.store.drafts.get(draft["draft_id"]).status, "draft")

    def test_send_draft_cannot_thread_into_other_inbox(self) -> None:
        _, other_inbound = self.store.compose("friend@example.com", "other@dirgha.mail", "Other", "body", folder="inbox")
        mid = other_inbound["message"]["id"]
        _, draft, _ = self._call(
            "POST", "/api/v1/inboxes/agent@dirgha.mail/drafts",
            {"to": ["friend@example.com"], "subject": "Re: Other", "text": "Body", "in_reply_to": mid},
        )
        sender = self._key(
            {"draft_send": True, "draft_read": True}, scope={"kind": "inbox", "inbox_id": "agent@dirgha.mail"}
        )
        with self.assertRaises(ApiError) as ctx:
            self._call("POST", f"/api/v1/inboxes/agent@dirgha.mail/drafts/{draft['draft_id']}/send", auth=sender)
        self.assertEqual(ctx.exception.code, "not_found")
        self.assertEqual(self.store.drafts.get(draft["draft_id"]).status, "draft")
        self.assertEqual(len(self.store.thread(other_inbound["thread"]["id"])["messages"]), 1)

    def test_concurrent_send_draft_sends_once(self) -> None:
        _, draft, _ = self._call(
            "POST", "/api/v1/inboxes/agent@dirgha.mail/drafts",
            {"to": ["customer@example.com"], "subject": "Once", "text": "Body"},
        )
        original_compose = self.store.compose
        entered = threading.Event()
        release = threading.Event()

        def slow_compose(*args, **kwargs):
            entered.set()
            release.wait(2.0)
            return original_compose(*args, **kwargs)

        self.store.compose = slow_compose  # type: ignore[method-assign]
        results: list[Any] = []

        def worker() -> None:
            try:
                results.append(self._call("POST", f"/api/v1/inboxes/agent@dirgha.mail/drafts/{draft['draft_id']}/send")[0])
            except ApiError as exc:
                results.append(exc.code)

        first = threading.Thread(target=worker)
        first.start()
        self.assertTrue(entered.wait(2.0))
        second = threading.Thread(target=worker)
        second.start()
        second.join(2.0)
        release.set()
        first.join(2.0)
        self.store.compose = original_compose  # type: ignore[method-assign]
        self.assertEqual(sorted(map(str, results)), ["200", "conflict"])
        self.assertEqual(len([t for t in self.store.threads if t.get("subject") == "Once"]), 1)
        self.assertEqual(self.store.drafts.get(draft["draft_id"]).status, "sent")

    def test_concurrent_idempotent_reply_runs_once(self) -> None:
        code, inbound = self.store.compose("friend@example.com", "agent@dirgha.mail", "Hi", "body", folder="inbox")
        self.assertEqual(code, 200)
        mid = inbound["message"]["id"]
        body = {"text": "Reply", "client_id": "race-reply"}
        original_compose = self.store.compose
        entered = threading.Event()
        release = threading.Event()

        def slow_compose(*args, **kwargs):
            entered.set()
            release.wait(2.0)
            return original_compose(*args, **kwargs)

        self.store.compose = slow_compose  # type: ignore[method-assign]
        results: list[Any] = []

        def worker() -> None:
            try:
                status, payload, _ = self._call(
                    "POST", f"/api/v1/inboxes/agent@dirgha.mail/messages/{mid}/reply", body
                )
                results.append(("ok", status, payload["message_id"]))
            except ApiError as exc:
                results.append(("err", exc.code))

        first = threading.Thread(target=worker)
        first.start()
        self.assertTrue(entered.wait(2.0))
        second = threading.Thread(target=worker)
        second.start()
        second.join(2.0)
        release.set()
        first.join(2.0)
        self.store.compose = original_compose  # type: ignore[method-assign]
        self.assertEqual(len(results), 2)
        self.assertEqual([r for r in results if r[0] == "err"], [("err", "idempotency_in_progress")])
        ok = [r for r in results if r[0] == "ok"]
        self.assertEqual(len(ok), 1)
        self.assertEqual(len(self.store.thread(inbound["thread"]["id"])["messages"]), 2)
        # The stored response replays after the first request completed.
        status, replay, _ = self._call("POST", f"/api/v1/inboxes/agent@dirgha.mail/messages/{mid}/reply", body)
        self.assertEqual(status, 200)
        self.assertEqual(replay["message_id"], ok[0][2])

    def test_failed_request_releases_idempotency_claim(self) -> None:
        body = {"to": "customer@example.com", "subject": "Once", "text": "Body", "client_id": "retry-1"}
        self.store.lists.add("send", "block", "customer@example.com")
        with self.assertRaises(ApiError) as ctx:
            self._call("POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send", body)
        self.assertEqual(ctx.exception.code, "message_rejected")
        self.store.lists.remove("send", "block", "customer@example.com")
        status, result, _ = self._call("POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send", body)
        self.assertEqual(status, 200)
        self.assertEqual(result["message"]["to"], ["customer@example.com"])

    def test_idempotency_key_header(self) -> None:
        body = {"to": "customer@example.com", "subject": "Once", "text": "Body"}
        status, first, _ = self._call(
            "POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send", body, headers={"Idempotency-Key": "send-1"}
        )
        self.assertEqual(status, 200)
        status, again, _ = self._call(
            "POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send", body, headers={"Idempotency-Key": "send-1"}
        )
        self.assertEqual(status, 200)
        self.assertEqual(again["message_id"], first["message_id"])
        with self.assertRaises(ApiError) as ctx:
            self._call(
                "POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send",
                {**body, "subject": "Different"}, headers={"Idempotency-Key": "send-1"},
            )
        self.assertEqual(ctx.exception.code, "idempotency_conflict")
        with self.assertRaises(ApiError) as ctx:
            self._call(
                "POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send", body, headers={"Idempotency-Key": "  "}
            )
        self.assertEqual(ctx.exception.code, "idempotency_key_empty")
        # The key is scoped to the actor: another key can reuse it.
        other = self._key({"message_send": True})
        status, _, _ = self._call(
            "POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send", body,
            auth=other, headers={"Idempotency-Key": "send-1"},
        )
        self.assertEqual(status, 200)

    def test_revoked_key_cannot_replay_cached_response(self) -> None:
        key = self._key({"message_send": True, "message_read": True})
        body = {"to": "customer@example.com", "subject": "Once", "text": "Body"}
        headers = {"Idempotency-Key": "revoke-1"}
        status, first, _ = self._call(
            "POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send", body, auth=key, headers=headers
        )
        self.assertEqual(status, 200)
        self.store.inboxes.update_api_key(key.key.api_key_id, {"permissions": {"message_read": True}})
        with self.assertRaises(ApiError) as ctx:
            self._call(
                "POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send", body, auth=key, headers=headers
            )
        self.assertEqual(ctx.exception.code, "missing_permission")
        self.assertEqual(ctx.exception.status, 403)
        # Restoring the permission makes the stored response replayable again.
        self.store.inboxes.update_api_key(
            key.key.api_key_id, {"permissions": {"message_send": True, "message_read": True}}
        )
        status, again, _ = self._call(
            "POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send", body, auth=key, headers=headers
        )
        self.assertEqual(status, 200)
        self.assertEqual(again["message_id"], first["message_id"])

    def test_concurrent_scheduled_create_and_list(self) -> None:
        errors: list[BaseException] = []
        stop = threading.Event()

        def creator() -> None:
            try:
                for i in range(40):
                    self._call("POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send", {
                        "to": "customer@example.com", "subject": f"S{i}", "text": "Body",
                        "send_at": int(time.time()) + 3600,
                    })
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        def lister() -> None:
            try:
                while not stop.is_set():
                    status, _, _ = self._call("GET", "/api/v1/inboxes/agent@dirgha.mail/scheduled")
                    self.assertEqual(status, 200)
                    self.store.scheduled.due(now=10**12)
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=creator)] + [threading.Thread(target=lister) for _ in range(3)]
        for t in threads:
            t.start()
        threads[0].join()
        stop.set()
        for t in threads[1:]:
            t.join()
        self.assertEqual(errors, [])

    def test_client_id_on_send_reply_forward(self) -> None:
        body = {"to": "customer@example.com", "subject": "Once", "text": "Body", "client_id": "msg-1"}
        _, first, _ = self._call("POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send", body)
        _, again, _ = self._call("POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send", body)
        self.assertEqual(again["message_id"], first["message_id"])
        with self.assertRaises(ApiError) as ctx:
            self._call("POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send", {**body, "subject": "Other"})
        self.assertEqual(ctx.exception.status, 409)
        mid = first["message_id"]
        reply_body = {"text": "Reply", "client_id": "reply-1"}
        _, r1, _ = self._call("POST", f"/api/v1/inboxes/agent@dirgha.mail/messages/{mid}/reply", reply_body)
        _, r2, _ = self._call("POST", f"/api/v1/inboxes/agent@dirgha.mail/messages/{mid}/reply", reply_body)
        self.assertEqual(r2["message_id"], r1["message_id"])
        fwd_body = {"to": "other@dirgha.mail", "client_id": "fwd-1"}
        _, f1, _ = self._call("POST", f"/api/v1/inboxes/agent@dirgha.mail/messages/{mid}/forward", fwd_body)
        _, f2, _ = self._call("POST", f"/api/v1/inboxes/agent@dirgha.mail/messages/{mid}/forward", fwd_body)
        self.assertEqual(f2["message_id"], f1["message_id"])


class TestIdempotencyHTTP(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InboxStore()
        self.store.inboxes.create_inbox(email="agent@dirgha.mail")
        self.httpd = InboxHTTPServer(("127.0.0.1", 0), self.store)
        self.port = self.httpd.server_port
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def _request(self, method: str, path: str, body: dict | None = None, headers: dict[str, str] | None = None):
        data = json.dumps(body).encode() if body is not None else None
        hdrs = {"Content-Type": "application/json"} if body is not None else {}
        hdrs.update(headers or {})
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def test_idempotency_key_over_http(self) -> None:
        body = {"to": "customer@example.com", "subject": "Once", "text": "Body"}
        status, first = self._request(
            "POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send", body, {"Idempotency-Key": "http-1"}
        )
        self.assertEqual(status, 200)
        status, again = self._request(
            "POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send", body, {"Idempotency-Key": "http-1"}
        )
        self.assertEqual(status, 200)
        self.assertEqual(again["message_id"], first["message_id"])
        status, conflict = self._request(
            "POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send",
            {**body, "subject": "Other"}, {"Idempotency-Key": "http-1"},
        )
        self.assertEqual(status, 409)
        self.assertEqual(conflict["code"], "idempotency_conflict")


if __name__ == "__main__":
    unittest.main()
