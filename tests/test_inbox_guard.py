"""Outbound send guard: budgets, rate ceiling, loop detection, kill switch and holds."""
from __future__ import annotations

import os
import tempfile
import threading
import time
import unittest
from unittest import mock

from inbox.api_v1 import ApiV1, AuthContext
from inbox.errors import ApiError
from inbox.guard import GuardStore, validate_policy
from inbox.store import InboxStore


def _admin() -> AuthContext:
    return AuthContext(kind="admin", actor="test-admin")


class TestGuardStore(unittest.TestCase):
    def setUp(self) -> None:
        self.guard = GuardStore()

    def test_policy_validation(self) -> None:
        for bad in (
            {"bogus": 1},
            {"paused": "yes"},
            {"max_sends_per_hour": -1},
            {"max_sends_per_hour": True},
            {"max_sends_per_hour": "10"},
        ):
            with self.assertRaises(ApiError, msg=str(bad)) as ctx:
                validate_policy(bad)
            self.assertEqual(ctx.exception.code, "invalid_parameter", str(bad))
        with self.assertRaises(ApiError) as ctx:
            self.guard.update_policy({})
        self.assertEqual(ctx.exception.code, "invalid_request")

    def test_policy_merge_and_overrides(self) -> None:
        self.assertEqual(self.guard.policy_for(None)["max_messages_per_thread_per_hour"], 10)
        self.guard.update_policy({"max_sends_per_hour": 5})
        self.assertEqual(self.guard.policy_for(None)["max_sends_per_hour"], 5)
        self.guard.update_policy({"max_sends_per_hour": 2}, inbox_id="a@dirgha.mail")
        self.assertEqual(self.guard.policy_for("a@dirgha.mail")["max_sends_per_hour"], 2)
        self.assertEqual(self.guard.policy_for("b@dirgha.mail")["max_sends_per_hour"], 5)
        self.assertEqual(self.guard.policy_for(None)["max_sends_per_hour"], 5)

    def test_evaluate_decisions(self) -> None:
        decision = self.guard.evaluate("a@dirgha.mail", ["x@example.com"], "Hi")
        self.assertEqual(decision.decision, "allow")
        self.assertEqual(decision.reason, "ok")
        self.guard.update_policy({"paused": True})
        decision = self.guard.evaluate("a@dirgha.mail", ["x@example.com"], "Hi")
        self.assertEqual(decision.decision, "refuse")
        self.assertEqual(decision.reason, "guard_paused")
        self.guard.update_policy({"paused": False, "enabled": False})
        self.assertEqual(self.guard.evaluate("a@dirgha.mail", ["x@example.com"], "Hi").reason, "guard_disabled")
        self.guard.update_policy({"enabled": True, "max_recipients_per_message": 1})
        decision = self.guard.evaluate("a@dirgha.mail", ["a@example.com", "b@example.com"], "Hi")
        self.assertEqual(decision.decision, "refuse")
        self.assertEqual(decision.reason, "recipient_limit")
        self.guard.update_policy({"max_recipients_per_message": None, "max_sends_per_hour": 3})
        decision = self.guard.evaluate("a@dirgha.mail", ["x@example.com"], "Hi", sent_last_hour=3)
        self.assertEqual(decision.reason, "rate_ceiling")
        self.guard.update_policy({"max_sends_per_hour": None, "max_sends_per_day": 10})
        decision = self.guard.evaluate("a@dirgha.mail", ["x@example.com"], "Hi", sent_last_day=10)
        self.assertEqual(decision.reason, "daily_budget")
        self.guard.update_policy({"max_sends_per_day": None, "max_messages_per_thread_per_hour": 4})
        decision = self.guard.evaluate("a@dirgha.mail", ["x@example.com"], "Hi", recipient_recent=4)
        self.assertEqual(decision.decision, "hold_for_approval")
        self.assertEqual(decision.reason, "loop_detected")
        self.assertEqual(decision.evidence["recipient_recent"], 4)
        self.assertEqual(
            set(decision.to_dict()), {"decision", "reason", "message", "evidence"}
        )

    def test_holds_and_roundtrip(self) -> None:
        decision = self.guard.evaluate("a@dirgha.mail", ["x@example.com"], "Hi", recipient_recent=10)
        hold = self.guard.add_hold("a@dirgha.mail", {"to": ["x@example.com"]}, decision)
        self.assertEqual(hold.status, "pending")
        self.assertIs(self.guard.get_hold(hold.hold_id), hold)
        self.assertEqual([h.hold_id for h in self.guard.list_holds(status="pending")], [hold.hold_id])
        self.assertEqual(self.guard.list_holds(inbox_id="b@dirgha.mail"), [])
        restored = GuardStore.from_dict(self.guard.to_dict())
        self.assertEqual(restored.get_hold(hold.hold_id).fields, {"to": ["x@example.com"]})
        self.assertEqual(restored.policy_for(None)["max_messages_per_thread_per_hour"], 10)
        with self.assertRaises(ApiError) as ctx:
            self.guard.get_hold("hld_missing")
        self.assertEqual(ctx.exception.code, "not_found")


    def test_org_pause_is_authoritative(self) -> None:
        self.guard.update_policy({"paused": True})
        self.guard.update_policy({"paused": False}, inbox_id="a@dirgha.mail")
        self.assertTrue(self.guard.policy_for("a@dirgha.mail")["paused"])
        decision = self.guard.evaluate("a@dirgha.mail", ["x@example.com"], "Hi")
        self.assertEqual(decision.decision, "refuse")
        self.assertEqual(decision.reason, "guard_paused")
        self.guard.update_policy({"paused": False})
        self.guard.update_policy({"paused": True}, inbox_id="a@dirgha.mail")
        self.assertTrue(self.guard.policy_for("a@dirgha.mail")["paused"])
        self.assertFalse(self.guard.policy_for("b@dirgha.mail")["paused"])

    def test_hold_cap_prunes_decided_and_rejects_when_full(self) -> None:
        decision = self.guard.evaluate("a@dirgha.mail", ["x@example.com"], "Hi", recipient_recent=10)
        with mock.patch("inbox.guard.MAX_HOLDS", 3):
            holds = [self.guard.add_hold("a@dirgha.mail", {"n": i}, decision) for i in range(3)]
            with self.assertRaises(ApiError) as ctx:
                self.guard.add_hold("a@dirgha.mail", {"n": 3}, decision)
            self.assertEqual(ctx.exception.code, "limit_exceeded")
            self.assertEqual(len(self.guard.holds), 3)
            holds[0].status = "rejected"
            holds[1].status = "approved"
            fresh = self.guard.add_hold("a@dirgha.mail", {"n": 4}, decision)
            self.assertEqual(len(self.guard.holds), 3)
            self.assertIn(fresh.hold_id, self.guard.holds)
            self.assertIn(holds[2].hold_id, self.guard.holds)
            remaining_decided = [h.hold_id for h in (holds[0], holds[1]) if h.hold_id in self.guard.holds]
            self.assertEqual(len(remaining_decided), 1)

    def test_claim_hold_is_atomic(self) -> None:
        decision = self.guard.evaluate("a@dirgha.mail", ["x@example.com"], "Hi", recipient_recent=10)
        hold = self.guard.add_hold("a@dirgha.mail", {"to": ["x@example.com"]}, decision)
        claimed = self.guard.claim_hold(hold.hold_id)
        self.assertEqual(claimed.status, "approving")
        with self.assertRaises(ApiError) as ctx:
            self.guard.claim_hold(hold.hold_id)
        self.assertEqual(ctx.exception.code, "invalid_request")


class TestStoreGuard(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InboxStore()
        self.store.inboxes.create_inbox(email="agent@dirgha.mail")

    def _send(self, to: str = "customer@example.com", subject: str = "Hi", **kwargs):
        return self.store.compose("agent@dirgha.mail", to, subject, "Body", **kwargs)

    def test_default_policy_allows_sends(self) -> None:
        code, payload = self._send()
        self.assertEqual(code, 200)
        self.assertIn("thread", payload)

    def test_kill_switch_refuses_outbound_but_not_inbound(self) -> None:
        self.store.guard.update_policy({"paused": True})
        code, payload = self._send()
        self.assertEqual(code, 403)
        self.assertEqual(payload["code"], "message_rejected")
        self.assertEqual(payload["reason"], "guard_paused")
        self.assertEqual(payload["decision"]["decision"], "refuse")
        # Replies are outbound too.
        code, inbound = self.store.compose("friend@example.com", "agent@dirgha.mail", "Hi", "body", folder="inbox")
        self.assertEqual(code, 200)
        code, payload = self.store.compose(
            "agent@dirgha.mail", "friend@example.com", "Re: Hi", "reply", reply_to_thread=inbound["thread"]["id"]
        )
        self.assertEqual(code, 403)
        self.assertEqual(payload["reason"], "guard_paused")
        # Inbound delivery is unaffected.
        code, payload = self.store.compose("friend@example.com", "agent@dirgha.mail", "Hello", "body", folder="inbox")
        self.assertEqual(code, 200)
        self.assertIn("guard.refused", [e["type"] for e in self.store.webhooks.events])

    def test_hourly_budget_and_recipient_limit(self) -> None:
        self.store.guard.update_policy({"max_sends_per_hour": 2})
        self.assertEqual(self._send(subject="One")[0], 200)
        self.assertEqual(self._send(subject="Two")[0], 200)
        code, payload = self._send(subject="Three")
        self.assertEqual(code, 403)
        self.assertEqual(payload["reason"], "rate_ceiling")
        self.store.guard.update_policy({"max_sends_per_hour": None, "max_recipients_per_message": 1})
        code, payload = self._send(to="a@example.com, b@example.com")
        self.assertEqual(code, 403)
        self.assertEqual(payload["reason"], "recipient_limit")

    def test_loop_detection_holds_and_approval_sends(self) -> None:
        self.store.guard.update_policy({"max_messages_per_thread_per_hour": 2})
        self.assertEqual(self._send(subject="One")[0], 200)
        self.assertEqual(self._send(subject="Two")[0], 200)
        before = len(self.store.threads)
        code, payload = self._send(subject="Three")
        self.assertEqual(code, 202)
        self.assertTrue(payload["held"])
        hold_id = payload["hold_id"]
        self.assertEqual(payload["decision"]["reason"], "loop_detected")
        self.assertEqual(len(self.store.threads), before)
        hold = self.store.guard.get_hold(hold_id)
        self.assertEqual(hold.status, "pending")
        self.assertIn("guard.held", [e["type"] for e in self.store.webhooks.events])
        code, result = self.store.approve_hold(hold_id, "admin", "checked by human")
        self.assertEqual(code, 200)
        self.assertEqual(result["hold"]["status"], "approved")
        self.assertEqual(result["hold"]["decided_by"], "admin")
        self.assertEqual(result["hold"]["reason"], "checked by human")
        self.assertIsNotNone(result["thread_id"])
        self.assertEqual(len(self.store.threads), before + 1)
        self.assertIn("guard.approved", [e["type"] for e in self.store.webhooks.events])
        with self.assertRaises(ApiError) as ctx:
            self.store.approve_hold(hold_id, "admin")
        self.assertEqual(ctx.exception.code, "invalid_request")

    def test_hold_reject_and_failed_approval(self) -> None:
        self.store.guard.update_policy({"max_messages_per_thread_per_hour": 1})
        self.assertEqual(self._send(subject="One")[0], 200)
        code, payload = self._send(subject="Two")
        self.assertEqual(code, 202)
        rejected = self.store.reject_hold(payload["hold_id"], "admin", "not needed")
        self.assertEqual(rejected.status, "rejected")
        self.assertIn("guard.rejected", [e["type"] for e in self.store.webhooks.events])
        with self.assertRaises(ApiError) as ctx:
            self.store.reject_hold(payload["hold_id"], "admin")
        self.assertEqual(ctx.exception.code, "invalid_request")
        # A hold approved after the recipient was blocked fails cleanly.
        code, payload = self._send(subject="Three")
        self.assertEqual(code, 202)
        self.store.lists.add("send", "block", "customer@example.com")
        code, result = self.store.approve_hold(payload["hold_id"], "admin")
        self.assertEqual(code, 403)
        self.assertEqual(self.store.guard.get_hold(payload["hold_id"]).status, "failed")
        self.assertIn("guard.failed", [e["type"] for e in self.store.webhooks.events])

    def test_concurrent_approvals_send_once(self) -> None:
        self.store.guard.update_policy({"max_messages_per_thread_per_hour": 0})
        code, payload = self._send(subject="Held")
        self.assertEqual(code, 202)
        hold_id = payload["hold_id"]
        before = len(self.store.threads)
        original_compose = self.store.compose
        entered = threading.Event()
        release = threading.Event()

        def slow_compose(*args, **kwargs):
            entered.set()
            release.wait(2.0)
            return original_compose(*args, **kwargs)

        self.store.compose = slow_compose  # type: ignore[method-assign]
        results: list[object] = []

        def worker() -> None:
            try:
                results.append(self.store.approve_hold(hold_id, "admin", "ok")[0])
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
        self.assertEqual(sorted(map(str, results)), ["200", "invalid_request"])
        self.assertEqual(len(self.store.threads), before + 1)
        self.assertEqual(self.store.guard.get_hold(hold_id).status, "approved")

    def test_approval_preserves_sent_folder_and_enforces_blocklist(self) -> None:
        self.store.inboxes.create_inbox(email="other@dirgha.mail")
        self.store.guard.update_policy({"max_messages_per_thread_per_hour": 0})
        code, payload = self.store.compose("agent@dirgha.mail", "other@dirgha.mail", "Hi", "body", folder="sent")
        self.assertEqual(code, 202)
        self.assertEqual(payload["decision"]["reason"], "loop_detected")
        hold = self.store.guard.get_hold(payload["hold_id"])
        self.assertEqual(hold.fields["folder"], "sent")
        code, result = self.store.approve_hold(payload["hold_id"], "admin", "ok")
        self.assertEqual(code, 200)
        thread = self.store.thread(result["thread_id"])
        self.assertEqual(thread["folder"], "sent")
        # A recipient blocked after the hold was created is refused on approval.
        code, payload = self.store.compose("agent@dirgha.mail", "other@dirgha.mail", "Blocked", "body", folder="sent")
        self.assertEqual(code, 202)
        self.store.lists.add("send", "block", "other@dirgha.mail")
        before = len(self.store.threads)
        code, result = self.store.approve_hold(payload["hold_id"], "admin", "ok")
        self.assertEqual(code, 403)
        self.assertEqual(self.store.guard.get_hold(payload["hold_id"]).status, "failed")
        self.assertEqual(len(self.store.threads), before)

    def test_pending_hold_persisted_before_202(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "inbox.db")
            store = InboxStore(db_path=db)
            store.inboxes.create_inbox(email="agent@dirgha.mail")
            store.guard.update_policy({"max_messages_per_thread_per_hour": 0})
            code, payload = store.compose("agent@dirgha.mail", "customer@example.com", "Held", "body")
            self.assertEqual(code, 202)
            reopened = InboxStore(db_path=db)
            try:
                hold = reopened.guard.get_hold(payload["hold_id"])
                self.assertEqual(hold.status, "pending")
                self.assertEqual(hold.fields["to"], ["customer@example.com"])
                self.assertIn("guard.held", [e["type"] for e in reopened.webhooks.events])
            finally:
                reopened.close()
                store.close()

    def test_budget_counts_only_outbound_and_not_future(self) -> None:
        inbox = self.store.inboxes.get("agent@dirgha.mail")
        now = int(time.time())
        code, _ = self.store.compose("agent@dirgha.mail", "agent@dirgha.mail", "Self", "body", folder="inbox")
        self.assertEqual(code, 200)
        self.assertEqual(self.store._guard_counts(inbox, ["customer@example.com"], now), (0, 0, 0))
        self.store.threads.insert(0, {
            "id": "th-future", "subject": "Future", "from": "agent@dirgha.mail", "to": "customer@example.com",
            "folder": "sent", "created_at": now + 3600,
            "messages": [{
                "id": "m-future", "from": "agent@dirgha.mail", "to": "customer@example.com",
                "intent": "mail.compose.v1", "created_at": now + 3600,
            }],
        })
        self.assertEqual(self.store._guard_counts(inbox, ["customer@example.com"], now), (0, 0, 0))
        self.assertEqual(self._send(subject="Out")[0], 200)
        self.assertEqual(self.store._guard_counts(inbox, ["customer@example.com"], now)[0], 1)
        code, inbound = self.store.compose("friend@example.com", "agent@dirgha.mail", "Hi", "body", folder="inbox")
        self.assertEqual(code, 200)
        code, _ = self.store.compose(
            "agent@dirgha.mail", "friend@example.com", "Re: Hi", "body", reply_to_thread=inbound["thread"]["id"]
        )
        self.assertEqual(code, 200)
        self.assertEqual(self.store._guard_counts(inbox, ["friend@example.com"], now)[0], 2)

    def test_reply_bcc_counts_for_guard(self) -> None:
        self.store.guard.update_policy({"max_recipients_per_message": 1})
        code, inbound = self.store.compose("friend@example.com", "agent@dirgha.mail", "Hi", "body", folder="inbox")
        self.assertEqual(code, 200)
        code, payload = self.store.compose(
            "agent@dirgha.mail", "friend@example.com", "Re: Hi", "body",
            reply_to_thread=inbound["thread"]["id"], bcc="hidden@example.com",
        )
        self.assertEqual(code, 403)
        self.assertEqual(payload["reason"], "recipient_limit")
        self.assertEqual(len(self.store.thread(inbound["thread"]["id"])["messages"]), 1)

    def test_held_draft_and_scheduled_lifecycle(self) -> None:
        self.store.guard.update_policy({"max_messages_per_thread_per_hour": 0})
        fields = {
            "to": ["customer@example.com"], "cc": [], "bcc": [], "subject": "Draft", "text": "Body",
            "html": None, "labels": [], "headers": {}, "attachments": [], "in_reply_to": None, "references": [],
        }
        draft, _ = self.store.drafts.create("agent@dirgha.mail", fields)
        draft.status = "sending"
        code, payload = self.store.compose(
            "agent@dirgha.mail", "customer@example.com", "Draft", "Body", guard_source=("draft", draft.draft_id)
        )
        self.assertEqual(code, 202)
        hold = self.store.guard.get_hold(payload["hold_id"])
        self.assertEqual((hold.source_type, hold.source_id), ("draft", draft.draft_id))
        draft.status = "held"
        code, result = self.store.approve_hold(payload["hold_id"], "admin", "ok")
        self.assertEqual(code, 200)
        self.assertEqual(draft.status, "sent")
        self.assertEqual(draft.sent_message_id, result["message_id"])
        draft2, _ = self.store.drafts.create("agent@dirgha.mail", fields)
        draft2.status = "sending"
        code, payload = self.store.compose(
            "agent@dirgha.mail", "customer@example.com", "Draft", "Body", guard_source=("draft", draft2.draft_id)
        )
        self.assertEqual(code, 202)
        draft2.status = "held"
        self.store.reject_hold(payload["hold_id"], "admin", "no")
        self.assertEqual(draft2.status, "draft")
        # Scheduled send held, approved, then rejected.
        sched, _ = self.store.scheduled.schedule("agent@dirgha.mail", fields, send_at=1000, now=100)
        outcomes = self.store.flush_scheduled(now=1000)
        self.assertEqual(outcomes[0]["status"], "held")
        self.assertEqual(sched.status, "held")
        hold = self.store.guard.get_hold(outcomes[0]["hold_id"])
        self.assertEqual((hold.source_type, hold.source_id), ("scheduled", sched.schedule_id))
        self.assertIn("scheduled.held", [e["type"] for e in self.store.webhooks.events])
        code, result = self.store.approve_hold(outcomes[0]["hold_id"], "admin", "ok")
        self.assertEqual(code, 200)
        self.assertEqual(sched.status, "sent")
        self.assertEqual(sched.thread_id, result["thread_id"])
        self.assertIn("scheduled.sent", [e["type"] for e in self.store.webhooks.events])
        sched2, _ = self.store.scheduled.schedule("agent@dirgha.mail", fields, send_at=1000, now=100)
        outcomes = self.store.flush_scheduled(now=1000)
        self.assertEqual(outcomes[0]["status"], "held")
        self.store.reject_hold(outcomes[0]["hold_id"], "admin", "no")
        self.assertEqual(sched2.status, "failed")
        self.assertEqual(sched2.error, "hold rejected")

    def _draft_fields(self):
        return {
            "to": ["customer@example.com"], "cc": [], "bcc": [], "subject": "Draft", "text": "Body",
            "html": None, "labels": [], "headers": {}, "attachments": [], "in_reply_to": None, "references": [],
        }

    def test_held_draft_cannot_be_deleted(self) -> None:
        self.store.guard.update_policy({"max_messages_per_thread_per_hour": 0})
        draft, _ = self.store.drafts.create("agent@dirgha.mail", self._draft_fields())
        draft.status = "sending"
        code, payload = self.store.compose(
            "agent@dirgha.mail", "customer@example.com", "Draft", "Body", guard_source=("draft", draft.draft_id)
        )
        self.assertEqual(code, 202)
        draft.status = "held"
        with self.assertRaises(ApiError) as ctx:
            self.store.drafts.delete(draft.draft_id)
        self.assertEqual(ctx.exception.code, "conflict")
        self.assertEqual(ctx.exception.status, 409)
        self.assertIn(draft.draft_id, self.store.drafts.drafts)
        code, result = self.store.approve_hold(payload["hold_id"], "admin", "ok")
        self.assertEqual(code, 200)
        self.assertEqual(draft.status, "sent")
        self.assertEqual(draft.sent_message_id, result["message_id"])

    def test_approve_hold_fails_when_source_is_not_held(self) -> None:
        self.store.guard.update_policy({"max_messages_per_thread_per_hour": 0})
        draft, _ = self.store.drafts.create("agent@dirgha.mail", self._draft_fields())
        draft.status = "sending"
        code, payload = self.store.compose(
            "agent@dirgha.mail", "customer@example.com", "Draft", "Body", guard_source=("draft", draft.draft_id)
        )
        self.assertEqual(code, 202)
        draft.status = "draft"
        before = len(self.store.threads)
        code, result = self.store.approve_hold(payload["hold_id"], "admin", "ok")
        self.assertEqual(code, 403)
        self.assertEqual(result["code"], "message_rejected")
        self.assertEqual(self.store.guard.get_hold(payload["hold_id"]).status, "failed")
        self.assertEqual(len(self.store.threads), before)

    def test_approval_claim_persisted_and_recovered_on_restart(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "inbox.db")
            store = InboxStore(db_path=db)
            store.inboxes.create_inbox(email="agent@dirgha.mail")
            store.guard.update_policy({"max_messages_per_thread_per_hour": 0})
            draft, _ = store.drafts.create("agent@dirgha.mail", self._draft_fields())
            draft.status = "sending"
            code, payload = store.compose(
                "agent@dirgha.mail", "customer@example.com", "Draft", "Body", guard_source=("draft", draft.draft_id)
            )
            self.assertEqual(code, 202)
            draft.status = "held"
            store._persist()
            hold_id = payload["hold_id"]
            # Crash before composing: the persisted claim returns to pending on restart.
            original_compose = store.compose
            store.compose = mock.Mock(side_effect=KeyboardInterrupt)  # type: ignore[method-assign]
            with self.assertRaises(KeyboardInterrupt):
                store.approve_hold(hold_id, "admin", "ok")
            store.compose = original_compose  # type: ignore[method-assign]
            self.assertEqual(store.guard.get_hold(hold_id).status, "approving")
            store.close()
            reopened = InboxStore(db_path=db)
            try:
                hold = reopened.guard.get_hold(hold_id)
                self.assertEqual(hold.status, "pending")
                self.assertIsNone(hold.decided_by)
                self.assertEqual(reopened.drafts.get(draft.draft_id).status, "held")
                # Crash after composing: the message carries the hold's origin link,
                # so the next open finalizes the hold and its source draft.
                original_apply = reopened._apply_hold_source_locked
                reopened._apply_hold_source_locked = mock.Mock(side_effect=KeyboardInterrupt)  # type: ignore[method-assign]
                with self.assertRaises(KeyboardInterrupt):
                    reopened.approve_hold(hold_id, "admin", "ok")
                reopened._apply_hold_source_locked = original_apply  # type: ignore[method-assign]
                found = reopened._find_origin_message("hold", hold_id)
                self.assertIsNotNone(found)
                reopened.close()
                again = InboxStore(db_path=db)
                try:
                    recovered = again.guard.get_hold(hold_id)
                    self.assertEqual(recovered.status, "approved")
                    self.assertEqual(recovered.thread_id, found[0])
                    self.assertEqual(recovered.message_id, found[1])
                    self.assertEqual(recovered.decided_by, "admin")
                    rec = again.drafts.get(draft.draft_id)
                    self.assertEqual(rec.status, "sent")
                    self.assertEqual(rec.sent_message_id, found[1])
                    self.assertEqual(
                        sum(1 for t in again.threads for m in t.get("messages") or []
                            if m.get("origin") == {"type": "hold", "id": hold_id}),
                        1,
                    )
                finally:
                    again.close()
            finally:
                reopened.close()

    def test_scheduled_approval_recovered_on_restart(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "inbox.db")
            store = InboxStore(db_path=db)
            store.inboxes.create_inbox(email="agent@dirgha.mail")
            store.guard.update_policy({"max_messages_per_thread_per_hour": 0})
            sched, _ = store.scheduled.schedule("agent@dirgha.mail", self._draft_fields(), send_at=1000, now=100)
            outcomes = store.flush_scheduled(now=1000)
            self.assertEqual(outcomes[0]["status"], "held")
            self.assertEqual(sched.status, "held")
            hold_id = outcomes[0]["hold_id"]
            original_apply = store._apply_hold_source_locked
            store._apply_hold_source_locked = mock.Mock(side_effect=KeyboardInterrupt)  # type: ignore[method-assign]
            with self.assertRaises(KeyboardInterrupt):
                store.approve_hold(hold_id, "admin", "ok")
            store._apply_hold_source_locked = original_apply  # type: ignore[method-assign]
            found = store._find_origin_message("hold", hold_id)
            self.assertIsNotNone(found)
            store.close()
            reopened = InboxStore(db_path=db)
            try:
                hold = reopened.guard.get_hold(hold_id)
                self.assertEqual(hold.status, "approved")
                self.assertEqual(hold.thread_id, found[0])
                rec = reopened.scheduled.get(sched.schedule_id)
                self.assertEqual(rec.status, "sent")
                self.assertEqual(rec.thread_id, found[0])
                self.assertEqual(rec.message_id, found[1])
            finally:
                reopened.close()

    def test_reconcile_terminalizes_untracked_holds_and_sources(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "inbox.db")
            store = InboxStore(db_path=db)
            store.inboxes.create_inbox(email="agent@dirgha.mail")
            store.guard.update_policy({"max_messages_per_thread_per_hour": 0})
            fields = self._draft_fields()
            orphan_draft, _ = store.drafts.create("agent@dirgha.mail", fields)
            orphan_draft.status = "sending"
            code, payload = store.compose(
                "agent@dirgha.mail", "customer@example.com", "Orphan", "Body",
                guard_source=("draft", orphan_draft.draft_id),
            )
            self.assertEqual(code, 202)
            orphan_draft.status = "held"
            # Simulate a legacy/corrupt snapshot: the held draft is gone.
            del store.drafts.drafts[orphan_draft.draft_id]
            loose_draft, _ = store.drafts.create("agent@dirgha.mail", fields)
            loose_draft.status = "held"
            loose_sched, _ = store.scheduled.schedule("agent@dirgha.mail", fields, send_at=10**12, now=100)
            loose_sched.status = "held"
            store._persist()
            store.close()
            reopened = InboxStore(db_path=db)
            try:
                hold = reopened.guard.get_hold(payload["hold_id"])
                self.assertEqual(hold.status, "failed")
                self.assertEqual(hold.error, "source draft was not found")
                self.assertEqual(reopened.drafts.get(loose_draft.draft_id).status, "draft")
                self.assertEqual(reopened.scheduled.get(loose_sched.schedule_id).status, "scheduled")
            finally:
                reopened.close()

    def test_hold_limit_refuses_with_reason(self) -> None:
        self.store.guard.update_policy({"max_messages_per_thread_per_hour": 0})
        with mock.patch("inbox.guard.MAX_HOLDS", 1), mock.patch("inbox.store.MAX_HOLDS", 1):
            code, payload = self._send(subject="One")
            self.assertEqual(code, 202)
            code, payload = self._send(subject="Two")
            self.assertEqual(code, 403)
            self.assertEqual(payload["reason"], "hold_limit")
            self.assertEqual(payload["decision"]["decision"], "refuse")
            self.assertEqual(len(self.store.guard.holds), 1)

    def test_guard_survives_reopen(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "inbox.db")
            store = InboxStore(db_path=db)
            store.inboxes.create_inbox(email="agent@dirgha.mail")
            store.guard.update_policy({"paused": True})
            store.guard.update_policy({"max_sends_per_hour": 3}, inbox_id="agent@dirgha.mail")
            store._persist()
            store.close()
            reopened = InboxStore(db_path=db)
            self.assertTrue(reopened.guard.policy_for(None)["paused"])
            self.assertEqual(reopened.guard.policy_for("agent@dirgha.mail")["max_sends_per_hour"], 3)
            reopened.close()


class TestGuardApiV1(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InboxStore()
        self.store.inboxes.create_inbox(email="agent@dirgha.mail")
        self.store.inboxes.create_inbox(email="other@dirgha.mail")
        self.api = ApiV1(self.store)

    def _call(self, method: str, path: str, body: dict | None = None, auth: AuthContext | None = None, query: dict | None = None):
        return self.api.handle(method, path, query or {}, body or {}, auth or _admin())

    def _key(self, permissions: dict | None = None, scope: dict | None = None) -> AuthContext:
        rec, token = self.store.inboxes.create_api_key(name="k", scope=scope or {"kind": "org"}, permissions=permissions)
        assert token is not None
        return AuthContext(kind="api_key", key=rec, actor="api_key:k")

    def test_policy_read_and_update(self) -> None:
        status, policy, _ = self._call("GET", "/api/v1/guard/policy")
        self.assertEqual(status, 200)
        self.assertFalse(policy["org"]["paused"])
        self.assertEqual(policy["org"]["max_messages_per_thread_per_hour"], 10)
        status, updated, _ = self._call("PATCH", "/api/v1/guard/policy", {"paused": True, "max_sends_per_hour": 5})
        self.assertEqual(status, 200)
        self.assertTrue(updated["policy"]["paused"])
        self.assertEqual(updated["policy"]["max_sends_per_hour"], 5)
        status, scoped, _ = self._call(
            "PATCH", "/api/v1/guard/policy", {"inbox_id": "agent@dirgha.mail", "max_sends_per_hour": 1}
        )
        self.assertEqual(status, 200)
        self.assertEqual(scoped["policy"]["max_sends_per_hour"], 1)
        _, policy, _ = self._call("GET", "/api/v1/guard/policy", query={"inbox_id": ["agent@dirgha.mail"]})
        self.assertEqual(policy["policy"]["max_sends_per_hour"], 1)
        self.assertIn("agent@dirgha.mail", policy["inboxes"])
        with self.assertRaises(ApiError) as ctx:
            self._call("PATCH", "/api/v1/guard/policy", {"inbox_id": "nope@dirgha.mail", "paused": True})
        self.assertEqual(ctx.exception.code, "not_found")
        reader = self._key({"guard_read": True})
        with self.assertRaises(ApiError) as ctx:
            self._call("PATCH", "/api/v1/guard/policy", {"paused": False}, auth=reader)
        self.assertEqual(ctx.exception.code, "missing_permission")
        inbox_key = self._key(
            {"guard_read": True, "guard_update": True}, scope={"kind": "inbox", "inbox_id": "agent@dirgha.mail"}
        )
        status, own, _ = self._call(
            "PATCH", "/api/v1/guard/policy", {"inbox_id": "agent@dirgha.mail", "paused": False}, auth=inbox_key
        )
        self.assertEqual(status, 200)
        with self.assertRaises(ApiError) as ctx:
            self._call("PATCH", "/api/v1/guard/policy", {"inbox_id": "other@dirgha.mail", "paused": True}, auth=inbox_key)
        self.assertEqual(ctx.exception.code, "forbidden")
        with self.assertRaises(ApiError) as ctx:
            self._call("PATCH", "/api/v1/guard/policy", {"paused": True}, auth=inbox_key)
        self.assertEqual(ctx.exception.code, "forbidden")

    def test_send_refused_and_held_through_api(self) -> None:
        self._call("PATCH", "/api/v1/guard/policy", {"paused": True})
        with self.assertRaises(ApiError) as ctx:
            self._call(
                "POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send",
                {"to": "customer@example.com", "subject": "Hi", "text": "Body"},
            )
        self.assertEqual(ctx.exception.code, "message_rejected")
        self.assertEqual(ctx.exception.extra.get("reason"), "guard_paused")
        self._call("PATCH", "/api/v1/guard/policy", {"paused": False, "max_messages_per_thread_per_hour": 1})
        status, first, _ = self._call(
            "POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send",
            {"to": "customer@example.com", "subject": "One", "text": "Body"},
        )
        self.assertEqual(status, 200)
        status, held, _ = self._call(
            "POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send",
            {"to": "customer@example.com", "subject": "Two", "text": "Body"},
        )
        self.assertEqual(status, 202)
        self.assertTrue(held["held"])
        hold_id = held["hold_id"]
        _, listing, _ = self._call("GET", "/api/v1/guard/holds")
        self.assertEqual([h["hold_id"] for h in listing["holds"]], [hold_id])
        _, got, _ = self._call("GET", f"/api/v1/guard/holds/{hold_id}")
        self.assertEqual(got["status"], "pending")
        # Another inbox's scoped key cannot see or decide the hold.
        other_key = self._key(
            {"guard_read": True, "guard_update": True}, scope={"kind": "inbox", "inbox_id": "other@dirgha.mail"}
        )
        with self.assertRaises(ApiError) as ctx:
            self._call("GET", f"/api/v1/guard/holds/{hold_id}", auth=other_key)
        self.assertEqual(ctx.exception.status, 404)
        with self.assertRaises(ApiError) as ctx:
            self._call("POST", f"/api/v1/guard/holds/{hold_id}/approve", {}, auth=other_key)
        self.assertEqual(ctx.exception.status, 404)
        # A guard_read-only key cannot approve.
        reader = self._key({"guard_read": True})
        with self.assertRaises(ApiError) as ctx:
            self._call("POST", f"/api/v1/guard/holds/{hold_id}/approve", {}, auth=reader)
        self.assertEqual(ctx.exception.code, "missing_permission")
        status, approved, _ = self._call(
            "POST", f"/api/v1/guard/holds/{hold_id}/approve", {"reason": "ok"}, auth=other_key if False else None
        )
        self.assertEqual(status, 200)
        self.assertEqual(approved["hold"]["status"], "approved")
        self.assertIsNotNone(approved["message_id"])
        # Reject flow.
        status, held2, _ = self._call(
            "POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send",
            {"to": "customer@example.com", "subject": "Three", "text": "Body"},
        )
        self.assertEqual(status, 202)
        status, rejected, _ = self._call(
            "POST", f"/api/v1/guard/holds/{held2['hold_id']}/reject", {"reason": "stop"}
        )
        self.assertEqual(status, 200)
        self.assertEqual(rejected["hold"]["status"], "rejected")
        _, events, _ = self._call("GET", "/api/v1/events", query={"type": ["guard.*"]})
        types = {e["type"] for e in events["events"]}
        self.assertTrue({"guard.held", "guard.approved", "guard.rejected"} <= types)

    def test_scoped_policy_reads(self) -> None:
        self._call("PATCH", "/api/v1/guard/policy", {"inbox_id": "other@dirgha.mail", "max_sends_per_hour": 1})
        self._call("PATCH", "/api/v1/guard/policy", {"inbox_id": "agent@dirgha.mail", "max_sends_per_hour": 2})
        inbox_key = self._key({"guard_read": True}, scope={"kind": "inbox", "inbox_id": "agent@dirgha.mail"})
        status, own, _ = self._call("GET", "/api/v1/guard/policy", auth=inbox_key)
        self.assertEqual(status, 200)
        self.assertEqual(own["policy"]["max_sends_per_hour"], 2)
        self.assertEqual(list(own["inboxes"]), ["agent@dirgha.mail"])
        self.assertNotIn("other@dirgha.mail", own["inboxes"])
        with self.assertRaises(ApiError) as ctx:
            self._call("GET", "/api/v1/guard/policy", query={"inbox_id": ["other@dirgha.mail"]}, auth=inbox_key)
        self.assertEqual(ctx.exception.code, "forbidden")
        with self.assertRaises(ApiError) as ctx:
            self._call("GET", "/api/v1/guard/policy", query={"inbox_id": ["nope@dirgha.mail"]})
        self.assertEqual(ctx.exception.code, "not_found")
        _, admin_view, _ = self._call("GET", "/api/v1/guard/policy", query={"inbox_id": ["other@dirgha.mail"]})
        self.assertEqual(admin_view["policy"]["max_sends_per_hour"], 1)
        self.assertIn("agent@dirgha.mail", admin_view["inboxes"])

    def test_falsy_reason_rejected(self) -> None:
        self._call("PATCH", "/api/v1/guard/policy", {"max_messages_per_thread_per_hour": 0})
        status, held, _ = self._call(
            "POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send",
            {"to": "customer@example.com", "subject": "Held", "text": "Body"},
        )
        self.assertEqual(status, 202)
        hold_id = held["hold_id"]
        for bad in (False, 0, [], {}, 5):
            with self.assertRaises(ApiError, msg=repr(bad)) as ctx:
                self._call("POST", f"/api/v1/guard/holds/{hold_id}/approve", {"reason": bad})
            self.assertEqual(ctx.exception.code, "invalid_parameter", repr(bad))
            with self.assertRaises(ApiError, msg=repr(bad)) as ctx:
                self._call("POST", f"/api/v1/guard/holds/{hold_id}/reject", {"reason": bad})
            self.assertEqual(ctx.exception.code, "invalid_parameter", repr(bad))
        status, rejected, _ = self._call("POST", f"/api/v1/guard/holds/{hold_id}/reject", {"reason": None})
        self.assertEqual(status, 200)
        self.assertEqual(rejected["hold"]["status"], "rejected")
        self.assertEqual(rejected["hold"]["reason"], "")

    def test_duplicate_client_id_returns_same_hold(self) -> None:
        self._call("PATCH", "/api/v1/guard/policy", {"max_messages_per_thread_per_hour": 0})
        body = {"to": "customer@example.com", "subject": "Held", "text": "Body", "client_id": "hold-1"}
        status, first, _ = self._call("POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send", body)
        self.assertEqual(status, 202)
        status, again, _ = self._call("POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send", body)
        self.assertEqual(status, 202)
        self.assertEqual(again["hold_id"], first["hold_id"])
        self.assertEqual(len(self.store.guard.holds), 1)
        _, inbound = self.store.compose("friend@example.com", "agent@dirgha.mail", "Hi", "body", folder="inbox")
        mid = inbound["message"]["id"]
        reply_body = {"text": "Reply", "client_id": "hold-reply"}
        status, r1, _ = self._call("POST", f"/api/v1/inboxes/agent@dirgha.mail/messages/{mid}/reply", reply_body)
        self.assertEqual(status, 202)
        status, r2, _ = self._call("POST", f"/api/v1/inboxes/agent@dirgha.mail/messages/{mid}/reply", reply_body)
        self.assertEqual(status, 202)
        self.assertEqual(r2["hold_id"], r1["hold_id"])
        self.assertEqual(len(self.store.guard.holds), 2)

    def test_held_draft_and_scheduled_via_api(self) -> None:
        self._call("PATCH", "/api/v1/guard/policy", {"max_messages_per_thread_per_hour": 0})
        _, draft, _ = self._call(
            "POST", "/api/v1/inboxes/agent@dirgha.mail/drafts",
            {"to": ["customer@example.com"], "subject": "Draft", "text": "Body"},
        )
        status, held, _ = self._call(
            "POST", f"/api/v1/inboxes/agent@dirgha.mail/drafts/{draft['draft_id']}/send"
        )
        self.assertEqual(status, 202)
        self.assertTrue(held["held"])
        self.assertEqual(held["draft"]["status"], "held")
        hold = self.store.guard.get_hold(held["hold_id"])
        self.assertEqual((hold.source_type, hold.source_id), ("draft", draft["draft_id"]))
        status, approved, _ = self._call("POST", f"/api/v1/guard/holds/{held['hold_id']}/approve", {"reason": "ok"})
        self.assertEqual(status, 200)
        _, got, _ = self._call("GET", f"/api/v1/inboxes/agent@dirgha.mail/drafts/{draft['draft_id']}")
        self.assertEqual(got["status"], "sent")
        self.assertEqual(got["sent_message_id"], approved["message_id"])
        future = int(time.time()) + 3600
        status, sched, _ = self._call(
            "POST", "/api/v1/inboxes/agent@dirgha.mail/messages/send",
            {"to": "customer@example.com", "subject": "Later", "text": "Body", "send_at": future},
        )
        self.assertEqual(status, 202)
        sid = sched["scheduled_send_id"]
        outcomes = self.store.flush_scheduled(now=future + 1)
        self.assertEqual(outcomes[0]["status"], "held")
        _, got_sched, _ = self._call("GET", f"/api/v1/inboxes/agent@dirgha.mail/scheduled/{sid}")
        self.assertEqual(got_sched["status"], "held")
        status, approved, _ = self._call(
            "POST", f"/api/v1/guard/holds/{outcomes[0]['hold_id']}/approve", {"reason": "ok"}
        )
        self.assertEqual(status, 200)
        _, got_sched, _ = self._call("GET", f"/api/v1/inboxes/agent@dirgha.mail/scheduled/{sid}")
        self.assertEqual(got_sched["status"], "sent")
        self.assertEqual(got_sched["thread_id"], approved["thread_id"])


    def test_delete_held_draft_conflict(self) -> None:
        self._call("PATCH", "/api/v1/guard/policy", {"max_messages_per_thread_per_hour": 0})
        _, draft, _ = self._call(
            "POST", "/api/v1/inboxes/agent@dirgha.mail/drafts",
            {"to": ["customer@example.com"], "subject": "Draft", "text": "Body"},
        )
        status, held, _ = self._call("POST", f"/api/v1/inboxes/agent@dirgha.mail/drafts/{draft['draft_id']}/send")
        self.assertEqual(status, 202)
        with self.assertRaises(ApiError) as ctx:
            self._call("DELETE", f"/api/v1/inboxes/agent@dirgha.mail/drafts/{draft['draft_id']}")
        self.assertEqual(ctx.exception.code, "conflict")
        self.assertEqual(ctx.exception.status, 409)
        _, got, _ = self._call("GET", f"/api/v1/inboxes/agent@dirgha.mail/drafts/{draft['draft_id']}")
        self.assertEqual(got["status"], "held")
        status, approved, _ = self._call("POST", f"/api/v1/guard/holds/{held['hold_id']}/approve", {"reason": "ok"})
        self.assertEqual(status, 200)
        _, got, _ = self._call("GET", f"/api/v1/inboxes/agent@dirgha.mail/drafts/{draft['draft_id']}")
        self.assertEqual(got["status"], "sent")
        self.assertEqual(got["sent_message_id"], approved["message_id"])

    def test_restart_during_approval_recovers_via_api(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "inbox.db")
            store = InboxStore(db_path=db)
            store.inboxes.create_inbox(email="agent@dirgha.mail")
            api = ApiV1(store)
            api.handle("PATCH", "/api/v1/guard/policy", {}, {"max_messages_per_thread_per_hour": 0}, _admin())
            _, draft, _ = api.handle(
                "POST", "/api/v1/inboxes/agent@dirgha.mail/drafts", {},
                {"to": ["customer@example.com"], "subject": "Draft", "text": "Body"}, _admin(),
            )
            status, held, _ = api.handle(
                "POST", f"/api/v1/inboxes/agent@dirgha.mail/drafts/{draft['draft_id']}/send", {}, {}, _admin()
            )
            self.assertEqual(status, 202)
            original_apply = store._apply_hold_source_locked
            store._apply_hold_source_locked = mock.Mock(side_effect=KeyboardInterrupt)  # type: ignore[method-assign]
            with self.assertRaises(KeyboardInterrupt):
                api.handle("POST", f"/api/v1/guard/holds/{held['hold_id']}/approve", {}, {"reason": "ok"}, _admin())
            store._apply_hold_source_locked = original_apply  # type: ignore[method-assign]
            store.close()
            reopened = InboxStore(db_path=db)
            try:
                api2 = ApiV1(reopened)
                _, hold, _ = api2.handle("GET", f"/api/v1/guard/holds/{held['hold_id']}", {}, {}, _admin())
                self.assertEqual(hold["status"], "approved")
                _, got, _ = api2.handle(
                    "GET", f"/api/v1/inboxes/agent@dirgha.mail/drafts/{draft['draft_id']}", {}, {}, _admin()
                )
                self.assertEqual(got["status"], "sent")
                self.assertEqual(got["sent_message_id"], hold["message_id"])
            finally:
                reopened.close()


if __name__ == "__main__":
    unittest.main()
