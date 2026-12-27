"""v1 API: inbox resources, scoped API keys, permissions and message routes."""
from __future__ import annotations

import base64
import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

from inbox.api_v1 import ApiV1, AuthContext
from inbox.auth import CONSOLE_COOKIE, AuthPolicy, ConsoleAuth, clear_replay_cache, make_signed_headers
from inbox.errors import ApiError
from inbox.inboxes import (
    MAX_ALIASES,
    OPT_IN_PERMISSIONS,
    ORG_ONLY_PERMISSIONS,
    PERMISSIONS,
    InboxRegistry,
)
from inbox.server import InboxHTTPServer
from inbox.store import InboxStore
from postboxd.crypto_hal import schnorr_derive_pubkey


def _admin() -> AuthContext:
    return AuthContext(kind="admin", actor="test-admin")


class TestInboxRegistry(unittest.TestCase):
    def setUp(self) -> None:
        self.reg = InboxRegistry("dirgha.mail")

    def test_create_with_username_and_domain(self) -> None:
        rec, created = self.reg.create_inbox(username="support", display_name="Support")
        self.assertTrue(created)
        self.assertEqual(rec.inbox_id, "support@dirgha.mail")
        self.assertEqual(rec.email, "support@dirgha.mail")
        self.assertEqual(rec.display_name, "Support")

    def test_create_generates_unique_address(self) -> None:
        rec, _ = self.reg.create_inbox()
        self.assertRegex(rec.email, r"^agent-[0-9a-f]{8}@dirgha\.mail$")

    def test_create_rejects_plus_and_bad_address(self) -> None:
        for bad in ("a+b@dirgha.mail", "not-an-address", "a@b", "@dirgha.mail", "a b@dirgha.mail"):
            with self.assertRaises(ApiError) as ctx:
                self.reg.create_inbox(email=bad)
            self.assertEqual(ctx.exception.code, "invalid_parameter")

    def test_duplicate_address_conflicts(self) -> None:
        self.reg.create_inbox(email="dup@dirgha.mail")
        with self.assertRaises(ApiError) as ctx:
            self.reg.create_inbox(email="dup@dirgha.mail")
        self.assertEqual(ctx.exception.status, 409)

    def test_client_id_is_idempotent_and_conflicts_on_change(self) -> None:
        first, created = self.reg.create_inbox(email="one@dirgha.mail", client_id="tenant-1")
        self.assertTrue(created)
        again, created2 = self.reg.create_inbox(email="one@dirgha.mail", client_id="tenant-1")
        self.assertFalse(created2)
        self.assertEqual(first.inbox_id, again.inbox_id)
        with self.assertRaises(ApiError) as ctx:
            self.reg.create_inbox(email="two@dirgha.mail", client_id="tenant-1")
        self.assertEqual(ctx.exception.status, 409)

    def test_aliases_and_limits(self) -> None:
        rec, _ = self.reg.create_inbox(email="main@dirgha.mail")
        self.reg.add_alias(rec.inbox_id, "help@dirgha.mail")
        self.assertIn("help@dirgha.mail", rec.aliases)
        self.assertIs(self.reg.get("help@dirgha.mail"), rec)
        with self.assertRaises(ApiError):
            self.reg.add_alias(rec.inbox_id, "help@dirgha.mail")
        for i in range(MAX_ALIASES - 1):
            self.reg.add_alias(rec.inbox_id, f"a{i}@dirgha.mail")
        with self.assertRaises(ApiError) as ctx:
            self.reg.add_alias(rec.inbox_id, "overflow@dirgha.mail")
        self.assertEqual(ctx.exception.code, "limit_exceeded")
        self.reg.remove_alias(rec.inbox_id, "help@dirgha.mail")
        self.assertNotIn("help@dirgha.mail", rec.aliases)
        with self.assertRaises(ApiError):
            self.reg.remove_alias(rec.inbox_id, rec.inbox_id)

    def test_change_main_address_keeps_old_as_alias(self) -> None:
        rec, _ = self.reg.create_inbox(email="old@dirgha.mail")
        updated = self.reg.update_inbox(rec.inbox_id, {"email": "new@dirgha.mail"})
        self.assertEqual(updated.inbox_id, "old@dirgha.mail")
        self.assertEqual(updated.email, "new@dirgha.mail")
        self.assertIn("old@dirgha.mail", updated.aliases)
        self.assertIs(self.reg.get("old@dirgha.mail"), updated)
        self.assertIs(self.reg.get("new@dirgha.mail"), updated)

    def test_signature_and_metadata_rules(self) -> None:
        rec, _ = self.reg.create_inbox(email="sig@dirgha.mail")
        self.reg.update_inbox(rec.inbox_id, {"signature": {"text": "Ava\nAcme", "html": "<b>Ava</b>"}})
        self.assertEqual(rec.signature["text"], "Ava\nAcme")
        with self.assertRaises(ApiError):
            self.reg.update_inbox(rec.inbox_id, {"signature": {"text": ""}})
        self.reg.update_inbox(rec.inbox_id, {"metadata": {"tenant": "acme", "seats": 5, "active": True}})
        self.assertEqual(rec.metadata, {"tenant": "acme", "seats": 5, "active": True})
        self.reg.update_inbox(rec.inbox_id, {"metadata": {"seats": 6, "tenant": None}})
        self.assertEqual(rec.metadata, {"seats": 6, "active": True})
        self.reg.update_inbox(rec.inbox_id, {"metadata": None})
        self.assertEqual(rec.metadata, {})
        with self.assertRaises(ApiError):
            self.reg.update_inbox(rec.inbox_id, {"metadata": {"x": ["no"]}})
        with self.assertRaises(ApiError):
            self.reg.update_inbox(rec.inbox_id, {})

    def test_deactivation(self) -> None:
        rec, _ = self.reg.create_inbox(email="off@dirgha.mail")
        self.assertFalse(rec.is_deactivated())
        self.reg.update_inbox(rec.inbox_id, {"deactivated": True})
        self.assertTrue(rec.is_deactivated())
        self.reg.update_inbox(rec.inbox_id, {"deactivated": False})
        self.assertFalse(rec.is_deactivated())
        self.reg.update_inbox(rec.inbox_id, {"deactivate_at": int(time.time()) + 3600})
        self.assertFalse(rec.is_deactivated())
        self.reg.update_inbox(rec.inbox_id, {"deactivate_at": int(time.time()) - 1})
        self.assertTrue(rec.is_deactivated())

    def test_delete_revokes_inbox_scoped_keys(self) -> None:
        rec, _ = self.reg.create_inbox(email="gone@dirgha.mail")
        key, _token = self.reg.create_api_key(name="k", scope={"kind": "inbox", "inbox_id": rec.inbox_id})
        self.reg.delete_inbox(rec.inbox_id)
        self.assertIsNotNone(key.revoked_at)
        with self.assertRaises(ApiError):
            self.reg.get(rec.inbox_id)


class TestApiKeys(unittest.TestCase):
    def setUp(self) -> None:
        self.reg = InboxRegistry("dirgha.mail")
        self.inbox, _ = self.reg.create_inbox(email="agent@dirgha.mail")

    def test_token_verifies_and_secret_is_not_stored(self) -> None:
        rec, token = self.reg.create_api_key(name="main", scope={"kind": "org"})
        self.assertTrue(token.startswith(f"mm_{rec.prefix}_"))
        self.assertNotIn(token.split("_", 2)[2], json.dumps(rec.to_dict()))
        self.assertIs(self.reg.verify_token(token), rec)
        self.assertIsNone(self.reg.verify_token(token + "x"))
        self.assertIsNone(self.reg.verify_token("nope"))

    def test_whitelist_and_opt_in_permissions(self) -> None:
        full, _ = self.reg.create_api_key(name="full", scope={"kind": "org"})
        eff = self.reg.effective_permissions(full)
        self.assertIn("message_send", eff)
        self.assertNotIn("security_release", eff)
        self.assertTrue(OPT_IN_PERMISSIONS <= set(PERMISSIONS))
        restricted, _ = self.reg.create_api_key(
            name="draft-only", scope={"kind": "org"}, permissions={"draft_create": True, "draft_read": True}
        )
        self.assertEqual(self.reg.effective_permissions(restricted), {"draft_create", "draft_read"})
        self.assertFalse(self.reg.has_permission(restricted, "message_send"))
        explicit, _ = self.reg.create_api_key(
            name="releaser", scope={"kind": "org"}, permissions={"security_release": True, "message_read": True}
        )
        self.assertIn("security_release", self.reg.effective_permissions(explicit))

    def test_scope_intersection_blocks_org_permissions(self) -> None:
        key, _ = self.reg.create_api_key(
            name="inbox-key",
            scope={"kind": "inbox", "inbox_id": self.inbox.inbox_id},
            permissions={"inbox_create": True, "message_read": True},
        )
        eff = self.reg.effective_permissions(key)
        self.assertNotIn("inbox_create", eff)
        self.assertIn("message_read", eff)
        for perm in ORG_ONLY_PERMISSIONS:
            self.assertNotIn(perm, eff)

    def test_privilege_escalation_is_blocked(self) -> None:
        parent, _ = self.reg.create_api_key(
            name="parent", scope={"kind": "org"}, permissions={"message_read": True}
        )
        with self.assertRaises(ApiError) as ctx:
            self.reg.create_api_key(
                name="child", scope={"kind": "org"}, permissions={"message_send": True}, creator=parent
            )
        self.assertEqual(ctx.exception.code, "missing_permission")
        child, _ = self.reg.create_api_key(
            name="child", scope={"kind": "org"}, permissions={"message_read": True}, creator=parent
        )
        self.assertEqual(self.reg.effective_permissions(child), {"message_read"})
        # Omitted permissions inherit the parent's restricted set.
        inherited, _ = self.reg.create_api_key(name="inherited", scope={"kind": "org"}, creator=parent)
        self.assertEqual(self.reg.effective_permissions(inherited), {"message_read"})

    def test_inbox_scoped_key_cannot_create_org_key(self) -> None:
        parent, _ = self.reg.create_api_key(
            name="inbox-parent", scope={"kind": "inbox", "inbox_id": self.inbox.inbox_id}
        )
        with self.assertRaises(ApiError) as ctx:
            self.reg.create_api_key(name="org-child", scope={"kind": "org"}, creator=parent)
        self.assertEqual(ctx.exception.code, "forbidden")
        child, _ = self.reg.create_api_key(
            name="inbox-child", scope={"kind": "inbox", "inbox_id": self.inbox.inbox_id}, creator=parent
        )
        self.assertEqual(child.scope["inbox_id"], self.inbox.inbox_id)

    def test_expiry_and_revocation(self) -> None:
        expired, token = self.reg.create_api_key(name="old", scope={"kind": "org"}, expires_at=int(time.time()) - 1 if False else None)
        self.assertIsNotNone(self.reg.verify_token(token))
        self.reg.revoke_api_key(expired.api_key_id)
        self.assertIsNone(self.reg.verify_token(token))
        with self.assertRaises(ApiError):
            self.reg.create_api_key(name="past", scope={"kind": "org"}, expires_at=int(time.time()) - 10)
        future, token2 = self.reg.create_api_key(name="future", scope={"kind": "org"}, expires_at=int(time.time()) + 3600)
        self.assertIsNotNone(self.reg.verify_token(token2))
        self.assertIsNone(self.reg.verify_token(token2, now=int(time.time()) + 7200))

    def test_client_id_idempotency(self) -> None:
        first, token = self.reg.create_api_key(name="k", scope={"kind": "org"}, client_id="key-1")
        again, token2 = self.reg.create_api_key(name="k", scope={"kind": "org"}, client_id="key-1")
        self.assertIs(first, again)
        self.assertIsNone(token2)
        with self.assertRaises(ApiError) as ctx:
            self.reg.create_api_key(name="other", scope={"kind": "org"}, client_id="key-1")
        self.assertEqual(ctx.exception.status, 409)

    def test_update_and_revoke(self) -> None:
        key, _ = self.reg.create_api_key(name="k", scope={"kind": "org"}, permissions={"message_read": True})
        self.reg.update_api_key(key.api_key_id, {"name": "renamed", "permissions": {"message_read": True, "draft_read": True}})
        self.assertEqual(key.name, "renamed")
        self.assertEqual(self.reg.effective_permissions(key), {"message_read", "draft_read"})
        with self.assertRaises(ApiError):
            self.reg.update_api_key(key.api_key_id, {"permissions": {"bogus": True}})


class TestApiV1Router(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InboxStore()
        self.api = ApiV1(self.store)

    def _call(self, method: str, path: str, body: dict | None = None, auth: AuthContext | None = None, query: dict | None = None):
        return self.api.handle(method, path, query or {}, body or {}, auth or _admin())

    def test_create_list_get_update_delete_inbox(self) -> None:
        status, inbox, _ = self._call("POST", "/api/v1/inboxes", {"username": "sales", "display_name": "Sales"})
        self.assertEqual(status, 201)
        self.assertEqual(inbox["email"], "sales@dirgha.mail")
        status, listing, _ = self._call("GET", "/api/v1/inboxes")
        self.assertEqual(status, 200)
        self.assertIn("sales@dirgha.mail", [i["inbox_id"] for i in listing["inboxes"]])
        status, got, _ = self._call("GET", "/api/v1/inboxes/sales@dirgha.mail")
        self.assertEqual(got["display_name"], "Sales")
        status, patched, _ = self._call("PATCH", "/api/v1/inboxes/sales@dirgha.mail", {"display_name": "Sales Team"})
        self.assertEqual(patched["display_name"], "Sales Team")
        status, deleted, _ = self._call("DELETE", "/api/v1/inboxes/sales@dirgha.mail")
        self.assertTrue(deleted["ok"])
        with self.assertRaises(ApiError) as ctx:
            self._call("GET", "/api/v1/inboxes/sales@dirgha.mail")
        self.assertEqual(ctx.exception.status, 404)

    def test_send_list_get_reply_forward(self) -> None:
        self._call("POST", "/api/v1/inboxes", {"email": "agent@dirgha.mail", "display_name": "Agent", "signature": {"text": "-- Agent"}})
        status, sent, _ = self._call(
            "POST",
            "/api/v1/inboxes/agent@dirgha.mail/messages/send",
            {"to": "laptop@dirgha.mail", "subject": "Hello", "text": "Body text", "labels": ["outreach"]},
        )
        self.assertEqual(status, 200)
        msg = sent["message"]
        self.assertEqual(msg["from"], "agent@dirgha.mail")
        self.assertEqual(msg["to"], ["laptop@dirgha.mail"])
        self.assertIn("-- Agent", msg["text"])
        self.assertEqual(msg["labels"], ["outreach"])
        self.assertEqual(msg["from_name"], "Agent")
        status, listing, _ = self._call("GET", "/api/v1/inboxes/agent@dirgha.mail/messages")
        self.assertGreaterEqual(listing["count"], 1)
        status, got, _ = self._call("GET", f"/api/v1/inboxes/agent@dirgha.mail/messages/{msg['message_id']}")
        self.assertEqual(got["subject"], "Hello")
        status, reply, _ = self._call(
            "POST",
            f"/api/v1/inboxes/agent@dirgha.mail/messages/{msg['message_id']}/reply",
            {"text": "Following up"},
        )
        self.assertEqual(reply["message"]["in_reply_to"], msg["message_id"])
        self.assertTrue(reply["message"]["subject"].startswith("Re:"))
        status, fwd, _ = self._call(
            "POST",
            f"/api/v1/inboxes/agent@dirgha.mail/messages/{msg['message_id']}/forward",
            {"to": "phone@dirgha.mail", "text": "FYI"},
        )
        self.assertTrue(fwd["message"]["subject"].startswith("Fwd:"))
        self.assertIn("Forwarded message", fwd["message"]["text"])

    def test_labels_update_and_trash_visibility(self) -> None:
        self._call("POST", "/api/v1/inboxes", {"email": "lab@dirgha.mail"})
        _, sent, _ = self._call(
            "POST", "/api/v1/inboxes/lab@dirgha.mail/messages/send",
            {"to": "laptop@dirgha.mail", "subject": "Tag me", "text": "x"},
        )
        mid = sent["message_id"]
        _, updated, _ = self._call(
            "PATCH", f"/api/v1/inboxes/lab@dirgha.mail/messages/{mid}", {"add_labels": ["needs-review"]}
        )
        self.assertIn("needs-review", updated["labels"])
        _, removed, _ = self._call(
            "PATCH", f"/api/v1/inboxes/lab@dirgha.mail/messages/{mid}", {"remove_labels": ["needs-review"]}
        )
        self.assertNotIn("needs-review", removed["labels"])
        self._call("DELETE", f"/api/v1/inboxes/lab@dirgha.mail/messages/{mid}")
        _, default_list, _ = self._call("GET", "/api/v1/inboxes/lab@dirgha.mail/messages")
        self.assertNotIn(mid, [m["message_id"] for m in default_list["messages"]])
        _, with_trash, _ = self._call("GET", "/api/v1/inboxes/lab@dirgha.mail/messages", query={"include_trash": ["true"]})
        self.assertIn(mid, [m["message_id"] for m in with_trash["messages"]])

    def test_attachments_and_raw(self) -> None:
        self._call("POST", "/api/v1/inboxes", {"email": "att@dirgha.mail"})
        content = base64.b64encode(b"hello attachment").decode()
        _, sent, _ = self._call(
            "POST", "/api/v1/inboxes/att@dirgha.mail/messages/send",
            {"to": "laptop@dirgha.mail", "subject": "File", "text": "see attached",
             "attachments": [{"filename": "note.txt", "content_type": "text/plain", "content": content}]},
        )
        att = sent["message"]["attachments"][0]
        self.assertEqual(att["filename"], "note.txt")
        self.assertEqual(att["size"], len(b"hello attachment"))
        _, raw, _ = self._call("GET", f"/api/v1/inboxes/att@dirgha.mail/messages/{sent['message_id']}/raw")
        self.assertIn(b"Subject: File", raw.body)
        _, blob, _ = self._call(
            "GET", f"/api/v1/inboxes/att@dirgha.mail/messages/{sent['message_id']}/attachments/{att['attachment_id']}"
        )
        self.assertEqual(blob.body, b"hello attachment")

    def test_deactivated_inbox_refuses_send(self) -> None:
        self._call("POST", "/api/v1/inboxes", {"email": "sleep@dirgha.mail"})
        self._call("PATCH", "/api/v1/inboxes/sleep@dirgha.mail", {"deactivated": True})
        with self.assertRaises(ApiError) as ctx:
            self._call("POST", "/api/v1/inboxes/sleep@dirgha.mail/messages/send",
                       {"to": "laptop@dirgha.mail", "subject": "x", "text": "y"})
        self.assertEqual(ctx.exception.code, "inbox_deactivated")

    def test_inbox_scoped_key_is_limited_to_its_inbox(self) -> None:
        self._call("POST", "/api/v1/inboxes", {"email": "one@dirgha.mail"})
        self._call("POST", "/api/v1/inboxes", {"email": "two@dirgha.mail"})
        _, key_view, _ = self._call(
            "POST", "/api/v1/api-keys",
            {"name": "one-key", "scope": {"kind": "inbox", "inbox_id": "one@dirgha.mail"}},
        )
        token = key_view["api_key"]
        rec = self.store.inboxes.verify_token(token)
        assert rec is not None
        auth = AuthContext(kind="api_key", key=rec, actor="api_key:test")
        _, listing, _ = self._call("GET", "/api/v1/inboxes", auth=auth)
        self.assertEqual([i["inbox_id"] for i in listing["inboxes"]], ["one@dirgha.mail"])
        with self.assertRaises(ApiError) as ctx:
            self._call("GET", "/api/v1/inboxes/two@dirgha.mail", auth=auth)
        self.assertEqual(ctx.exception.code, "forbidden")
        with self.assertRaises(ApiError) as ctx:
            self._call("POST", "/api/v1/inboxes", {"email": "three@dirgha.mail"}, auth=auth)
        self.assertEqual(ctx.exception.code, "missing_permission")

    def test_restricted_key_permission_denied(self) -> None:
        self._call("POST", "/api/v1/inboxes", {"email": "ro@dirgha.mail"})
        _, key_view, _ = self._call(
            "POST", "/api/v1/api-keys",
            {"name": "reader", "scope": {"kind": "org"}, "permissions": {"message_read": True}},
        )
        rec = self.store.inboxes.verify_token(key_view["api_key"])
        assert rec is not None
        auth = AuthContext(kind="api_key", key=rec, actor="api_key:test")
        status, _, _ = self._call("GET", "/api/v1/inboxes/ro@dirgha.mail/messages", auth=auth)
        self.assertEqual(status, 200)
        with self.assertRaises(ApiError) as ctx:
            self._call("POST", "/api/v1/inboxes/ro@dirgha.mail/messages/send",
                       {"to": "laptop@dirgha.mail", "subject": "x", "text": "y"}, auth=auth)
        self.assertEqual(ctx.exception.code, "missing_permission")
        self.assertIn("message_send", ctx.exception.message)

    def test_pagination_and_search(self) -> None:
        self._call("POST", "/api/v1/inboxes", {"email": "page@dirgha.mail"})
        for i in range(5):
            self._call("POST", "/api/v1/inboxes/page@dirgha.mail/messages/send",
                       {"to": "laptop@dirgha.mail", "subject": f"Item {i}", "text": f"body {i}"})
        _, first, _ = self._call("GET", "/api/v1/inboxes/page@dirgha.mail/messages", query={"limit": ["2"]})
        self.assertEqual(first["count"], 2)
        self.assertIn("next_page_token", first)
        _, second, _ = self._call(
            "GET", "/api/v1/inboxes/page@dirgha.mail/messages",
            query={"limit": ["2"], "page_token": [first["next_page_token"]]},
        )
        self.assertEqual(second["count"], 2)
        self.assertNotEqual(
            [m["message_id"] for m in first["messages"]],
            [m["message_id"] for m in second["messages"]],
        )
        _, found, _ = self._call("GET", "/api/v1/inboxes/page@dirgha.mail/messages/search", query={"q": ["Item 3"]})
        self.assertEqual(found["count"], 1)
        self.assertEqual(found["messages"][0]["subject"], "Item 3")

    def test_organization_view_lists_permissions(self) -> None:
        status, org, _ = self._call("GET", "/api/v1/organizations")
        self.assertEqual(status, 200)
        self.assertEqual(org["organization_id"], "dirgha.mail")
        names = {p["name"] for p in org["permissions"]}
        self.assertEqual(names, set(PERMISSIONS))
        self.assertTrue(any(p["opt_in"] for p in org["permissions"]))

    def test_unknown_route_and_method(self) -> None:
        with self.assertRaises(ApiError) as ctx:
            self._call("GET", "/api/v1/nope")
        self.assertEqual(ctx.exception.status, 404)
        with self.assertRaises(ApiError) as ctx:
            self._call("PUT", "/api/v1/inboxes")
        self.assertEqual(ctx.exception.status, 405)
        self.assertEqual(ctx.exception.code, "method_not_allowed")
        self.assertIn("GET", ctx.exception.extra.get("allow", []))
        self.assertIn("POST", ctx.exception.extra.get("allow", []))


class TestApiV1Adversarial(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InboxStore()
        self.api = ApiV1(self.store)

    def _call(self, method: str, path: str, body: dict | None = None, auth: AuthContext | None = None, query: dict | None = None):
        return self.api.handle(method, path, query or {}, body or {}, auth or _admin())

    def _key_auth(self, permissions: dict | None = None, scope: dict | None = None) -> AuthContext:
        rec, token = self.store.inboxes.create_api_key(
            name="test", scope=scope or {"kind": "org"}, permissions=permissions
        )
        assert token is not None
        return AuthContext(kind="api_key", key=rec, actor="api_key:test")

    def test_shared_thread_does_not_leak_other_participants_messages(self) -> None:
        self._call("POST", "/api/v1/inboxes", {"email": "a@dirgha.mail"})
        self._call("POST", "/api/v1/inboxes", {"email": "b@dirgha.mail"})
        self._call("POST", "/api/v1/inboxes", {"email": "c@dirgha.mail"})
        _, sent, _ = self._call(
            "POST", "/api/v1/inboxes/a@dirgha.mail/messages/send",
            {"to": "b@dirgha.mail", "subject": "Shared", "text": "from a to b"},
        )
        # B replies to C only inside the same thread.
        self.store.compose(
            "b@dirgha.mail", "c@dirgha.mail", "Re: Shared", "b to c only",
            reply_to_thread=sent["thread_id"],
        )
        _, listing, _ = self._call("GET", "/api/v1/inboxes/a@dirgha.mail/messages")
        self.assertEqual([m["text"] for m in listing["messages"]], ["from a to b"])
        _, thread, _ = self._call("GET", f"/api/v1/inboxes/a@dirgha.mail/threads/{sent['thread_id']}")
        self.assertEqual([m["text"] for m in thread["messages"]], ["from a to b"])
        # The message between B and C is not reachable through A's inbox.
        b_to_c = [m for m in self.store.thread(sent["thread_id"])["messages"] if m["human_markdown"] == "b to c only"][0]
        with self.assertRaises(ApiError) as ctx:
            self._call("GET", f"/api/v1/inboxes/a@dirgha.mail/messages/{b_to_c['id']}")
        self.assertEqual(ctx.exception.status, 404)

    def test_hidden_labels_block_raw_attachment_forward_and_thread(self) -> None:
        self._call("POST", "/api/v1/inboxes", {"email": "sec@dirgha.mail"})
        content = base64.b64encode(b"secret bytes").decode()
        _, sent, _ = self._call(
            "POST", "/api/v1/inboxes/sec@dirgha.mail/messages/send",
            {"to": "laptop@dirgha.mail", "subject": "Spammy", "text": "buy now",
             "attachments": [{"filename": "a.txt", "content_type": "text/plain", "content": content}]},
        )
        mid = sent["message_id"]
        att = sent["message"]["attachments"][0]["attachment_id"]
        self._call("PATCH", f"/api/v1/inboxes/sec@dirgha.mail/messages/{mid}", {"add_labels": ["spam"]})
        reader = self._key_auth({"message_read": True, "message_reply": True})
        for path in (
            f"/api/v1/inboxes/sec@dirgha.mail/messages/{mid}",
            f"/api/v1/inboxes/sec@dirgha.mail/messages/{mid}/raw",
            f"/api/v1/inboxes/sec@dirgha.mail/messages/{mid}/attachments/{att}",
        ):
            with self.assertRaises(ApiError) as ctx:
                self._call("GET", path, auth=reader)
            self.assertEqual(ctx.exception.status, 404, path)
        with self.assertRaises(ApiError) as ctx:
            self._call("POST", f"/api/v1/inboxes/sec@dirgha.mail/messages/{mid}/forward",
                       {"to": "phone@dirgha.mail"}, auth=reader)
        self.assertEqual(ctx.exception.status, 404)
        with self.assertRaises(ApiError) as ctx:
            self._call("GET", f"/api/v1/inboxes/sec@dirgha.mail/threads/{sent['thread_id']}", auth=reader)
        self.assertEqual(ctx.exception.status, 404)
        # The label permission alone is not enough: the include flag is required too.
        spam_reader = self._key_auth({"message_read": True, "label_spam_read": True, "message_reply": True})
        for path in (
            f"/api/v1/inboxes/sec@dirgha.mail/messages/{mid}",
            f"/api/v1/inboxes/sec@dirgha.mail/messages/{mid}/raw",
            f"/api/v1/inboxes/sec@dirgha.mail/messages/{mid}/attachments/{att}",
        ):
            with self.assertRaises(ApiError) as ctx:
                self._call("GET", path, auth=spam_reader)
            self.assertEqual(ctx.exception.status, 404, path)
        with self.assertRaises(ApiError) as ctx:
            self._call("POST", f"/api/v1/inboxes/sec@dirgha.mail/messages/{mid}/forward",
                       {"to": "phone@dirgha.mail"}, auth=spam_reader)
        self.assertEqual(ctx.exception.status, 404)
        # With the label permission and include_spam the message is readable on every route.
        status, got, _ = self._call(
            "GET", f"/api/v1/inboxes/sec@dirgha.mail/messages/{mid}", query={"include_spam": ["true"]}, auth=spam_reader
        )
        self.assertEqual(status, 200)
        self.assertIn("spam", got["labels"])
        status, raw, _ = self._call(
            "GET", f"/api/v1/inboxes/sec@dirgha.mail/messages/{mid}/raw", query={"include_spam": ["true"]}, auth=spam_reader
        )
        self.assertEqual(status, 200)
        self.assertIn(b"buy now", raw.body)
        status, blob, _ = self._call(
            "GET", f"/api/v1/inboxes/sec@dirgha.mail/messages/{mid}/attachments/{att}",
            query={"include_spam": ["true"]}, auth=spam_reader,
        )
        self.assertEqual(status, 200)
        status, fwd, _ = self._call(
            "POST", f"/api/v1/inboxes/sec@dirgha.mail/messages/{mid}/forward",
            {"to": "phone@dirgha.mail"}, query={"include_spam": ["true"]}, auth=spam_reader,
        )
        self.assertEqual(status, 200)
        # The include flag without the label permission still hides the message.
        plain = self._key_auth({"message_read": True})
        with self.assertRaises(ApiError) as ctx:
            self._call(
                "GET", f"/api/v1/inboxes/sec@dirgha.mail/messages/{mid}", query={"include_spam": ["true"]}, auth=plain
            )
        self.assertEqual(ctx.exception.status, 404)

    def test_restricted_key_cannot_escalate_via_update_or_null_permissions(self) -> None:
        self._call("POST", "/api/v1/inboxes", {"email": "esc@dirgha.mail"})
        parent, _ = self.store.inboxes.create_api_key(
            name="parent", scope={"kind": "org"},
            permissions={"api_key_update": True, "api_key_create": True, "message_read": True},
        )
        auth = AuthContext(kind="api_key", key=parent, actor="api_key:parent")
        target, _ = self.store.inboxes.create_api_key(
            name="target", scope={"kind": "org"}, permissions={"message_read": True}
        )
        with self.assertRaises(ApiError) as ctx:
            self._call("PATCH", f"/api/v1/api-keys/{target.api_key_id}", {"permissions": None}, auth=auth)
        self.assertEqual(ctx.exception.code, "missing_permission")
        with self.assertRaises(ApiError) as ctx:
            self._call("PATCH", f"/api/v1/api-keys/{target.api_key_id}", {"permissions": {"message_send": True}}, auth=auth)
        self.assertEqual(ctx.exception.code, "missing_permission")
        # A restricted creator cannot mint a child with an explicit permission it lacks.
        with self.assertRaises(ApiError) as ctx:
            self._call("POST", "/api/v1/api-keys",
                       {"name": "child", "scope": {"kind": "org"}, "permissions": {"message_send": True}}, auth=auth)
        self.assertEqual(ctx.exception.code, "missing_permission")
        # Inheriting the parent's restricted set is allowed.
        status, child, _ = self._call("POST", "/api/v1/api-keys", {"name": "child", "scope": {"kind": "org"}}, auth=auth)
        self.assertEqual(status, 201)
        self.assertEqual(set(child["effective_permissions"]), {"api_key_update", "api_key_create", "message_read"})

    def test_child_key_cannot_outlive_creator(self) -> None:
        future = int(time.time()) + 3600
        parent, _ = self.store.inboxes.create_api_key(name="parent", scope={"kind": "org"}, expires_at=future)
        with self.assertRaises(ApiError) as ctx:
            self.store.inboxes.create_api_key(name="child", scope={"kind": "org"}, expires_at=future + 3600, creator=parent)
        self.assertEqual(ctx.exception.code, "invalid_parameter")
        child, _ = self.store.inboxes.create_api_key(name="child", scope={"kind": "org"}, creator=parent)
        self.assertEqual(child.expires_at, future)
        earlier, _ = self.store.inboxes.create_api_key(name="earlier", scope={"kind": "org"}, expires_at=future - 60, creator=parent)
        self.assertEqual(earlier.expires_at, future - 60)

    def test_client_id_fingerprint_covers_every_creation_field(self) -> None:
        self._call("POST", "/api/v1/inboxes", {"email": "idem@dirgha.mail", "client_id": "c1", "metadata": {"a": 1}})
        with self.assertRaises(ApiError) as ctx:
            self._call("POST", "/api/v1/inboxes", {"email": "idem@dirgha.mail", "client_id": "c1", "metadata": {"a": 2}})
        self.assertEqual(ctx.exception.status, 409)
        with self.assertRaises(ApiError) as ctx:
            self._call("POST", "/api/v1/inboxes", {"email": "idem@dirgha.mail", "client_id": "c1", "signature": {"text": "sig"}})
        self.assertEqual(ctx.exception.status, 409)
        with self.assertRaises(ApiError) as ctx:
            self._call("POST", "/api/v1/inboxes", {"email": 123, "client_id": "c1"})
        self.assertEqual(ctx.exception.code, "invalid_parameter")
        # Key client_id covers expires_at too.
        exp = int(time.time()) + 3600
        self._call("POST", "/api/v1/api-keys", {"name": "k", "scope": {"kind": "org"}, "client_id": "k1", "expires_at": exp})
        with self.assertRaises(ApiError) as ctx:
            self._call("POST", "/api/v1/api-keys", {"name": "k", "scope": {"kind": "org"}, "client_id": "k1", "expires_at": exp + 60})
        self.assertEqual(ctx.exception.status, 409)

    def test_malformed_page_tokens_are_structured_errors(self) -> None:
        self._call("POST", "/api/v1/inboxes", {"email": "tok@dirgha.mail"})
        for token in ("!!!", base64.urlsafe_b64encode(b"null").decode().rstrip("="),
                      base64.urlsafe_b64encode(b'{"o":[]}').decode().rstrip("="),
                      base64.urlsafe_b64encode(b'{"o":-1}').decode().rstrip("=")):
            with self.assertRaises(ApiError) as ctx:
                self._call("GET", "/api/v1/inboxes/tok@dirgha.mail/messages", query={"page_token": [token]})
            self.assertEqual(ctx.exception.code, "invalid_parameter", token)

    def test_expired_and_revoked_keys_are_rejected(self) -> None:
        rec, token = self.store.inboxes.create_api_key(name="short", scope={"kind": "org"}, expires_at=int(time.time()) + 60)
        self.assertIsNotNone(self.store.inboxes.verify_token(token))
        self.assertIsNone(self.store.inboxes.verify_token(token, now=int(time.time()) + 120))
        self.store.inboxes.revoke_api_key(rec.api_key_id)
        self.assertIsNone(self.store.inboxes.verify_token(token))


    def test_thread_summary_never_discloses_excluded_messages(self) -> None:
        self._call("POST", "/api/v1/inboxes", {"email": "a@dirgha.mail"})
        self._call("POST", "/api/v1/inboxes", {"email": "b@dirgha.mail"})
        self._call("POST", "/api/v1/inboxes", {"email": "c@dirgha.mail"})
        _, sent, _ = self._call(
            "POST", "/api/v1/inboxes/a@dirgha.mail/messages/send",
            {"to": "b@dirgha.mail", "subject": "Shared", "text": "from a to b"},
        )
        tid = sent["thread_id"]
        self.store.compose("b@dirgha.mail", "c@dirgha.mail", "Re: Shared", "b to c only", reply_to_thread=tid)
        _, thread, _ = self._call("GET", f"/api/v1/inboxes/a@dirgha.mail/threads/{tid}")
        self.assertEqual(thread["message_count"], 1)
        self.assertEqual(thread["snippet"], "from a to b")
        self.assertEqual(thread["to"], ["b@dirgha.mail"])
        self.assertNotIn("b to c only", json.dumps(thread))
        _, listing, _ = self._call("GET", "/api/v1/inboxes/a@dirgha.mail/threads")
        self.assertNotIn("b to c only", json.dumps(listing))
        _, found, _ = self._call("GET", "/api/v1/inboxes/a@dirgha.mail/threads/search", query={"q": ["b to c only"]})
        self.assertEqual(found["count"], 0)
        # B sees both messages of the thread.
        _, b_thread, _ = self._call("GET", f"/api/v1/inboxes/b@dirgha.mail/threads/{tid}")
        self.assertEqual(b_thread["message_count"], 2)
        self.assertEqual(b_thread["snippet"], "b to c only")

    def test_org_wide_threads_aggregate_every_inbox(self) -> None:
        self._call("POST", "/api/v1/inboxes", {"email": "a@dirgha.mail"})
        self._call("POST", "/api/v1/inboxes", {"email": "b@dirgha.mail"})
        self._call("POST", "/api/v1/inboxes", {"email": "c@dirgha.mail"})
        _, sent, _ = self._call(
            "POST", "/api/v1/inboxes/a@dirgha.mail/messages/send",
            {"to": "b@dirgha.mail", "subject": "Shared", "text": "from a to b"},
        )
        tid = sent["thread_id"]
        self.store.compose("b@dirgha.mail", "c@dirgha.mail", "Re: Shared", "b to c only", reply_to_thread=tid)
        org_key = self._key_auth({"message_read": True})
        _, listing, _ = self._call("GET", "/api/v1/threads", auth=org_key)
        mine = [t for t in listing["threads"] if t["thread_id"] == tid]
        self.assertEqual(len(mine), 1)
        self.assertEqual(mine[0]["message_count"], 2)
        self.assertEqual(mine[0]["snippet"], "b to c only")
        _, thread, _ = self._call("GET", f"/api/v1/threads/{tid}", auth=org_key)
        self.assertEqual([m["text"] for m in thread["messages"]], ["from a to b", "b to c only"])
        _, found, _ = self._call("GET", "/api/v1/threads/search", query={"q": ["b to c only"]}, auth=org_key)
        self.assertEqual(found["count"], 1)
        # An inbox-scoped key still sees only its own inbox's messages.
        a_key = self._key_auth({"message_read": True}, scope={"kind": "inbox", "inbox_id": "a@dirgha.mail"})
        _, a_thread, _ = self._call("GET", f"/api/v1/threads/{tid}", auth=a_key)
        self.assertEqual([m["text"] for m in a_thread["messages"]], ["from a to b"])
        self.assertEqual(a_thread["message_count"], 1)

    def test_thread_label_update_requires_visibility_and_label_permission(self) -> None:
        self._call("POST", "/api/v1/inboxes", {"email": "a@dirgha.mail"})
        self._call("POST", "/api/v1/inboxes", {"email": "b@dirgha.mail"})
        self._call("POST", "/api/v1/inboxes", {"email": "c@dirgha.mail"})
        _, sent, _ = self._call(
            "POST", "/api/v1/inboxes/a@dirgha.mail/messages/send",
            {"to": "b@dirgha.mail", "subject": "Shared", "text": "from a to b"},
        )
        tid = sent["thread_id"]
        self.store.compose("b@dirgha.mail", "c@dirgha.mail", "Re: Shared", "b to c only", reply_to_thread=tid)
        updater = self._key_auth({"message_read": True, "message_update": True})
        with self.assertRaises(ApiError) as ctx:
            self._call("PATCH", f"/api/v1/inboxes/a@dirgha.mail/threads/{tid}", {"add_labels": ["needs-review"]}, auth=updater)
        self.assertEqual(ctx.exception.status, 403)
        # A thread the key can fully see still refuses restricted labels it cannot see.
        _, own, _ = self._call(
            "POST", "/api/v1/inboxes/a@dirgha.mail/messages/send",
            {"to": "laptop@dirgha.mail", "subject": "Solo", "text": "only a"},
        )
        with self.assertRaises(ApiError) as ctx:
            self._call("PATCH", f"/api/v1/inboxes/a@dirgha.mail/threads/{own['thread_id']}", {"add_labels": ["spam"]}, auth=updater)
        self.assertEqual(ctx.exception.code, "missing_permission")
        status, updated, _ = self._call(
            "PATCH", f"/api/v1/inboxes/a@dirgha.mail/threads/{own['thread_id']}", {"add_labels": ["needs-review"]}, auth=updater
        )
        self.assertEqual(status, 200)
        self.assertIn("needs-review", updated["labels"])
        self.assertEqual(updated["message_count"], 1)

    def test_restricted_label_mutation_is_refused_and_never_leaks_body(self) -> None:
        self._call("POST", "/api/v1/inboxes", {"email": "sec@dirgha.mail"})
        _, sent, _ = self._call(
            "POST", "/api/v1/inboxes/sec@dirgha.mail/messages/send",
            {"to": "laptop@dirgha.mail", "subject": "Spammy", "text": "buy now"},
        )
        mid = sent["message_id"]
        updater = self._key_auth({"message_read": True, "message_update": True, "message_send": True})
        with self.assertRaises(ApiError) as ctx:
            self._call("PATCH", f"/api/v1/inboxes/sec@dirgha.mail/messages/{mid}", {"add_labels": ["spam"]}, auth=updater)
        self.assertEqual(ctx.exception.code, "missing_permission")
        self.assertNotIn("spam", self.store.find_message(mid)[1].get("labels", []))
        with self.assertRaises(ApiError) as ctx:
            self._call(
                "POST", "/api/v1/inboxes/sec@dirgha.mail/messages/send",
                {"to": "laptop@dirgha.mail", "subject": "x", "text": "y", "labels": ["spam"]}, auth=updater,
            )
        self.assertEqual(ctx.exception.code, "missing_permission")
        # With the label permission the update succeeds and returns the message.
        spam_updater = self._key_auth({"message_read": True, "message_update": True, "label_spam_read": True})
        status, updated, _ = self._call(
            "PATCH", f"/api/v1/inboxes/sec@dirgha.mail/messages/{mid}", {"add_labels": ["spam"]}, auth=spam_updater
        )
        self.assertEqual(status, 200)
        self.assertIn("spam", updated["labels"])

    def test_idempotent_replay_with_server_defaults(self) -> None:
        # Generated-address inbox replay returns the original inbox.
        status, first, _ = self._call("POST", "/api/v1/inboxes", {"client_id": "gen-1", "display_name": "Gen"})
        self.assertEqual(status, 201)
        status, again, _ = self._call("POST", "/api/v1/inboxes", {"client_id": "gen-1", "display_name": "Gen"})
        self.assertEqual(status, 200)
        self.assertEqual(again["inbox_id"], first["inbox_id"])
        with self.assertRaises(ApiError) as ctx:
            self._call("POST", "/api/v1/inboxes", {"client_id": "gen-1", "display_name": "Other"})
        self.assertEqual(ctx.exception.status, 409)
        # Child key replay with inherited permissions and expiry.
        future = int(time.time()) + 3600
        parent, _ = self.store.inboxes.create_api_key(
            name="parent", scope={"kind": "org"}, permissions={"message_read": True, "api_key_create": True},
            expires_at=future,
        )
        auth = AuthContext(kind="api_key", key=parent, actor="api_key:parent")
        status, child, _ = self._call(
            "POST", "/api/v1/api-keys", {"name": "child", "scope": {"kind": "org"}, "client_id": "kid-1"}, auth=auth
        )
        self.assertEqual(status, 201)
        self.assertTrue(child["api_key"].startswith("mm_"))
        status, replay, _ = self._call(
            "POST", "/api/v1/api-keys", {"name": "child", "scope": {"kind": "org"}, "client_id": "kid-1"}, auth=auth
        )
        self.assertEqual(status, 200)
        self.assertEqual(replay["api_key_id"], child["api_key_id"])
        self.assertNotIn("api_key", replay)
        self.assertEqual(replay["expires_at"], future)
        with self.assertRaises(ApiError) as ctx:
            self._call(
                "POST", "/api/v1/api-keys",
                {"name": "child", "scope": {"kind": "org"}, "client_id": "kid-1", "permissions": {"message_read": True}},
                auth=auth,
            )
        self.assertEqual(ctx.exception.status, 409)


class _HTTPBase(unittest.TestCase):
    def setUp(self) -> None:
        clear_replay_cache()
        self.store = InboxStore()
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
                raw = resp.read()
                ctype = resp.headers.get("Content-Type", "")
                return resp.status, (json.loads(raw) if "json" in ctype else raw), dict(resp.headers)
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                return exc.code, json.loads(raw), dict(exc.headers)
            except json.JSONDecodeError:
                return exc.code, raw, dict(exc.headers)


class TestApiV1HTTP(_HTTPBase):
    def test_local_admin_can_create_inbox_and_key_then_bearer_works(self) -> None:
        status, inbox, _ = self._request("POST", "/api/v1/inboxes", {"username": "http", "display_name": "HTTP"})
        self.assertEqual(status, 201)
        self.assertEqual(inbox["email"], "http@dirgha.mail")
        status, key, _ = self._request("POST", "/api/v1/api-keys", {"name": "http-key", "scope": {"kind": "org"}})
        self.assertEqual(status, 201)
        token = key["api_key"]
        self.assertTrue(token.startswith("mm_"))
        status, listing, _ = self._request("GET", "/api/v1/inboxes", headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(status, 200)
        self.assertIn("http@dirgha.mail", [i["inbox_id"] for i in listing["inboxes"]])
        # The secret is never returned again.
        status, got, _ = self._request("GET", f"/api/v1/api-keys/{key['api_key_id']}", headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(status, 200)
        self.assertNotIn("api_key", got)

    def test_invalid_bearer_is_401_with_code(self) -> None:
        status, payload, _ = self._request("GET", "/api/v1/inboxes", headers={"Authorization": "Bearer mm_dead_beef"})
        self.assertEqual(status, 401)
        self.assertEqual(payload["code"], "invalid_api_key")
        self.assertIn("fix", payload)

    def test_invalid_json_is_400(self) -> None:
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/api/v1/inboxes",
            data=b"{not json",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req, timeout=5)
        self.assertEqual(ctx.exception.code, 400)
        payload = json.loads(ctx.exception.read())
        self.assertEqual(payload["code"], "invalid_json")

    def test_patch_and_delete_work_over_http(self) -> None:
        self._request("POST", "/api/v1/inboxes", {"email": "edit@dirgha.mail"})
        status, patched, _ = self._request("PATCH", "/api/v1/inboxes/edit@dirgha.mail", {"display_name": "Edited"})
        self.assertEqual(status, 200)
        self.assertEqual(patched["display_name"], "Edited")
        status, deleted, _ = self._request("DELETE", "/api/v1/inboxes/edit@dirgha.mail")
        self.assertEqual(status, 200)
        self.assertTrue(deleted["ok"])

    def test_attachment_download_is_raw_bytes(self) -> None:
        self._request("POST", "/api/v1/inboxes", {"email": "bin@dirgha.mail"})
        content = base64.b64encode(b"\x00\x01binary").decode()
        status, sent, _ = self._request(
            "POST", "/api/v1/inboxes/bin@dirgha.mail/messages/send",
            {"to": "laptop@dirgha.mail", "subject": "bin", "text": "x",
             "attachments": [{"filename": "a.bin", "content_type": "application/octet-stream", "content": content}]},
        )
        self.assertEqual(status, 200)
        att = sent["message"]["attachments"][0]
        status, raw, headers = self._request(
            "GET", f"/api/v1/inboxes/bin@dirgha.mail/messages/{sent['message_id']}/attachments/{att['attachment_id']}"
        )
        self.assertEqual(status, 200)
        self.assertEqual(raw, b"\x00\x01binary")
        self.assertIn("attachment", headers.get("Content-Disposition", ""))

    def test_non_admin_signed_key_is_forbidden(self) -> None:
        pub, priv = schnorr_derive_pubkey("22" * 32), "22" * 32
        self.httpd.auth = AuthPolicy({pub: "viewer"})
        headers = make_signed_headers(pub, priv, "GET", "/api/v1/inboxes")
        status, payload, _ = self._request("GET", "/api/v1/inboxes", headers=headers)
        self.assertEqual(status, 403)
        self.assertEqual(payload["code"], "forbidden")
        headers = make_signed_headers(pub, priv, "POST", "/api/v1/inboxes", b'{"email":"x@dirgha.mail"}')
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/api/v1/inboxes",
            data=b'{"email":"x@dirgha.mail"}',
            headers={**headers, "Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req, timeout=5)
        self.assertEqual(ctx.exception.code, 403)

    def test_console_viewer_is_forbidden_and_admin_needs_csrf(self) -> None:
        viewer = ConsoleAuth(password="pw", role="viewer")
        token, _csrf, _ttl = viewer.make_session()
        self.httpd.console = viewer
        status, payload, _ = self._request("GET", "/api/v1/inboxes", headers={"Cookie": f"{CONSOLE_COOKIE}={token}"})
        self.assertEqual(status, 403)
        self.assertEqual(payload["code"], "forbidden")
        admin = ConsoleAuth(password="pw", role="admin")
        token, csrf, _ttl = admin.make_session()
        self.httpd.console = admin
        cookie = {"Cookie": f"{CONSOLE_COOKIE}={token}"}
        status, payload, _ = self._request("GET", "/api/v1/inboxes", headers=cookie)
        self.assertEqual(status, 200)
        status, payload, _ = self._request("POST", "/api/v1/inboxes", {"email": "csrf@dirgha.mail"}, headers=cookie)
        self.assertEqual(status, 403)
        self.assertIn("CSRF", payload["message"])
        status, payload, _ = self._request(
            "POST", "/api/v1/inboxes", {"email": "csrf@dirgha.mail"}, headers={**cookie, "X-CSRF-Token": csrf}
        )
        self.assertEqual(status, 201)

    def test_method_not_allowed_has_allow_header(self) -> None:
        status, payload, headers = self._request("PUT", "/api/v1/inboxes", {"email": "x@dirgha.mail"})
        self.assertEqual(status, 405)
        self.assertEqual(payload["code"], "method_not_allowed")
        self.assertIn("GET", headers.get("Allow", ""))

    def test_signed_auth_still_works_for_v1(self) -> None:
        self.httpd.auth = AuthPolicy({})
        pub, priv = schnorr_derive_pubkey("11" * 32), "11" * 32
        self.httpd.auth = AuthPolicy({pub: "admin"})
        status, payload, _ = self._request("GET", "/api/v1/inboxes")
        self.assertEqual(status, 401)
        self.assertEqual(payload["code"], "unauthorized")
        headers = make_signed_headers(pub, priv, "GET", "/api/v1/inboxes")
        status, payload, _ = self._request("GET", "/api/v1/inboxes", headers=headers)
        self.assertEqual(status, 200)
        self.assertIn("inboxes", payload)


class TestPersistenceAndMigration(unittest.TestCase):
    def test_inboxes_and_keys_survive_reopen(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "inbox.db")
            store = InboxStore(db_path=db)
            store.inboxes.create_inbox(email="persist@dirgha.mail", display_name="Persist")
            rec, token = store.inboxes.create_api_key(name="persist-key", scope={"kind": "org"})
            store._persist()
            store.close()
            reopened = InboxStore(db_path=db)
            got = reopened.inboxes.get("persist@dirgha.mail")
            self.assertEqual(got.display_name, "Persist")
            self.assertIsNotNone(reopened.inboxes.verify_token(token))
            self.assertEqual(reopened.inboxes.get_api_key(rec.api_key_id).name, "persist-key")
            reopened.close()

    def test_unknown_snapshot_keys_survive_a_save(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "inbox.db")
            store = InboxStore(db_path=db)
            store._extra_snapshot["future_feature"] = {"kept": True}
            store._persist()
            store.close()
            reopened = InboxStore(db_path=db)
            self.assertEqual(reopened._extra_snapshot.get("future_feature"), {"kept": True})
            reopened.close()


if __name__ == "__main__":
    unittest.main()
