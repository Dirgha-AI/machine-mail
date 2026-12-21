"""Read-only JMAP subset: session resource, methods, HTTP routes and auth.

The subset is deliberately small: Mailbox/get, Email/query, Email/get,
Thread/get and Identity/get, all reading the same InboxStore the console and
the IMAP gateway use. These tests pin the wire shape, the mailbox counts, the
query/filter behaviour and the auth decision on both JMAP routes.
"""
from __future__ import annotations

import http.client
import json
import os
import re
import threading
import unittest
import urllib.parse
from unittest import mock

from inbox.auth import clear_replay_cache, make_signed_headers
from inbox.jmap import (
    CORE_CAPABILITY,
    MAIL_CAPABILITY,
    MAILBOX_IDS,
    email_id,
    handle_jmap_request,
    session_resource,
)
from inbox.mailgw import _imap_list
from inbox.server import InboxHTTPServer
from inbox.store import InboxStore
from postboxd.crypto_hal import schnorr_derive_pubkey

CONSOLE_PASSWORD = "correct-horse-jmap-pw"


def _request(store: InboxStore, method_calls: list[list], using: list[str] | None = None):
    """Run one JMAP request; assert HTTP 200 and return its method responses."""
    body = {
        "using": [CORE_CAPABILITY, MAIL_CAPABILITY] if using is None else using,
        "methodCalls": method_calls,
    }
    status, payload = handle_jmap_request(store, body)
    assert status == 200, payload
    return payload["methodResponses"]


def _call(store: InboxStore, name: str, args: dict | None = None, call_id: str = "c1"):
    """One method call, returning ``(result, callId)`` for a non-error response."""
    response = _request(store, [[name, args or {}, call_id]])[0]
    assert response[0] == name, response
    return response[1], response[2]


class TestJmapSession(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InboxStore()

    def test_session_resource_shape(self) -> None:
        session = session_resource(self.store)
        core = session["capabilities"][CORE_CAPABILITY]
        self.assertEqual(core["maxCallsInRequest"], 16)
        self.assertEqual(core["maxObjectsInGet"], 100)
        self.assertEqual(core["maxObjectsInSet"], 0)
        self.assertEqual(core["maxSizeRequest"], 1000000)
        self.assertEqual(core["collationAlgorithms"], [])
        self.assertIn(MAIL_CAPABILITY, session["capabilities"])

        account = session["accounts"]["mm"]
        self.assertEqual(account["name"], "laptop@dirgha.mail")
        self.assertTrue(account["isPersonal"])
        self.assertTrue(account["isReadOnly"])
        self.assertIn(MAIL_CAPABILITY, account["accountCapabilities"])
        self.assertEqual(session["primaryAccounts"][MAIL_CAPABILITY], "mm")
        self.assertEqual(session["username"], "laptop@dirgha.mail")
        self.assertEqual(session["apiUrl"], "/jmap")
        self.assertEqual(session["downloadUrl"], "/api/attach/{blobId}")
        self.assertEqual(session["eventSourceUrl"], "/api/events")
        self.assertIsInstance(session["state"], str)
        self.assertTrue(session["state"])


class TestJmapMailboxGet(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InboxStore()

    def test_seven_views_with_roles_and_counts(self) -> None:
        result, call_id = _call(self.store, "Mailbox/get", {"accountId": "mm"})
        self.assertEqual(call_id, "c1")
        self.assertEqual(result["accountId"], "mm")
        self.assertEqual(result["notFound"], [])
        mailboxes = {m["id"]: m for m in result["list"]}
        self.assertEqual(tuple(mailboxes), MAILBOX_IDS)
        self.assertEqual(
            [m["role"] for m in result["list"]],
            ["inbox", "sent", "drafts", "trash", "archive", None, None],
        )
        self.assertEqual([m["sortOrder"] for m in result["list"]], list(range(7)))

        # Demo corpus: six inbox threads, three unverified/quarantined ones are
        # th-003 (legacy typed intent) and th-004 (prompt injection).
        inbox = mailboxes["inbox"]
        self.assertEqual(inbox["totalThreads"], 6)
        self.assertEqual(inbox["totalEmails"], 6)
        self.assertEqual(inbox["unreadThreads"], 6)
        self.assertEqual(inbox["unreadEmails"], 6)
        self.assertEqual(mailboxes["quarantine"]["totalThreads"], 2)
        self.assertEqual(mailboxes["quarantine"]["totalEmails"], 2)
        for empty in ("sent", "drafts", "trash", "archive", "priority"):
            self.assertEqual(mailboxes[empty]["totalThreads"], 0, empty)
            self.assertEqual(mailboxes[empty]["totalEmails"], 0, empty)

        rights = inbox["myRights"]
        self.assertTrue(rights["mayReadItems"])
        for key in ("mayAddItems", "mayRemoveItems", "maySetSeen", "maySetKeywords",
                    "mayCreateChild", "mayRename", "maySubmit", "mayDelete"):
            self.assertFalse(rights[key], key)
        self.assertTrue(inbox["isSubscribed"])
        self.assertIsNone(inbox["parentId"])

    def test_ids_subset_and_not_found(self) -> None:
        result, _ = _call(self.store, "Mailbox/get", {"ids": ["trash", "bogus"]})
        self.assertEqual([m["id"] for m in result["list"]], ["trash"])
        self.assertEqual(result["notFound"], ["bogus"])

    def test_counts_and_ids_agree_with_imap_views(self) -> None:
        """JMAP mailboxes must match the IMAP gateway's view of the same store."""
        from inbox.jmap import _MAILBOX_SPECS  # local: internal table under test

        result, _ = _call(self.store, "Mailbox/get", {"accountId": "mm"})
        by_id = {m["id"]: m for m in result["list"]}
        for spec in _MAILBOX_SPECS:
            entries = _imap_list(self.store, spec.view)
            expected = [email_id(int(e["msg"]["uid"])) for e in entries]
            query, _ = _call(self.store, "Email/query", {
                "accountId": "mm",
                "filter": {"inMailbox": spec.id},
                "sort": [{"property": "receivedAt", "isAscending": True}],
            })
            self.assertEqual(sorted(query["ids"]), sorted(expected), spec.id)
            self.assertEqual(by_id[spec.id]["totalEmails"], len(expected), spec.id)


class TestJmapEmailQuery(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InboxStore()

    def _query(self, **args):
        args.setdefault("accountId", "mm")
        result, _ = _call(self.store, "Email/query", args)
        return result

    def test_inbox_order_limit_and_position(self) -> None:
        everything = self._query(filter={"inMailbox": "inbox"})
        self.assertEqual(everything["ids"], ["e6", "e5", "e4", "e3", "e2", "e1"])
        self.assertEqual(everything["total"], 6)
        self.assertEqual(everything["position"], 0)
        self.assertFalse(everything["canCalculateChanges"])
        self.assertIsInstance(everything["queryState"], str)

        page = self._query(filter={"inMailbox": "inbox"}, limit=2)
        self.assertEqual(page["ids"], ["e6", "e5"])
        self.assertEqual(page["total"], 6)

        tail = self._query(filter={"inMailbox": "inbox"}, position=2, limit=3)
        self.assertEqual(tail["ids"], ["e4", "e3", "e2"])
        self.assertEqual(tail["position"], 2)

        # limit is capped at 200 and an ascending sort reverses the page.
        ascending = self._query(
            filter={"inMailbox": "INBOX"},  # IMAP name also resolves
            sort=[{"property": "receivedAt", "isAscending": True}],
        )
        self.assertEqual(ascending["ids"][0], "e1")
        capped = self._query(limit=10000)
        self.assertEqual(capped["total"], 6)

    def test_text_and_from_filters(self) -> None:
        text = self._query(filter={"text": "zfs"})
        self.assertEqual(text["ids"], ["e1"])

        sender = self._query(filter={"from": "cnc-01"})
        self.assertEqual(sender["ids"], ["e2"])

        subject = self._query(filter={"subject": "supplier quote"})
        self.assertEqual(subject["ids"], ["e6"])

        combined = self._query(filter={"inMailbox": "inbox", "text": "zzz-no-hit"})
        self.assertEqual(combined["ids"], [])

    def test_has_keyword_seen_and_flagged(self) -> None:
        code, _ = self.store.set_message_flags("th-001", {"seen": True})
        self.assertEqual(code, 200)

        seen = self._query(filter={"hasKeyword": "$seen"})
        self.assertEqual(seen["ids"], ["e1"])
        # The keyword filter also accepts a list.
        seen_list = self._query(filter={"hasKeyword": ["$seen"]})
        self.assertEqual(seen_list["ids"], ["e1"])
        unseen = self._query(filter={"inMailbox": "inbox", "hasKeyword": "$seen"})
        self.assertEqual(unseen["ids"], ["e1"])
        flagged = self._query(filter={"hasKeyword": "$flagged"})
        self.assertEqual(flagged["ids"], [])

        self.store.set_star("th-002", True)
        self.assertEqual(self._query(filter={"hasKeyword": "$flagged"})["ids"], ["e2"])

    def test_date_filters(self) -> None:
        # The demo seeds six messages inside the last hour.
        all_ids = self._query(filter={"inMailbox": "inbox"})["ids"]
        future = self._query(filter={"after": "2999-01-01T00:00:00Z"})
        self.assertEqual(future["ids"], [])
        past = self._query(filter={"before": "2000-01-01T00:00:00Z"})
        self.assertEqual(past["ids"], [])
        recent = self._query(filter={"after": "2000-01-01T00:00:00Z"})
        self.assertEqual(len(recent["ids"]), len(all_ids))

    def test_unsupported_filter_and_sort_are_errors(self) -> None:
        response = _request(self.store, [["Email/query", {"filter": {"body": "x"}}, "c9"]])[0]
        self.assertEqual(response[0], "error")
        self.assertEqual(response[1]["type"], "invalidArguments")

        response = _request(
            self.store, [["Email/query", {"sort": [{"property": "size"}]}, "c9"]]
        )[0]
        self.assertEqual(response[0], "error")
        self.assertEqual(response[1]["type"], "unsupportedSort")

        response = _request(
            self.store, [["Email/query", {"filter": {"inMailbox": "nope"}}, "c9"]]
        )[0]
        self.assertEqual(response[0], "error")
        self.assertEqual(response[1]["type"], "invalidArguments")


class TestJmapEmailGet(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InboxStore()

    def test_full_object(self) -> None:
        result, _ = _call(self.store, "Email/get", {"accountId": "mm", "ids": ["e1"]})
        self.assertEqual(result["notFound"], [])
        self.assertEqual(len(result["list"]), 1)
        email = result["list"][0]
        self.assertEqual(email["id"], "e1")
        self.assertEqual(email["blobId"], "b1")
        self.assertEqual(email["threadId"], "th-001")
        self.assertEqual(email["mailboxIds"], {"inbox": True})
        self.assertEqual(
            email["keywords"],
            {"$seen": False, "$answered": False, "$flagged": False,
             "$draft": False, "$deleted": False},
        )
        self.assertEqual(email["subject"], "Health audit request: db-prod-01")
        self.assertEqual(email["from"], [{"name": None, "email": "ops-alerts@dirgha.mail"}])
        self.assertEqual(email["to"], [])
        self.assertTrue(email["receivedAt"].endswith("Z"))
        self.assertEqual(email["sentAt"], email["receivedAt"])
        self.assertIn("ZFS healthy", email["preview"])
        self.assertLessEqual(len(email["preview"]), 120)
        self.assertIn("ZFS healthy", email["bodyValues"]["1"]["value"])
        self.assertFalse(email["bodyValues"]["1"]["isTruncated"])
        self.assertEqual(email["textBody"], [{"partId": "1", "type": "text/plain"}])
        self.assertEqual(email["htmlBody"], [])
        self.assertFalse(email["hasAttachment"])
        self.assertEqual(email["attachments"], [])
        self.assertGreater(email["size"], 0)

    def test_properties_projection_and_not_found(self) -> None:
        result, _ = _call(self.store, "Email/get", {
            "ids": ["e1", "e999", "nonsense"],
            "properties": ["subject", "threadId"],
        })
        self.assertEqual(result["notFound"], ["e999", "nonsense"])
        self.assertEqual(set(result["list"][0]), {"id", "subject", "threadId"})
        self.assertEqual(result["list"][0]["threadId"], "th-001")

    def test_keywords_follow_flags_and_star(self) -> None:
        self.store.set_message_flags("th-002", {"seen": True, "answered": True})
        self.store.set_star("th-002", True)
        result, _ = _call(self.store, "Email/get", {"ids": ["e2"]})
        keywords = result["list"][0]["keywords"]
        self.assertTrue(keywords["$seen"])
        self.assertTrue(keywords["$answered"])
        self.assertTrue(keywords["$flagged"])

    def test_attachment_metadata(self) -> None:
        code, meta = self.store.attach("report.txt", "text/plain", "cmVwb3J0IGJ5dGVz")
        self.assertEqual(code, 200)
        code, composed = self.store.compose(
            "laptop@dirgha.mail", "ops@dirgha.mail", "With file", "see attached",
            attachments=[meta["hash"]],
        )
        self.assertEqual(code, 200)
        thread = self.store.thread(composed["thread"]["id"])
        uid = thread["messages"][0]["uid"]
        result, _ = _call(self.store, "Email/get", {"ids": [email_id(uid)]})
        email = result["list"][0]
        self.assertTrue(email["hasAttachment"])
        self.assertEqual(len(email["attachments"]), 1)
        attachment = email["attachments"][0]
        self.assertEqual(attachment["name"], "report.txt")
        self.assertEqual(attachment["type"], "text/plain")
        self.assertEqual(attachment["size"], len(b"report bytes"))
        self.assertEqual(attachment["blobId"], meta["hash"])


class TestJmapThreadAndIdentity(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InboxStore()

    def test_thread_get_maps_thread_to_email_ids(self) -> None:
        result, _ = _call(self.store, "Thread/get", {"ids": ["th-001", "th-missing"]})
        self.assertEqual(result["list"], [{"id": "th-001", "emailIds": ["e1"]}])
        self.assertEqual(result["notFound"], ["th-missing"])

        self.store.compose("ops@dirgha.mail", "laptop@dirgha.mail", "Reply", "ok",
                           reply_to_thread="th-005")
        result, _ = _call(self.store, "Thread/get", {"ids": ["th-005"]})
        self.assertEqual(len(result["list"][0]["emailIds"]), 2)

    def test_identity_get(self) -> None:
        result, _ = _call(self.store, "Identity/get", {"accountId": "mm"})
        self.assertEqual(result["notFound"], [])
        identity = result["list"][0]
        self.assertEqual(identity["id"], "laptop@dirgha.mail")
        self.assertEqual(identity["emailAddresses"], [{"email": "laptop@dirgha.mail"}])
        self.assertIsNone(identity["replyTo"])
        self.assertIsNone(identity["bcc"])


class TestJmapProtocolErrors(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InboxStore()

    def test_unknown_method_and_capability(self) -> None:
        response = _request(self.store, [["Email/queryChanges", {}, "c7"]])[0]
        self.assertEqual(response, ["error", {"type": "unknownMethod"}, "c7"])

        response = _request(
            self.store,
            [["Mailbox/get", {}, "c8"]],
            using=["urn:ietf:params:jmap:submission"],
        )[0]
        self.assertEqual(response, ["error", {"type": "unknownCapability"}, "c8"])

    def test_unknown_account(self) -> None:
        response = _request(self.store, [["Mailbox/get", {"accountId": "other"}, "c1"]])[0]
        self.assertEqual(response, ["error", {"type": "accountNotFound"}, "c1"])

    def test_malformed_requests_are_http_400(self) -> None:
        for bad in ("not an object", {"using": []}, {"methodCalls": "x"},
                    {"methodCalls": [["Mailbox/get"]]},
                    {"methodCalls": [[1, {}, "c"]]},
                    {"methodCalls": [["Mailbox/get", {}, 7]]}):
            status, payload = handle_jmap_request(self.store, bad)
            self.assertEqual(status, 400, bad)
            self.assertEqual(payload["type"], "urn:ietf:params:jmap:error:notRequest")
            self.assertEqual(payload["status"], 400)

    def test_multiple_calls_share_one_response(self) -> None:
        responses = _request(self.store, [
            ["Mailbox/get", {}, "a"],
            ["Identity/get", {}, "b"],
            ["Nope/get", {}, "c"],
        ])
        self.assertEqual([r[2] for r in responses], ["a", "b", "c"])
        self.assertEqual(responses[2][1], {"type": "unknownMethod"})


# ---------------------------------------------------------------------------
# HTTP wiring on a real server (port 0, loopback, no external access)
# ---------------------------------------------------------------------------
class _HTTPMixin:
    port: int

    def _req(self, method: str, path: str, body=None, headers=None, cookie=None):
        hdrs = dict(headers or {})
        if cookie:
            hdrs["Cookie"] = cookie
        if isinstance(body, (dict, list)):
            body = json.dumps(body)
            hdrs.setdefault("Content-Type", "application/json")
        raw = body.encode("utf-8") if isinstance(body, str) else body
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request(method, path, body=raw, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, data.decode("utf-8", "replace"), resp.headers
        finally:
            conn.close()

    def _start(self, env: dict[str, str]) -> None:
        self._env = mock.patch.dict(os.environ, env)
        self._env.start()
        self.addCleanup(self._env.stop)
        clear_replay_cache()
        self.store = InboxStore()
        self.httpd = InboxHTTPServer(("127.0.0.1", 0), self.store)
        self.port = self.httpd.server_port
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.addCleanup(self._stop)

    def _stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def _login(self) -> str:
        status, page, _ = self._req("GET", "/")
        assert status == 401, status
        match = re.search(r'name="csrf" value="([^"]+)"', page)
        assert match is not None, "login page has no csrf field"
        status, _, headers = self._req(
            "POST", "/login",
            body=urllib.parse.urlencode({"password": CONSOLE_PASSWORD, "csrf": match.group(1)}),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert status == 303, status
        set_cookie = headers.get("Set-Cookie", "")
        assert "mm_session=" in set_cookie
        return set_cookie.split(";", 1)[0]


_OPEN_ENV = {
    "INBOX_CONSOLE_PASSWORD": "",
    "INBOX_CONSOLE_PASSWORD_FILE": "",
    "INBOX_AUTH_KEYS": "",
    "INBOX_AUTH_KEYS_FILE": "",
}


class TestJmapHTTPOpen(_HTTPMixin, unittest.TestCase):
    def setUp(self) -> None:
        self._start(_OPEN_ENV)

    def test_session_resource_route(self) -> None:
        status, raw, headers = self._req("GET", "/.well-known/jmap")
        self.assertEqual(status, 200)
        self.assertIn("application/json", headers.get("Content-Type", ""))
        session = json.loads(raw)
        self.assertEqual(session["apiUrl"], "/jmap")
        self.assertIn(MAIL_CAPABILITY, session["capabilities"])
        self.assertEqual(session["accounts"]["mm"]["name"], "laptop@dirgha.mail")

    def test_post_method_calls(self) -> None:
        status, raw, headers = self._req("POST", "/jmap", body={
            "using": [CORE_CAPABILITY, MAIL_CAPABILITY],
            "methodCalls": [["Mailbox/get", {"accountId": "mm"}, "c1"]],
        })
        self.assertEqual(status, 200)
        self.assertIn("application/json", headers.get("Content-Type", ""))
        payload = json.loads(raw)
        self.assertEqual(payload["methodResponses"][0][0], "Mailbox/get")
        self.assertEqual(len(payload["methodResponses"][0][1]["list"]), 7)
        self.assertIn("sessionState", payload)

    def test_get_jmap_hints_at_post(self) -> None:
        status, raw, headers = self._req("GET", "/jmap")
        self.assertEqual(status, 405)
        self.assertEqual(headers.get("Allow"), "POST")
        self.assertIn("POST", json.loads(raw)["error"])

    def test_bad_json_is_400(self) -> None:
        status, raw, _ = self._req(
            "POST", "/jmap", body=b"{not json", headers={"Content-Type": "application/json"}
        )
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(raw), {"error": "invalid JSON body"})

    def test_existing_routes_unaffected(self) -> None:
        status, raw, _ = self._req("GET", "/api/state")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["org"], "dirgha.mail")
        status, raw, _ = self._req("POST", "/api/star", body={"thread_id": "th-001", "starred": True})
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(raw)["ok"])


class TestJmapHTTPConsoleAuth(_HTTPMixin, unittest.TestCase):
    def setUp(self) -> None:
        self._start({
            "INBOX_CONSOLE_PASSWORD": CONSOLE_PASSWORD,
            "INBOX_CONSOLE_PASSWORD_FILE": "",
            "INBOX_CONSOLE_TTL_HOURS": "12",
            "INBOX_AUTH_KEYS": "",
            "INBOX_AUTH_KEYS_FILE": "",
        })
        self.assertTrue(self.httpd.console.enabled)

    def test_session_resource_requires_console_session(self) -> None:
        status, raw, _ = self._req("GET", "/.well-known/jmap")
        self.assertEqual(status, 401)
        self.assertEqual(json.loads(raw), {"error": "auth required"})

        cookie = self._login()
        status, raw, headers = self._req("GET", "/.well-known/jmap", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["apiUrl"], "/jmap")
        self.assertEqual(headers.get("Cache-Control"), "no-store")

    def test_post_requires_session_but_no_csrf(self) -> None:
        body = {"methodCalls": [["Identity/get", {}, "c1"]]}
        status, raw, _ = self._req("POST", "/jmap", body=body)
        self.assertEqual(status, 401)
        self.assertEqual(json.loads(raw), {"error": "auth required"})

        cookie = self._login()
        status, raw, _ = self._req("POST", "/jmap", body=body, cookie=cookie)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["methodResponses"][0][0], "Identity/get")

        # Read-only JMAP is CSRF-exempt; mutations still are not.
        status, raw, _ = self._req(
            "POST", "/api/star", body={"thread_id": "th-001", "starred": True}, cookie=cookie
        )
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(raw), {"error": "csrf required"})

    def test_public_paths_stay_public(self) -> None:
        for path in ("/healthz", "/metrics"):
            status, _, _ = self._req("GET", path)
            self.assertEqual(status, 200, path)


class TestJmapHTTPSignedRoles(_HTTPMixin, unittest.TestCase):
    def setUp(self) -> None:
        self.viewer_priv = "11" * 32
        self.viewer_pub = schnorr_derive_pubkey(self.viewer_priv)
        self._start({
            "INBOX_CONSOLE_PASSWORD": "",
            "INBOX_CONSOLE_PASSWORD_FILE": "",
            "INBOX_AUTH_KEYS": json.dumps({self.viewer_pub: "viewer"}),
            "INBOX_AUTH_KEYS_FILE": "",
        })
        self.assertTrue(self.httpd.auth.enabled)

    def _signed(self, method: str, path: str, body: bytes = b""):
        headers = make_signed_headers(self.viewer_pub, self.viewer_priv, method, path, body)
        return self._req(method, path, body=body or None, headers=headers)

    def test_signed_viewer_reads_but_cannot_mutate(self) -> None:
        status, raw, _ = self._req("GET", "/.well-known/jmap")
        self.assertEqual(status, 401)

        status, raw, _ = self._signed("GET", "/.well-known/jmap")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["username"], "laptop@dirgha.mail")

        body = json.dumps({"methodCalls": [["Thread/get", {"ids": ["th-001"]}, "c1"]]}).encode()
        status, raw, _ = self._signed("POST", "/jmap", body)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["methodResponses"][0][1]["list"][0]["emailIds"], ["e1"])

        # The viewer role is still GET-only (plus read-only /jmap) everywhere else.
        body = json.dumps({"thread_id": "th-001", "starred": True}).encode()
        status, raw, _ = self._signed("POST", "/api/star", body)
        self.assertEqual(status, 403)
        self.assertEqual(
            json.loads(raw), {"error": "forbidden", "required": "approver", "role": "viewer"}
        )


if __name__ == "__main__":
    unittest.main()
