"""Gmail-style Inbox features: compose, star, trash, folders and UI markers."""
from __future__ import annotations

import json
import threading
import unittest
import urllib.error
import urllib.request

from inbox.server import InboxHTTPServer
from inbox.store import InboxStore
from inbox.ui import WEB_UI


class TestStoreGmailOps(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InboxStore()

    def test_compose_creates_sent_thread(self) -> None:
        # External recipients go to Sent; local @dirgha.mail recipients are delivered to INBOX
        # (see tests/test_compose_local.py).
        code, payload = self.store.compose("laptop@dirgha.mail", "partner@example.org", "Shift note", "Run warm-up at 8.")
        self.assertEqual(code, 200)
        tid = payload["thread"]["id"]
        self.assertEqual(payload["thread"]["folder"], "sent")
        self.assertEqual(payload["thread"]["subject"], "Shift note")
        t = self.store.thread(tid)
        self.assertEqual(t["messages"][0]["intent"], "mail.compose.v1")
        self.assertEqual(t["messages"][0]["trust"], "VERIFIED_MACHINE")

    def test_compose_validation(self) -> None:
        self.assertEqual(self.store.compose("a@b", "", "s", "b")[0], 400)
        self.assertEqual(self.store.compose("a@b", "c@d", "", "b")[0], 400)

    def test_star_toggle(self) -> None:
        self.assertEqual(self.store.set_star("th-002", True)[1]["starred"], True)
        self.assertTrue(self.store.thread("th-002")["starred"])
        self.store.set_star("th-002", False)
        self.assertFalse(self.store.thread("th-002")["starred"])
        self.assertEqual(self.store.set_star("missing", True)[0], 404)

    def test_trash_and_restore(self) -> None:
        self.assertEqual(self.store.set_deleted("th-003", True)[1]["deleted"], True)
        self.assertTrue(self.store.thread("th-003")["deleted"])
        self.store.set_deleted("th-003", False)
        self.assertFalse(self.store.thread("th-003")["deleted"])
        self.assertEqual(self.store.set_deleted("missing", True)[0], 404)

    def test_archive_and_labels(self) -> None:
        self.assertEqual(self.store.set_archived("th-002", True)[1]["archived"], True)
        self.assertTrue(self.store.thread("th-002")["archived"])
        self.store.set_archived("th-002", False)
        self.assertEqual(self.store.set_label("th-002", "Ops")[1]["labels"], ["ops"])
        self.assertEqual(self.store.thread("th-002")["labels"], ["ops"])
        self.assertEqual(self.store.set_label("th-002", "")[1]["labels"], [])
        self.assertEqual(self.store.set_label("th-002", "bad label!")[0], 400)
        self.assertEqual(self.store.set_archived("missing", True)[0], 404)
        self.assertEqual(self.store.set_label("missing", "ops")[0], 404)

    def test_reply_appends_to_thread(self) -> None:
        before = len(self.store.thread("th-002")["messages"])
        code, payload = self.store.compose("laptop@dirgha.mail", "cnc-01@dirgha.mail", "Re: CNC", "Warm-up approved.", reply_to_thread="th-002")
        self.assertEqual(code, 200)
        self.assertTrue(payload.get("replied"))
        msgs = self.store.thread("th-002")["messages"]
        self.assertEqual(len(msgs), before + 1)
        self.assertEqual(msgs[-1]["intent"], "mail.reply.v1")
        self.assertTrue(self.store.thread("th-002")["replied"])
        self.assertEqual(self.store.compose("a@b", "c@d", "s", "b", reply_to_thread="missing")[0], 404)

    def test_undo_send_is_trash_of_composed_thread(self) -> None:
        code, payload = self.store.compose("laptop@dirgha.mail", "ops@dirgha.mail", "Temp", "undo me")
        self.assertEqual(code, 200)
        tid = payload["thread"]["id"]
        self.store.set_deleted(tid, True)
        self.assertTrue(self.store.thread(tid)["deleted"])

    def test_summary_has_gmail_fields(self) -> None:
        s = self.store.state()["threads"][0]
        for k in ("starred", "deleted", "archived", "labels", "folder", "snippet", "task_state", "trust", "assignee"):
            self.assertIn(k, s)


class TestGmailUI(unittest.TestCase):
    def test_ui_markers(self) -> None:
        for marker in ("Machine Mail", "Compose", "Starred", "Needs review", "Quarantined", "Sent", "Archive", "Trash", "Search mail", "/api/compose", "/api/star", "/api/trash", "/api/archive", "/api/label", "Avatars", "Mail-0/Zero"):
            self.assertIn(marker, WEB_UI, marker)

    def test_polish_markers(self) -> None:
        for marker in ('data-theme="light"', "prefers-reduced-motion", "focus-visible", 'aria-modal="true"',
                       "reply_to_thread", "undoToast", "Undo", "themebtn", "pol-save", "thread-open", "Paid inbox"):
            self.assertIn(marker, WEB_UI, marker)

    def test_search_and_delivery_markers(self) -> None:
        # FTS-backed search, the delivery pill and attachment downloads.
        for marker in ("api/search?q=", "AbortController", "search-hint", "hlSnippet",
                       "deliveryPill", "dpill", "dkim", "fmtSize", 'download="'):
            self.assertIn(marker, WEB_UI, marker)


class TestHTTPGmailOps(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.httpd = InboxHTTPServer(("127.0.0.1", 0), InboxStore())
        cls.port = cls.httpd.server_port
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def _post(self, path: str, body: dict) -> tuple[int, dict]:
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode())

    def test_compose_star_trash_over_http(self) -> None:
        code, res = self._post("/api/compose", {"from": "laptop@dirgha.mail", "to": "ops@dirgha.mail", "subject": "Hello", "body": "Body"})
        self.assertEqual(code, 200)
        tid = res["thread"]["id"]
        self.assertEqual(self._post("/api/star", {"thread_id": tid, "starred": True})[0], 200)
        self.assertEqual(self._post("/api/trash", {"thread_id": tid, "deleted": True})[0], 200)
        self.assertEqual(self._post("/api/compose", {"to": "", "subject": "", "body": ""})[0], 400)


if __name__ == "__main__":
    unittest.main()
