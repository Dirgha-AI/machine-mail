"""Bulk action tests: gate-aware partial results, HTTP, MCP, UI markers."""
from __future__ import annotations

import json
import threading
import unittest
import urllib.error
import urllib.request

from inbox.mcp import InboxMCPServer
from inbox.server import InboxHTTPServer
from inbox.store import InboxStore
from inbox.ui import WEB_UI


class TestBulkStore(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InboxStore()

    def test_bulk_approve_respects_gate(self) -> None:
        code, res = self.store.bulk_action(["th-002", "th-004", "missing"], "approve")
        self.assertEqual(code, 200)
        self.assertEqual(res["applied"], 1)
        self.assertEqual(res["failed"], 2)
        self.assertTrue(res["results"]["th-002"]["ok"])
        self.assertEqual(res["results"]["th-002"]["status"], 200)
        self.assertFalse(res["results"]["th-004"]["ok"])
        self.assertEqual(res["results"]["th-004"]["status"], 403)
        self.assertEqual(res["results"]["missing"]["status"], 404)
        self.assertEqual(self.store.thread("th-002")["status"], "APPROVED")
        self.assertNotEqual(self.store.thread("th-004").get("status"), "APPROVED")

    def test_bulk_archive_trash_star_roundtrip(self) -> None:
        self.assertEqual(self.store.bulk_action(["th-001", "th-005"], "archive")[1]["applied"], 2)
        self.assertTrue(self.store.thread("th-001")["archived"])
        self.assertTrue(self.store.thread("th-005")["archived"])
        self.store.bulk_action(["th-001", "th-005"], "unarchive")
        self.assertFalse(self.store.thread("th-001")["archived"])
        self.store.bulk_action(["th-001"], "trash")
        self.assertTrue(self.store.thread("th-001")["deleted"])
        self.store.bulk_action(["th-001"], "restore")
        self.assertFalse(self.store.thread("th-001")["deleted"])
        self.store.bulk_action(["th-003"], "star")
        self.assertTrue(self.store.thread("th-003")["starred"])
        self.store.bulk_action(["th-003"], "unstar")
        self.assertFalse(self.store.thread("th-003")["starred"])

    def test_bulk_validation(self) -> None:
        self.assertEqual(self.store.bulk_action(["th-001"], "explode")[0], 400)
        self.assertEqual(self.store.bulk_action([], "archive")[0], 400)
        self.assertEqual(self.store.bulk_action("th-001", "archive")[0], 400)  # type: ignore[arg-type]


class TestBulkHTTPAndMCP(unittest.TestCase):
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

    def test_http_bulk(self) -> None:
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/api/bulk",
            data=json.dumps({"thread_ids": ["th-006"], "action": "archive"}).encode(),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            res = json.loads(r.read().decode())
        self.assertEqual(res["applied"], 1)
        req2 = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/api/bulk", data=json.dumps({"thread_ids": [], "action": "archive"}).encode(),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req2, timeout=5)
        self.assertEqual(ctx.exception.code, 400)

    def test_mcp_bulk(self) -> None:
        mcp = InboxMCPServer(InboxStore())
        r = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "inbox_bulk_action", "arguments": {"thread_ids": ["th-001", "th-005"], "action": "star"}}})
        payload = json.loads(r["result"]["content"][0]["text"])
        self.assertFalse(r["result"]["isError"])
        self.assertEqual(payload["applied"], 2)

    def test_ui_markers(self) -> None:
        for marker in ("bulkbar", "chk-all", "/api/bulk", "SELECTED", "bulk-approve"):
            self.assertIn(marker, WEB_UI, marker)


if __name__ == "__main__":
    unittest.main()
