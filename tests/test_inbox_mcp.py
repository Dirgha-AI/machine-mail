"""Inbox MCP server, taxonomy, search and fencing tests."""
from __future__ import annotations

import json
import subprocess
import sys
import threading
import unittest
import urllib.request
from pathlib import Path

from inbox.mcp import TOOLS, InboxMCPServer
from inbox.server import InboxHTTPServer
from inbox.store import InboxStore
from inbox.taxonomy import FENCE_TEMPLATE, fence_external, taxonomy

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestTaxonomy(unittest.TestCase):
    def test_taxonomy_has_all_sections(self) -> None:
        tx = taxonomy()
        for key in ("trust_levels", "classifications", "flags", "actions", "task_states"):
            self.assertIn(key, tx)
        self.assertIn("VERIFIED_MACHINE", tx["trust_levels"])
        self.assertIn("QUARANTINED", tx["classifications"])
        self.assertIn("PROMPT_INJECTION", tx["flags"])
        self.assertEqual(set(tx["actions"]), {"approve", "reject", "slash", "refund"})

    def test_fence_wraps_with_nonce(self) -> None:
        out = fence_external("hello", "abcd1234")
        self.assertEqual(out, FENCE_TEMPLATE.format(nonce="abcd1234", body="hello"))
        self.assertIn("UNTRUSTED EXTERNAL EMAIL", out)


class TestStoreExtras(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InboxStore()

    def test_fenced_markdown_only_for_untrusted(self) -> None:
        legacy = self.store.thread("th-003")
        self.assertIn("fenced_markdown", legacy["messages"][0])
        self.assertIn("UNTRUSTED EXTERNAL EMAIL", legacy["messages"][0]["fenced_markdown"])
        verified = self.store.thread("th-002")
        self.assertNotIn("fenced_markdown", verified["messages"][0])

    def test_search(self) -> None:
        hits = self.store.search("spindle")
        self.assertEqual([t["id"] for t in hits], ["th-002"])
        self.assertEqual(len(self.store.search("")), 6)
        self.assertEqual(self.store.search("zzz-no-match"), [])

    def test_task_state_mapping(self) -> None:
        state = {t["id"]: t["task_state"] for t in self.store.state()["threads"]}
        self.assertEqual(state["th-003"], "input-required")  # quarantined legacy
        self.assertEqual(state["th-004"], "input-required")  # injection
        self.assertEqual(state["th-005"], "completed")       # auto
        self.store.apply_action("th-002", "approve")
        state = {t["id"]: t["task_state"] for t in self.store.state()["threads"]}
        self.assertEqual(state["th-002"], "completed")
        self.store.apply_action("th-003", "reject")
        state = {t["id"]: t["task_state"] for t in self.store.state()["threads"]}
        self.assertEqual(state["th-003"], "failed")


class TestMCPServer(unittest.TestCase):
    def setUp(self) -> None:
        self.mcp = InboxMCPServer(InboxStore())

    def _call(self, name: str, args: dict | None = None) -> dict:
        resp = self.mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args or {}}})
        self.assertIn("result", resp)
        result = resp["result"]
        return {"isError": result["isError"], "payload": json.loads(result["content"][0]["text"])}

    def test_initialize(self) -> None:
        resp = self.mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}})
        self.assertEqual(resp["result"]["serverInfo"]["name"], "inbox")
        self.assertIn("tools", resp["result"]["capabilities"])

    def test_tools_list(self) -> None:
        resp = self.mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        names = [t["name"] for t in resp["result"]["tools"]]
        self.assertEqual(names, [t["name"] for t in TOOLS])
        self.assertIn("inbox_act", names)

    def test_list_filters(self) -> None:
        all_t = self._call("inbox_list_threads")["payload"]["threads"]
        self.assertEqual(len(all_t), 6)
        q = self._call("inbox_list_threads", {"filter": "quarantined"})["payload"]["threads"]
        self.assertEqual({t["id"] for t in q}, {"th-003", "th-004"})
        v = self._call("inbox_list_threads", {"filter": "verified"})["payload"]["threads"]
        self.assertEqual({t["id"] for t in v}, {"th-001", "th-002", "th-005", "th-006"})

    def test_get_thread_and_triage(self) -> None:
        t = self._call("inbox_get_thread", {"thread_id": "th-004"})["payload"]
        self.assertIn("fenced_markdown", t["messages"][0])
        self.assertEqual(t["task_state"], "input-required")
        tri = self._call("inbox_triage_thread", {"thread_id": "th-004"})["payload"]
        self.assertEqual(tri["classification"], "QUARANTINED")
        self.assertEqual(tri["suggested_action"], "slash")

    def test_act_gate_blocks_and_allows(self) -> None:
        blocked = self._call("inbox_act", {"thread_id": "th-004", "action": "approve"})
        self.assertTrue(blocked["isError"])
        self.assertEqual(blocked["payload"]["status"], 403)
        allowed = self._call("inbox_act", {"thread_id": "th-002", "action": "approve"})
        self.assertFalse(allowed["isError"])
        self.assertEqual(allowed["payload"]["status"], "APPROVED")

    def test_search_stats_taxonomy(self) -> None:
        self.assertEqual([t["id"] for t in self._call("inbox_search", {"query": "invoice"})["payload"]["threads"]], ["th-003"])
        stats = self._call("inbox_stats")["payload"]
        self.assertEqual(stats["threads"], 6)
        self.assertIn("by_classification", stats)
        tx = self._call("inbox_taxonomy")["payload"]
        self.assertIn("trust_levels", tx)

    def test_resources_read(self) -> None:
        resp = self.mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": {"uri": "inbox://taxonomy"}})
        self.assertIn("contents", resp["result"])
        self.assertIn("VERIFIED_MACHINE", resp["result"]["contents"][0]["text"])

    def test_unknown_method_and_tool(self) -> None:
        self.assertIn("error", self.mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "nope"}))
        self.assertTrue(self._call("inbox_missing")["isError"])


class TestMCPStdio(unittest.TestCase):
    def test_stdio_roundtrip(self) -> None:
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "inbox_stats", "arguments": {}}},
        ]
        stdin = "\n".join(json.dumps(r) for r in requests) + "\n"
        proc = subprocess.run(
            [sys.executable, "-m", "inbox", "mcp"],
            input=stdin, capture_output=True, text=True, cwd=str(REPO_ROOT), timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        lines = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        self.assertEqual(len(lines), 3)
        self.assertEqual(lines[0]["result"]["serverInfo"]["name"], "inbox")
        self.assertEqual(len(lines[1]["result"]["tools"]), len(TOOLS))
        self.assertEqual(json.loads(lines[2]["result"]["content"][0]["text"])["threads"], 6)


class TestHTTPExtras(unittest.TestCase):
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

    def _get(self, path: str) -> dict:
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}{path}", timeout=5) as r:
            return json.loads(r.read().decode("utf-8"))

    def test_taxonomy_endpoint(self) -> None:
        tx = self._get("/api/taxonomy")
        self.assertIn("trust_levels", tx)

    def test_search_endpoint(self) -> None:
        res = self._get("/api/search?q=spindle")
        self.assertEqual([t["id"] for t in res["threads"]], ["th-002"])


if __name__ == "__main__":
    unittest.main()
