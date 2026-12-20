"""MCP HTTP bridge: `inbox mcp --api URL` backs tools with a live Inbox server.

Offline stdlib tests: a real InboxHTTPServer runs on an ephemeral port with a
seeded store, and the MCP handlers talk to it through RemoteInboxStore, so
reads and writes are visible in the server's own /api/state and /api/thread.
"""
from __future__ import annotations

import base64
import json
import socket
import subprocess
import sys
import threading
import unittest
import urllib.request
from pathlib import Path

from inbox.mcp import InboxMCPServer, RemoteInboxStore
from inbox.server import InboxHTTPServer
from inbox.store import InboxStore

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestMCPApiBridge(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InboxStore()
        self.httpd = InboxHTTPServer(("127.0.0.1", 0), self.store)
        self.base = f"http://127.0.0.1:{self.httpd.server_port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.mcp = InboxMCPServer(RemoteInboxStore(self.base))

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def _call(self, name: str, args: dict | None = None, mcp: InboxMCPServer | None = None) -> dict:
        server = mcp or self.mcp
        resp = server.handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": args or {}},
        })
        self.assertIn("result", resp)
        result = resp["result"]
        return {"isError": result["isError"], "payload": json.loads(result["content"][0]["text"])}

    def _get(self, path: str) -> dict:
        with urllib.request.urlopen(self.base + path, timeout=5) as r:
            return json.loads(r.read().decode("utf-8"))

    # ---- reads -----------------------------------------------------------
    def test_list_threads_returns_server_threads(self) -> None:
        server_state = self._get("/api/state")
        listed = self._call("inbox_list_threads")["payload"]["threads"]
        self.assertEqual([t["id"] for t in listed], [t["id"] for t in server_state["threads"]])
        self.assertEqual({t["id"] for t in listed}, {"th-001", "th-002", "th-003", "th-004", "th-005", "th-006"})
        quarantined = self._call("inbox_list_threads", {"filter": "quarantined"})["payload"]["threads"]
        self.assertEqual({t["id"] for t in quarantined}, {"th-003", "th-004"})

    def test_get_thread_returns_thread_and_404_is_clean_error(self) -> None:
        t = self._call("inbox_get_thread", {"thread_id": "th-004"})["payload"]
        self.assertEqual(t["id"], "th-004")
        self.assertIn("fenced_markdown", t["messages"][0])
        self.assertEqual(t["task_state"], "input-required")
        missing = self._call("inbox_get_thread", {"thread_id": "th-999"})
        self.assertTrue(missing["isError"])
        self.assertEqual(missing["payload"]["error"], "thread not found")

    # ---- compose --------------------------------------------------------
    def test_compose_new_mail_visible_in_server_state(self) -> None:
        res = self._call("inbox_compose", {
            "from": "laptop@dirgha.mail",
            "to": "laptop@dirgha.mail",
            "subject": "Agent check-in",
            "body": "I checked the inbox and replied via MCP.",
        })
        self.assertFalse(res["isError"])
        self.assertTrue(res["payload"]["ok"])
        tid = res["payload"]["thread"]["id"]
        self.assertTrue(tid.startswith("th-c"))
        state = self._get("/api/state")
        by_id = {t["id"]: t for t in state["threads"]}
        self.assertIn(tid, by_id)
        self.assertEqual(by_id[tid]["folder"], "inbox")
        self.assertEqual(by_id[tid]["subject"], "Agent check-in")
        thread = self._get(f"/api/thread/{tid}")
        self.assertEqual(thread["messages"][0]["to"], "laptop@dirgha.mail")
        self.assertEqual(thread["messages"][0]["human_markdown"], "I checked the inbox and replied via MCP.")

    def test_compose_reply_appends_and_is_visible(self) -> None:
        before = self._get("/api/thread/th-001")
        before_count = len(before["messages"])
        before_stats = self._get("/api/state")["stats"]["threads"]
        res = self._call("inbox_compose", {
            "from": "laptop@dirgha.mail",
            "to": "ops-alerts@dirgha.mail",
            "body": "Acknowledged; the agent replied over MCP.",
            "reply_to_thread": "th-001",
        })
        self.assertFalse(res["isError"])
        self.assertTrue(res["payload"]["ok"])
        self.assertTrue(res["payload"]["replied"])
        self.assertEqual(res["payload"]["thread"]["id"], "th-001")
        self.assertEqual(res["payload"]["thread"]["subject"], before["subject"])
        after = self._get("/api/thread/th-001")
        self.assertEqual(len(after["messages"]), before_count + 1)
        reply = after["messages"][-1]
        self.assertTrue(reply["id"].startswith("th-001-r"))
        self.assertEqual(reply["from"], "laptop@dirgha.mail")
        self.assertEqual(reply["to"], "ops-alerts@dirgha.mail")
        self.assertEqual(reply["human_markdown"], "Acknowledged; the agent replied over MCP.")
        state = self._get("/api/state")
        self.assertEqual(state["stats"]["threads"], before_stats)  # reply, not a new thread
        summary = {t["id"]: t for t in state["threads"]}["th-001"]
        self.assertEqual(summary["snippet"], "Acknowledged; the agent replied over MCP.")

    # ---- act ------------------------------------------------------------
    def test_act_approve_works_and_gate_still_blocks(self) -> None:
        blocked = self._call("inbox_act", {"thread_id": "th-004", "action": "approve"})
        self.assertTrue(blocked["isError"])
        self.assertEqual(blocked["payload"]["status"], 403)
        allowed = self._call("inbox_act", {"thread_id": "th-002", "action": "approve"})
        self.assertFalse(allowed["isError"])
        self.assertEqual(allowed["payload"]["status"], "APPROVED")
        state = self._get("/api/state")
        summary = {t["id"]: t for t in state["threads"]}["th-002"]
        self.assertEqual(summary["task_state"], "completed")
        thread = self._get("/api/thread/th-002")
        self.assertEqual(thread["status"], "APPROVED")

    # ---- other tools mapped over the bridge -----------------------------
    def test_search_stats_avatars_attach_and_bulk_over_bridge(self) -> None:
        self.assertEqual(
            [t["id"] for t in self._call("inbox_search", {"query": "spindle"})["payload"]["threads"]],
            ["th-002"],
        )
        stats = self._call("inbox_stats")["payload"]
        self.assertEqual(stats["threads"], 6)
        avatars = self._call("inbox_list_avatars")["payload"]["avatars"]
        self.assertIn("triage", [a["id"] for a in avatars])

        att = self._call("inbox_attach", {
            "filename": "notes.txt", "mime": "text/plain",
            "data_b64": base64.b64encode(b"hello bridge").decode(),
        })
        self.assertFalse(att["isError"])
        digest = att["payload"]["hash"]
        got = self._call("inbox_get_attachment", {"hash": digest})["payload"]
        self.assertEqual(got["filename"], "notes.txt")
        self.assertEqual(got["mime"], "text/plain")
        self.assertEqual(got["size"], len(b"hello bridge"))
        self.assertEqual(base64.b64decode(got["data_b64"]), b"hello bridge")
        missing = self._call("inbox_get_attachment", {"hash": "0" * 64})
        self.assertTrue(missing["isError"])

        composed = self._call("inbox_compose", {
            "to": "laptop@dirgha.mail", "subject": "With file", "body": "see attachment",
            "attachments": [digest],
        })
        self.assertFalse(composed["isError"])
        tid = composed["payload"]["thread"]["id"]
        self.assertEqual(self._get(f"/api/thread/{tid}")["messages"][0]["attachments"][0]["hash"], digest)

        bulk = self._call("inbox_bulk_action", {"thread_ids": ["th-001", "th-005"], "action": "star"})
        self.assertFalse(bulk["isError"])
        self.assertEqual(bulk["payload"]["applied"], 2)
        state = {t["id"]: t for t in self._get("/api/state")["threads"]}
        self.assertTrue(state["th-001"]["starred"])
        self.assertTrue(state["th-005"]["starred"])

    def test_unreachable_bridge_returns_structured_error(self) -> None:
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        mcp = InboxMCPServer(RemoteInboxStore(f"http://127.0.0.1:{port}", timeout=2.0))
        res = self._call("inbox_list_threads", mcp=mcp)
        self.assertTrue(res["isError"])
        self.assertEqual(res["payload"]["error"], "tool execution failed")
        self.assertIn("unreachable", res["payload"]["detail"])

    # ---- CLI wiring -----------------------------------------------------
    def test_mcp_help_shows_api_flag(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "inbox", "mcp", "--help"],
            capture_output=True, text=True, cwd=str(REPO_ROOT), timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("--api", proc.stdout)
        self.assertIn("INBOX_API_URL", proc.stdout)

    def test_stdio_with_api_flag_and_env_reads_live_server(self) -> None:
        # Create a thread directly on the server so the bridge has something
        # the in-memory demo store could not know about.
        self.store.compose("laptop@dirgha.mail", "laptop@dirgha.mail",
                           "Bridge-only subject", "only on the live server")
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
                "name": "inbox_list_threads", "arguments": {"limit": 200}}},
        ]
        stdin = "\n".join(json.dumps(r) for r in requests) + "\n"

        flag_proc = subprocess.run(
            [sys.executable, "-m", "inbox", "mcp", "--api", self.base],
            input=stdin, capture_output=True, text=True, cwd=str(REPO_ROOT), timeout=30,
        )
        self.assertEqual(flag_proc.returncode, 0, flag_proc.stderr)
        lines = [json.loads(line) for line in flag_proc.stdout.splitlines() if line.strip()]
        threads = json.loads(lines[1]["result"]["content"][0]["text"])["threads"]
        self.assertIn("Bridge-only subject", [t["subject"] for t in threads])

        env = {"PYTHONPATH": str(REPO_ROOT), "INBOX_API_URL": self.base,
               "SYSTEMROOT": __import__("os").environ.get("SYSTEMROOT", "")}
        env_proc = subprocess.run(
            [sys.executable, "-m", "inbox", "mcp"],
            input=stdin, capture_output=True, text=True, cwd=str(REPO_ROOT), timeout=30, env=env,
        )
        self.assertEqual(env_proc.returncode, 0, env_proc.stderr)
        lines = [json.loads(line) for line in env_proc.stdout.splitlines() if line.strip()]
        threads = json.loads(lines[1]["result"]["content"][0]["text"])["threads"]
        self.assertIn("Bridge-only subject", [t["subject"] for t in threads])


if __name__ == "__main__":
    unittest.main()
