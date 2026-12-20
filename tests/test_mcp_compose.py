"""MCP compose tool: agents can check email and compose a reply through MCP."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

from inbox.mcp import TOOLS, InboxMCPServer
from inbox.store import InboxStore

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestToolSurface(unittest.TestCase):
    def test_tools_list_has_inbox_compose_and_count_is_24(self) -> None:
        mcp = InboxMCPServer(InboxStore())
        resp = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        names = [t["name"] for t in resp["result"]["tools"]]
        self.assertEqual(names, [t["name"] for t in TOOLS])
        self.assertIn("inbox_compose", names)
        self.assertEqual(len(TOOLS), 24)
        self.assertEqual(len(names), 24)

    def test_inbox_compose_schema(self) -> None:
        tool = next(t for t in TOOLS if t["name"] == "inbox_compose")
        props = tool["inputSchema"]["properties"]
        self.assertEqual(set(props), {"from", "to", "subject", "body", "reply_to_thread", "attachments"})
        self.assertEqual(tool["inputSchema"]["required"], ["to", "body"])
        self.assertEqual(props["from"]["default"], "laptop@dirgha.mail")


class TestComposeTool(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InboxStore()
        self.mcp = InboxMCPServer(self.store)

    def _call(self, name: str, args: dict | None = None) -> dict:
        resp = self.mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                "params": {"name": name, "arguments": args or {}}})
        self.assertIn("result", resp)
        result = resp["result"]
        return {"isError": result["isError"], "payload": json.loads(result["content"][0]["text"])}

    def test_compose_new_message_lands_in_store_inbox(self) -> None:
        res = self._call("inbox_compose", {
            "to": "laptop@dirgha.mail",
            "subject": "Daily digest nudge",
            "body": "Server self-check: all legs green.",
        })
        self.assertFalse(res["isError"])
        self.assertTrue(res["payload"]["ok"])
        tid = res["payload"]["thread"]["id"]
        self.assertTrue(tid.startswith("th-c"))
        threads = {t["id"]: t for t in self.store.state()["threads"]}
        self.assertIn(tid, threads)
        self.assertEqual(threads[tid]["folder"], "inbox")
        self.assertEqual(threads[tid]["subject"], "Daily digest nudge")
        # ... and it is visible through the other MCP read tools.
        seen = self._call("inbox_get_thread", {"thread_id": tid})["payload"]
        self.assertEqual(len(seen["messages"]), 1)
        self.assertEqual(seen["messages"][0]["to"], "laptop@dirgha.mail")
        self.assertEqual(seen["messages"][0]["human_markdown"], "Server self-check: all legs green.")

    def test_compose_to_external_recipient_lands_in_sent(self) -> None:
        res = self._call("inbox_compose", {
            "from": "laptop@dirgha.mail",
            "to": "vendor@example.com",
            "subject": "Quote request",
            "body": "Please send the Q1 quote.",
        })
        self.assertFalse(res["isError"])
        tid = res["payload"]["thread"]["id"]
        threads = {t["id"]: t for t in self.store.state()["threads"]}
        self.assertEqual(threads[tid]["folder"], "sent")

    def test_compose_reply_appends_to_thread(self) -> None:
        before = self._call("inbox_get_thread", {"thread_id": "th-001"})["payload"]
        res = self._call("inbox_compose", {
            "to": "db-01@dirgha.mail",
            "body": "Acknowledged; schedule the nightly sync.",
            "reply_to_thread": "th-001",
        })
        self.assertFalse(res["isError"])
        self.assertTrue(res["payload"]["replied"])
        after = self._call("inbox_get_thread", {"thread_id": "th-001"})["payload"]
        self.assertEqual(len(after["messages"]), len(before["messages"]) + 1)
        reply = after["messages"][-1]
        self.assertTrue(reply["id"].startswith("th-001-r"))
        self.assertEqual(reply["to"], "db-01@dirgha.mail")
        self.assertEqual(reply["human_markdown"], "Acknowledged; schedule the nightly sync.")
        # A second reply keeps appending to the same thread.
        res2 = self._call("inbox_compose", {
            "to": "db-01@dirgha.mail", "subject": "again", "body": "Ping.",
            "reply_to_thread": "th-001",
        })
        self.assertFalse(res2["isError"])
        final = self._call("inbox_get_thread", {"thread_id": "th-001"})["payload"]
        self.assertEqual(len(final["messages"]), len(before["messages"]) + 2)

    def test_compose_with_attachment_hash(self) -> None:
        import base64

        att = self._call("inbox_attach", {"filename": "notes.txt", "data_b64": base64.b64encode(b"hello").decode()})
        self.assertFalse(att["isError"])
        digest = att["payload"]["hash"]
        res = self._call("inbox_compose", {
            "to": "laptop@dirgha.mail", "subject": "With file", "body": "see attachment",
            "attachments": [digest],
        })
        self.assertFalse(res["isError"])
        tid = res["payload"]["thread"]["id"]
        thread = self.store.thread(tid)
        self.assertEqual(thread["messages"][0]["attachments"][0]["hash"], digest)

    def test_compose_errors(self) -> None:
        # New message without a subject -> 400 with the store's message.
        missing_subject = self._call("inbox_compose", {"to": "laptop@dirgha.mail", "body": "no subject"})
        self.assertTrue(missing_subject["isError"])
        self.assertEqual(missing_subject["payload"]["status"], 400)
        self.assertIn("to and subject are required", missing_subject["payload"]["error"])
        # Reply to an unknown thread -> 404.
        bad_reply = self._call("inbox_compose", {
            "to": "laptop@dirgha.mail", "subject": "Re: nothing", "body": "x",
            "reply_to_thread": "th-999",
        })
        self.assertTrue(bad_reply["isError"])
        self.assertEqual(bad_reply["payload"]["status"], 404)
        self.assertIn("not found", bad_reply["payload"]["error"])
        # Missing body (schema-required) still fails cleanly, never crashes.
        no_body = self._call("inbox_compose", {"to": "laptop@dirgha.mail", "subject": "s"})
        self.assertTrue(no_body["isError"])


class TestMCPStdioCompose(unittest.TestCase):
    def test_stdio_roundtrip_compose_and_read_back(self) -> None:
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
                "name": "inbox_compose",
                "arguments": {"to": "laptop@dirgha.mail", "subject": "MCP compose round-trip",
                              "body": "Composed over stdio JSON-RPC."},
            }},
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
        tools = lines[1]["result"]["tools"]
        self.assertEqual(len(tools), 24)
        self.assertIn("inbox_compose", [t["name"] for t in tools])
        payload = json.loads(lines[2]["result"]["content"][0]["text"])
        self.assertFalse(lines[2]["result"]["isError"])
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["thread"]["id"].startswith("th-c"))
        self.assertNotIn("replied", payload)  # new message, not a reply


if __name__ == "__main__":
    unittest.main()
