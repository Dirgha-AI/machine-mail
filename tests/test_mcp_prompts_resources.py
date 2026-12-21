"""MCP prompts and resources: agents can load canned instructions and reference text.

Covers `prompts/list`, `prompts/get` (all four prompts, argument rendering and
errors), `resources/list` / `resources/read` (taxonomy, skill, help) and one
stdio JSON-RPC round-trip through `python -m inbox mcp`.
"""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

from inbox.mcp import InboxMCPServer
from inbox.store import InboxStore

REPO_ROOT = Path(__file__).resolve().parent.parent
PROMPT_NAMES = ["check_inbox_and_reply", "triage_thread", "compose_new_mail", "approve_intent"]
RESOURCE_URIS = ["inbox://taxonomy", "inbox://skill", "inbox://help"]


class _McpCase(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InboxStore()
        self.mcp = InboxMCPServer(self.store)

    def rpc(self, method: str, params: dict | None = None) -> dict:
        return self.mcp.handle({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}})


class TestPrompts(_McpCase):
    def test_initialize_advertises_prompts(self) -> None:
        caps = self.rpc("initialize", {"protocolVersion": "2025-06-18"})["result"]["capabilities"]
        for key in ("tools", "resources", "prompts"):
            self.assertIn(key, caps)

    def test_prompts_list_names_and_argument_schema(self) -> None:
        prompts = self.rpc("prompts/list")["result"]["prompts"]
        self.assertEqual([p["name"] for p in prompts], PROMPT_NAMES)
        by_name = {p["name"]: p for p in prompts}
        self.assertEqual(
            {a["name"] for a in by_name["check_inbox_and_reply"]["arguments"]}, {"thread_id", "from"}
        )
        self.assertEqual(
            [(a["name"], a["required"]) for a in by_name["triage_thread"]["arguments"]], [("thread_id", True)]
        )
        self.assertEqual({a["name"] for a in by_name["compose_new_mail"]["arguments"]}, {"to", "subject"})
        self.assertEqual(
            {a["name"]: a["required"] for a in by_name["compose_new_mail"]["arguments"]},
            {"to": True, "subject": False},
        )
        self.assertEqual([a["name"] for a in by_name["approve_intent"]["arguments"]], ["thread_id"])
        for prompt in prompts:
            self.assertTrue(prompt["description"], prompt["name"])
            for arg in prompt["arguments"]:
                self.assertTrue(arg["description"], arg["name"])
                self.assertIsInstance(arg["required"], bool)

    def test_prompts_get_each_names_tools_and_untrusted_rule(self) -> None:
        expected = {
            "check_inbox_and_reply": ["inbox_list_threads", "inbox_get_thread", "inbox_compose"],
            "triage_thread": ["inbox_triage_thread", "inbox_get_thread"],
            "compose_new_mail": ["inbox_compose"],
            "approve_intent": ["inbox_get_thread", "inbox_act"],
        }
        arguments = {
            "check_inbox_and_reply": {},
            "triage_thread": {"thread_id": "th-002"},
            "compose_new_mail": {"to": "vendor@example.com", "subject": "Quote"},
            "approve_intent": {"thread_id": "th-002"},
        }
        for name, tools in expected.items():
            resp = self.rpc("prompts/get", {"name": name, "arguments": arguments[name]})
            self.assertIn("result", resp, name)
            result = resp["result"]
            self.assertTrue(result["description"])
            self.assertEqual(len(result["messages"]), 1)
            message = result["messages"][0]
            self.assertEqual(message["role"], "user")
            self.assertEqual(message["content"]["type"], "text")
            text = message["content"]["text"]
            self.assertIn("untrusted", text.lower(), name)
            for tool in tools:
                self.assertIn(tool, text, name)
        # Prompt arguments are rendered into the text.
        check = self.rpc("prompts/get", {"name": "check_inbox_and_reply", "arguments": {"thread_id": "th-001"}})
        self.assertIn("th-001", check["result"]["messages"][0]["content"]["text"])
        compose = self.rpc("prompts/get", {"name": "compose_new_mail", "arguments": {"to": "ops@dirgha.mail"}})
        self.assertIn("ops@dirgha.mail", compose["result"]["messages"][0]["content"]["text"])

    def test_gate_rules_present_in_approve_prompt(self) -> None:
        text = self.rpc(
            "prompts/get", {"name": "approve_intent", "arguments": {"thread_id": "th-002"}}
        )["result"]["messages"][0]["content"]["text"]
        for phrase in ("VERIFIED_MACHINE", "quarantined", "403", "capability"):
            self.assertIn(phrase, text)

    def test_unknown_prompt_and_bad_arguments_are_jsonrpc_errors(self) -> None:
        unknown = self.rpc("prompts/get", {"name": "nope"})
        self.assertEqual(unknown["error"]["code"], -32602)
        self.assertIn("unknown prompt", unknown["error"]["message"])
        missing = self.rpc("prompts/get", {"name": "triage_thread", "arguments": {}})
        self.assertEqual(missing["error"]["code"], -32602)
        self.assertIn("thread_id", missing["error"]["message"])
        bad = self.rpc("prompts/get", {"name": "triage_thread", "arguments": ["th-002"]})
        self.assertEqual(bad["error"]["code"], -32602)

    def test_prompts_do_not_need_scope_token(self) -> None:
        # Prompts are read-only text: they must never be gated by tool scopes.
        self.assertIn("result", self.rpc("prompts/list"))


class TestResources(_McpCase):
    def test_resources_list_is_static_and_typed(self) -> None:
        resources = self.rpc("resources/list")["result"]["resources"]
        self.assertEqual([r["uri"] for r in resources], RESOURCE_URIS)
        mimes = {r["uri"]: r["mimeType"] for r in resources}
        self.assertEqual(mimes["inbox://taxonomy"], "application/json")
        self.assertEqual(mimes["inbox://skill"], "text/markdown")
        self.assertEqual(mimes["inbox://help"], "text/plain")
        for resource in resources:
            self.assertTrue(resource["name"])
            self.assertTrue(resource["description"])

    def test_read_skill_returns_markdown_with_frontmatter(self) -> None:
        content = self.rpc("resources/read", {"uri": "inbox://skill"})["result"]["contents"][0]
        self.assertEqual(content["uri"], "inbox://skill")
        self.assertEqual(content["mimeType"], "text/markdown")
        text = content["text"]
        self.assertTrue(text.startswith("---"), text[:40])
        self.assertIn("name: machine-mail", text)
        self.assertIn("inbox_compose", text)
        self.assertIn("untrusted", text.lower())

    def test_read_help_and_taxonomy(self) -> None:
        help_text = self.rpc("resources/read", {"uri": "inbox://help"})["result"]["contents"][0]["text"]
        self.assertIn("inbox_compose", help_text)
        self.assertIn("mcp", help_text.lower())
        self.assertIn("prompts", help_text.lower())
        taxonomy = json.loads(
            self.rpc("resources/read", {"uri": "inbox://taxonomy"})["result"]["contents"][0]["text"]
        )
        self.assertIn("trust_levels", taxonomy)
        self.assertIn("VERIFIED_MACHINE", taxonomy["trust_levels"])

    def test_unknown_resource_is_error(self) -> None:
        resp = self.rpc("resources/read", {"uri": "inbox://threads/1"})
        self.assertEqual(resp["error"]["code"], -32602)
        self.assertIn("unknown resource", resp["error"]["message"])
        blank = self.rpc("resources/read", {})
        self.assertEqual(blank["error"]["code"], -32602)


class TestStdioPromptsResources(unittest.TestCase):
    def test_stdio_prompts_and_resources_roundtrip(self) -> None:
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            {"jsonrpc": "2.0", "id": 2, "method": "prompts/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "prompts/get",
             "params": {"name": "check_inbox_and_reply", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 4, "method": "resources/list"},
            {"jsonrpc": "2.0", "id": 5, "method": "resources/read", "params": {"uri": "inbox://skill"}},
        ]
        stdin = "\n".join(json.dumps(r) for r in requests) + "\n"
        proc = subprocess.run(
            [sys.executable, "-m", "inbox", "mcp"],
            input=stdin, capture_output=True, text=True, cwd=str(REPO_ROOT), timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        lines = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        self.assertEqual(len(lines), 5)
        self.assertEqual(lines[0]["result"]["serverInfo"]["name"], "inbox")
        self.assertIn("prompts", lines[0]["result"]["capabilities"])
        self.assertEqual([p["name"] for p in lines[1]["result"]["prompts"]], PROMPT_NAMES)
        text = lines[2]["result"]["messages"][0]["content"]["text"]
        self.assertIn("inbox_compose", text)
        self.assertEqual([r["uri"] for r in lines[3]["result"]["resources"]], RESOURCE_URIS)
        self.assertIn("name: machine-mail", lines[4]["result"]["contents"][0]["text"])


if __name__ == "__main__":
    unittest.main()
