"""ACP bridge: initialize/session/prompt/cancel handshake over injectable transport.

Also covers the bounds: oversized messages are rejected before parsing, prompt
content is validated, sessions are capped, and a request that outlives
`request_timeout` (measured with an injected clock) returns a JSON-RPC error.
"""
from __future__ import annotations

import json
import unittest

from postboxd.acp_bridge import (
    ACPBridge,
    MemoryTransport,
)


def _encode(message: dict) -> bytes:
    return json.dumps(message).encode("utf-8")


def _request(req_id, method: str, params: dict | None = None) -> bytes:
    message = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        message["params"] = params
    return _encode(message)


def _notification(method: str, params: dict | None = None) -> bytes:
    message = {"jsonrpc": "2.0", "method": method}
    if params is not None:
        message["params"] = params
    return _encode(message)


class TestACPBridge(unittest.TestCase):
    def _initialized_bridge(self, **kwargs) -> ACPBridge:
        bridge = ACPBridge(**kwargs)
        response = bridge.handle_raw(_request(0, "initialize", {"protocolVersion": 1, "clientInfo": {"name": "test", "version": "0"}}))
        self.assertIn("result", response)
        return bridge

    def test_full_handshake_over_transport(self) -> None:
        transport = MemoryTransport()
        bridge = ACPBridge(transport)
        transport.incoming.append(_request(0, "initialize", {"protocolVersion": 1, "clientCapabilities": {}}))
        transport.incoming.append(_request(1, "session/new", {"cwd": "/tmp/opencode", "mcpServers": []}))
        handled = bridge.serve(max_messages=2)
        self.assertEqual(handled, 2)
        sent = transport.sent_messages()
        self.assertEqual(sent[0]["result"]["protocolVersion"], 1)
        self.assertIn("agentCapabilities", sent[0]["result"])
        self.assertEqual(sent[0]["result"]["agentInfo"]["name"], "machine-mail-inbox")
        session_id = sent[1]["result"]["sessionId"]
        self.assertTrue(session_id.startswith("sess_"))

        transport.incoming.append(_request(2, "session/prompt", {
            "sessionId": session_id,
            "prompt": [{"type": "text", "text": "Triage thread th-004."}],
        }))
        transport.incoming.append(_notification("session/cancel", {"sessionId": session_id}))
        bridge.serve(max_messages=2)
        sent = transport.sent_messages()
        self.assertEqual(sent[2]["method"], "session/update")
        self.assertEqual(sent[2]["params"]["sessionId"], session_id)
        self.assertEqual(sent[3]["result"]["stopReason"], "end_turn")
        self.assertNotIn("id", sent[2])

    def test_initialize_negotiates_version_and_requires_integer(self) -> None:
        bridge = ACPBridge()
        result = bridge.handle_raw(_request(0, "initialize", {"protocolVersion": 99}))
        self.assertEqual(result["result"]["protocolVersion"], 1)
        bad = bridge.handle_raw(_request(1, "initialize", {"protocolVersion": "1"}))
        self.assertEqual(bad["error"]["code"], -32602)

    def test_state_errors_before_initialize_and_unknown_session(self) -> None:
        bridge = ACPBridge()
        not_init = bridge.handle_raw(_request(0, "session/new", {"cwd": "/tmp"}))
        self.assertEqual(not_init["error"]["code"], -32000)
        self.assertIn("not initialized", not_init["error"]["message"])
        bridge.handle_raw(_request(1, "initialize", {"protocolVersion": 1}))
        relative = bridge.handle_raw(_request(2, "session/new", {"cwd": "relative/path"}))
        self.assertEqual(relative["error"]["code"], -32602)
        unknown = bridge.handle_raw(_request(3, "session/prompt", {"sessionId": "sess_nope", "prompt": [{"type": "text", "text": "hi"}]}))
        self.assertEqual(unknown["error"]["code"], -32000)

    def test_prompt_validation(self) -> None:
        bridge = self._initialized_bridge()
        session_id = bridge.handle_raw(_request(1, "session/new", {"cwd": "/tmp"}))["result"]["sessionId"]
        empty = bridge.handle_raw(_request(2, "session/prompt", {"sessionId": session_id, "prompt": []}))
        self.assertEqual(empty["error"]["code"], -32602)
        image = bridge.handle_raw(_request(3, "session/prompt", {"sessionId": session_id, "prompt": [{"type": "image", "data": "x"}]}))
        self.assertEqual(image["error"]["code"], -32602)
        too_many = bridge.handle_raw(_request(4, "session/prompt", {
            "sessionId": session_id,
            "prompt": [{"type": "text", "text": "x"}] * 65,
        }))
        self.assertEqual(too_many["error"]["code"], -32602)
        no_text = bridge.handle_raw(_request(5, "session/prompt", {"sessionId": session_id, "prompt": [{"type": "text"}]}))
        self.assertEqual(no_text["error"]["code"], -32602)

    def test_message_size_bound(self) -> None:
        bridge = ACPBridge(max_message_bytes=256)
        oversized = bridge.handle_raw(b"{" + b" " * 256)
        self.assertEqual(oversized["error"]["code"], -32600)
        self.assertIn("too large", oversized["error"]["message"])
        # Exactly at the limit is still processed (and fails as a parse error here).
        bridge2 = ACPBridge(max_message_bytes=64)
        self.assertEqual(bridge2.handle_raw(b"x" * 64)["error"]["code"], -32700)
        # Binary garbage never crashes.
        bridge2.handle_raw(b"\xff\xfe\x00\x01")

    def test_framing_errors(self) -> None:
        bridge = ACPBridge()
        self.assertEqual(bridge.handle_raw(b"not json")["error"]["code"], -32700)
        self.assertEqual(bridge.handle_raw({"not": "jsonrpc"})["error"]["code"], -32600)
        self.assertEqual(bridge.handle_raw(_request(1, "does/not/exist"))["error"]["code"], -32601)
        self.assertEqual(bridge.handle_raw({"jsonrpc": "2.0", "method": "ping"}), None)  # notification, unknown method
        self.assertIsNone(bridge.handle_raw(12345)["id"])

    def test_request_timeout_with_injected_clock(self) -> None:
        now = [100.0]

        def slow_handler(session, prompt):
            now[0] += 60.0
            return "end_turn"

        bridge = ACPBridge(clock=lambda: now[0], request_timeout=5.0, prompt_handler=slow_handler)
        bridge.handle_raw(_request(0, "initialize", {"protocolVersion": 1}))
        session_id = bridge.handle_raw(_request(1, "session/new", {"cwd": "/tmp"}))["result"]["sessionId"]
        response = bridge.handle_raw(_request(2, "session/prompt", {"sessionId": session_id, "prompt": [{"type": "text", "text": "hi"}]}))
        self.assertEqual(response["error"]["code"], -32000)
        self.assertIn("timed out", response["error"]["message"])

    def test_cancel_during_prompt_returns_cancelled(self) -> None:
        holder: dict[str, ACPBridge] = {}
        calls = {"n": 0}

        def cancelling_handler(session, prompt):
            calls["n"] += 1
            if calls["n"] == 1:
                holder["bridge"].handle_raw(_notification("session/cancel", {"sessionId": session.session_id}))
            return "end_turn"

        bridge = ACPBridge(prompt_handler=cancelling_handler)
        holder["bridge"] = bridge
        bridge.handle_raw(_request(0, "initialize", {"protocolVersion": 1}))
        session_id = bridge.handle_raw(_request(1, "session/new", {"cwd": "/tmp"}))["result"]["sessionId"]
        response = bridge.handle_raw(_request(2, "session/prompt", {"sessionId": session_id, "prompt": [{"type": "text", "text": "cancel me"}]}))
        self.assertEqual(response["result"]["stopReason"], "cancelled")
        # The flag is consumed; the next turn runs normally.
        again = bridge.handle_raw(_request(3, "session/prompt", {"sessionId": session_id, "prompt": [{"type": "text", "text": "again"}]}))
        self.assertEqual(again["result"]["stopReason"], "end_turn")

    def test_session_cap(self) -> None:
        bridge = self._initialized_bridge(max_sessions=1)
        self.assertIn("result", bridge.handle_raw(_request(1, "session/new", {"cwd": "/tmp"})))
        second = bridge.handle_raw(_request(2, "session/new", {"cwd": "/tmp"}))
        self.assertEqual(second["error"]["code"], -32000)
        self.assertIn("session limit", second["error"]["message"])

    def test_prompt_handler_sees_blocks(self) -> None:
        seen = {}

        def handler(session, prompt):
            seen["prompt"] = prompt
            seen["count"] = session.prompt_count
            return "refusal"

        bridge = self._initialized_bridge(prompt_handler=handler)
        session_id = bridge.handle_raw(_request(1, "session/new", {"cwd": "/tmp"}))["result"]["sessionId"]
        response = bridge.handle_raw(_request(2, "session/prompt", {
            "sessionId": session_id,
            "prompt": [{"type": "text", "text": "hello"}, {"type": "resource_link", "uri": "file:///tmp/x"}],
        }))
        self.assertEqual(response["result"]["stopReason"], "refusal")
        self.assertEqual(len(seen["prompt"]), 2)
        self.assertEqual(seen["count"], 1)

    def test_invalid_handler_stop_reason(self) -> None:
        bridge = self._initialized_bridge(prompt_handler=lambda session, prompt: "made_up")
        session_id = bridge.handle_raw(_request(1, "session/new", {"cwd": "/tmp"}))["result"]["sessionId"]
        response = bridge.handle_raw(_request(2, "session/prompt", {"sessionId": session_id, "prompt": [{"type": "text", "text": "x"}]}))
        self.assertEqual(response["error"]["code"], -32603)


if __name__ == "__main__":
    unittest.main()
