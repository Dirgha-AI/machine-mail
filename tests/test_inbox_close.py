"""Tests for the final development closes: rate limit, search operators, health,
MCP-over-HTTP, MIMP import, gateway robustness, UI markers."""
from __future__ import annotations

import base64
import json
import socket
import threading
import unittest
import urllib.error
import urllib.request

from postboxd.ratelimit import TokenBucketLimiter

from inbox.mailauth import MailAuth
from inbox.mailgw import IMAPGateway
from inbox.mcp import TOOLS, InboxMCPServer
from inbox.server import InboxHTTPServer
from inbox.store import InboxStore
from inbox.ui import WEB_UI


class TestRateLimit(unittest.TestCase):
    def test_third_request_gets_429(self) -> None:
        httpd = InboxHTTPServer(("127.0.0.1", 0), InboxStore(), limiter=TokenBucketLimiter(rate=0.001, burst=2.0))
        port = httpd.server_port
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            codes = []
            for _ in range(3):
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/state", timeout=5) as r:
                        codes.append(r.status)
                except urllib.error.HTTPError as e:
                    codes.append(e.code)
            self.assertEqual(codes, [200, 200, 429])
        finally:
            httpd.shutdown()
            httpd.server_close()


class TestSearchOperators(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InboxStore()

    def test_operators(self) -> None:
        self.store.set_label("th-002", "ops")
        self.store.set_star("th-001", True)
        self.assertEqual([t["id"] for t in self.store.search("from:cnc")], ["th-002"])
        self.assertEqual([t["id"] for t in self.store.search("label:ops")], ["th-002"])
        self.assertEqual({t["id"] for t in self.store.search("is:quarantined")}, {"th-003", "th-004"})
        self.assertEqual([t["id"] for t in self.store.search("is:starred")], ["th-001"])
        code, meta = self.store.attach("a.txt", "text/plain", base64.b64encode(b"x").decode())
        self.store.compose("laptop@dirgha.mail", "ops@dirgha.mail", "With file", "b", attachments=[meta["hash"]])
        has = self.store.search("has:attachment")
        self.assertEqual(len(has), 1)
        self.assertEqual(has[0]["subject"], "With file")
        # is:priority
        self.store.set_price_policy("laptop@dirgha.mail", base_price_sats=10, auction=True, slots=1)
        self.store.place_bid("th-005", "drone-04@dirgha.mail", "laptop@dirgha.mail", 20)
        self.store.close_auction("laptop@dirgha.mail")
        self.assertEqual([t["id"] for t in self.store.search("is:priority")], ["th-005"])


class TestHealthAndMCPHttp(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.store = InboxStore()
        cls.httpd = InboxHTTPServer(("127.0.0.1", 0), cls.store)
        cls.port = cls.httpd.server_port
        cls.t = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.t.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def _get(self, path: str) -> dict:
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}{path}", timeout=5) as r:
            return json.loads(r.read().decode())

    def _post(self, path: str, body: dict) -> tuple[int, dict]:
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read().decode())

    def test_healthz_and_metrics(self) -> None:
        h = self._get("/healthz")
        self.assertTrue(h["ok"])
        self.assertEqual(h["threads"], 6)
        m = self._get("/api/metrics")
        self.assertIn("uptime_s", m)
        self.assertIn("bids", m)

    def test_mcp_over_http(self) -> None:
        code, init = self._post("/mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}})
        self.assertEqual(code, 200)
        self.assertEqual(init["result"]["serverInfo"]["name"], "inbox")
        code, tools = self._post("/mcp", {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.assertEqual(len(tools["result"]["tools"]), len(TOOLS))
        code, call = self._post("/mcp", {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                                         "params": {"name": "inbox_stats", "arguments": {}}})
        self.assertGreaterEqual(json.loads(call["result"]["content"][0]["text"])["threads"], 6)

    def test_import_rumor_http_and_mcp(self) -> None:
        rumor = {
            "id": "rumor-abc", "created_at": 1_700_000_000,
            "tags": [["from", "db-01@dirgha.mail"], ["from_did", "did:key:zQ3shX"], ["intent", "server.health.ping"]],
            "content": json.dumps({"human_markdown": "disk ok", "typed_intent": {"command": "server.health.ping", "args": {}}}),
        }
        code, res = self._post("/api/import", {"rumor": rumor})
        self.assertEqual(code, 200)
        self.assertTrue(res["thread"]["id"].startswith("th-imp-"))
        mcp = InboxMCPServer(InboxStore())
        r = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": {"name": "inbox_import_rumor", "arguments": {"rumor": rumor}}})
        self.assertFalse(r["result"]["isError"])


class TestGatewayGarbage(unittest.TestCase):
    def test_garbage_then_valid_imap_session(self) -> None:
        store = InboxStore()
        gw = IMAPGateway(store, "127.0.0.1", 0, allow_cleartext=True,
                         auth=MailAuth(None, allow_dev_login=True))
        host, port = gw.start()
        try:
            sock = socket.create_connection((host, port), timeout=5)
            try:
                sock.settimeout(5)
                sock.recv(4096)  # greeting
                sock.sendall(b"garbage line\r\n" + b"x" * 70000 + b"\r\n")
                sock.sendall(b"a1 LOGIN u p\r\na2 SELECT INBOX\r\n")
                buf = b""
                while b"a2 OK" not in buf:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                self.assertIn(b"a1 OK", buf)
                self.assertIn(b"a2 OK", buf)
            finally:
                sock.close()
        finally:
            gw.stop()


class TestUIMarkers(unittest.TestCase):
    def test_markers(self) -> None:
        for marker in ("Earlier message", "URLSearchParams", "noevents", "EventSource"):
            self.assertIn(marker, WEB_UI, marker)
        self.assertEqual(len(TOOLS), 23)


if __name__ == "__main__":
    unittest.main()
