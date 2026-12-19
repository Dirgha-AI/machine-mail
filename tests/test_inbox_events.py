"""Live update (SSE) tests: store subscribers and the /api/events stream."""
from __future__ import annotations

import json
import socket
import threading
import time
import unittest
import urllib.request

from inbox.server import InboxHTTPServer
from inbox.store import InboxStore
from inbox.ui import WEB_UI


class TestSubscribers(unittest.TestCase):
    def test_subscriber_receives_changes(self) -> None:
        store = InboxStore()
        q = store.subscribe()
        self.assertTrue(q.empty())
        store.set_star("th-001", True)
        self.assertEqual(q.get(timeout=1), "changed")
        store.apply_action("th-002", "approve")
        self.assertEqual(q.get(timeout=1), "changed")
        store.unsubscribe(q)
        store.set_star("th-001", False)
        self.assertTrue(q.empty())

    def test_unsubscribe_is_idempotent(self) -> None:
        store = InboxStore()
        q = store.subscribe()
        store.unsubscribe(q)
        store.unsubscribe(q)  # no error


class TestSSE(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.store = InboxStore()
        cls.httpd = InboxHTTPServer(("127.0.0.1", 0), cls.store)
        cls.port = cls.httpd.server_port
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def _read_until(self, sock: socket.socket, needle: bytes, timeout: float = 5.0) -> bytes:
        sock.settimeout(timeout)
        buf = b""
        deadline = time.time() + timeout
        while needle not in buf and time.time() < deadline:
            try:
                chunk = sock.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            buf += chunk
        return buf

    def test_stream_sends_connected_then_change(self) -> None:
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        try:
            sock.sendall(b"GET /api/events HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
            head = self._read_until(sock, b": connected")
            self.assertIn(b"200", head)
            self.assertIn(b"text/event-stream", head)
            # trigger a mutation over HTTP; the stream must report it
            req = urllib.request.Request(
                f"http://127.0.0.1:{self.port}/api/star", data=json.dumps({"thread_id": "th-001", "starred": True}).encode(),
                headers={"Content-Type": "application/json"}, method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as r:
                self.assertEqual(r.status, 200)
            data = self._read_until(sock, b"data: changed")
            self.assertIn(b"data: changed", data)
        finally:
            sock.close()

    def test_ui_uses_eventsource(self) -> None:
        self.assertIn("/api/events", WEB_UI)
        self.assertIn("EventSource", WEB_UI)


if __name__ == "__main__":
    unittest.main()
