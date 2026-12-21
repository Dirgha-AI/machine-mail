"""Outbound new-mail webhook: a local loopback receiver captures what compose sends.

The webhook is fire-and-forget on a daemon thread, so every test waits with
``notify.wait_pending`` before inspecting the captured requests. Env vars are set
per test and restored afterwards; ``notify.reset`` clears the per-process dedupe.
"""
from __future__ import annotations

import json
import os
import threading
import time
import unittest
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from inbox import notify
from inbox.store import InboxStore

ENV_KEYS = (notify.WEBHOOK_ENV, notify.SECRET_ENV, notify.TIMEOUT_ENV, notify.RETRIES_ENV)
SECRET = "test-signing-key"


class _Capture:
    """Requests received by the fixture server, plus scripted response codes."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.requests: list[dict] = []
        self.statuses: list[int] = []

    def next_status(self) -> int:
        with self.lock:
            return self.statuses.pop(0) if self.statuses else 200

    def add(self, path: str, headers: dict[str, str], body: bytes) -> None:
        with self.lock:
            self.requests.append({"path": path, "headers": headers, "body": body, "at": time.monotonic()})

    def snapshot(self) -> list[dict]:
        with self.lock:
            return list(self.requests)


def _make_handler(capture: _Capture):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self) -> None:  # noqa: N802 - stdlib naming
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            status = capture.next_status()
            capture.add(self.path, {k.lower(): v for k, v in self.headers.items()}, raw)
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *_args) -> None:  # silence the test log
            return

    return Handler


class _WebhookBase(unittest.TestCase):
    def setUp(self) -> None:
        notify.reset()
        self.capture = _Capture()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(self.capture))
        self.port = self.httpd.server_port
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.port}"
        self._saved = {key: os.environ.get(key) for key in ENV_KEYS}
        os.environ[notify.WEBHOOK_ENV] = self.base + "/hook"
        os.environ[notify.SECRET_ENV] = SECRET
        os.environ[notify.TIMEOUT_ENV] = "2"
        os.environ[notify.RETRIES_ENV] = "2"

    def tearDown(self) -> None:
        notify.wait_pending(5.0)
        notify.reset()
        for key, value in self._saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        self.httpd.shutdown()
        self.httpd.server_close()

    def _payload(self, request: dict) -> dict:
        return json.loads(request["body"].decode("utf-8"))


class TestNewMailDelivery(_WebhookBase):
    def test_new_local_thread_posts_signed_new_mail(self) -> None:
        store = InboxStore()
        code, out = store.compose("laptop@dirgha.mail", "phone@dirgha.mail", "Server self-check", "All legs green.")
        self.assertEqual(code, 200)
        notify.wait_pending(5.0)
        requests = self.capture.snapshot()
        self.assertEqual(len(requests), 1)
        request = requests[0]
        self.assertEqual(request["path"], "/hook")
        payload = self._payload(request)
        thread_id = out["thread"]["id"]
        full = store.thread(thread_id)
        # Payload contract
        self.assertEqual(payload["event"], "new_mail")
        self.assertEqual(payload["thread_id"], thread_id)
        self.assertEqual(payload["message_id"], full["messages"][0]["id"])
        self.assertEqual(payload["from"], "laptop@dirgha.mail")
        self.assertEqual(payload["to"], "phone@dirgha.mail")
        self.assertEqual(payload["subject"], "Server self-check")
        self.assertEqual(payload["snippet"], "All legs green.")
        self.assertEqual(payload["folder"], "inbox")
        self.assertIsInstance(payload["created_at"], int)
        self.assertGreater(payload["created_at"], 0)
        self.assertEqual(set(payload), {
            "event", "thread_id", "message_id", "from", "to", "subject", "snippet", "created_at", "folder",
        })
        # Headers: content type, UA, event, delivery id, HMAC signature
        headers = request["headers"]
        self.assertEqual(headers["content-type"], "application/json")
        self.assertEqual(headers["user-agent"], "machine-mail-webhook/1")
        self.assertEqual(headers["x-machine-mail-event"], "new_mail")
        uuid.UUID(headers["x-machine-mail-delivery"])  # raises if malformed
        self.assertTrue(notify.verify_signature(request["body"], headers["x-machine-mail-signature"], SECRET))

    def test_reply_posts_new_reply_event(self) -> None:
        store = InboxStore()
        code, out = store.compose(
            "laptop@dirgha.mail", "cnc-01@dirgha.mail", "Re: Spindle drift", "Acknowledged; schedule the sync.",
            reply_to_thread="th-002",
        )
        self.assertEqual(code, 200)
        self.assertTrue(out["replied"])
        notify.wait_pending(5.0)
        requests = self.capture.snapshot()
        self.assertEqual(len(requests), 1)
        payload = self._payload(requests[0])
        self.assertEqual(payload["event"], "new_reply")
        self.assertEqual(payload["thread_id"], "th-002")
        self.assertEqual(payload["message_id"], store.thread("th-002")["messages"][-1]["id"])
        self.assertEqual(payload["to"], "cnc-01@dirgha.mail")
        self.assertEqual(payload["snippet"], "Acknowledged; schedule the sync.")
        self.assertEqual(requests[0]["headers"]["x-machine-mail-event"], "new_reply")

    def test_external_compose_saved_to_sent_does_not_notify(self) -> None:
        store = InboxStore()
        code, out = store.compose("laptop@dirgha.mail", "vendor@example.com", "Quote request", "Please send it.")
        self.assertEqual(code, 200)
        self.assertEqual(out["thread"]["folder"], "sent")
        notify.wait_pending(2.0)
        self.assertEqual(self.capture.snapshot(), [])

    def test_draft_folder_does_not_notify(self) -> None:
        store = InboxStore()
        code, _out = store.compose(
            "laptop@dirgha.mail", "laptop@dirgha.mail", "Half written", "draft body", folder="drafts",
        )
        self.assertEqual(code, 200)
        notify.wait_pending(2.0)
        self.assertEqual(self.capture.snapshot(), [])

    def test_every_configured_url_receives_the_event(self) -> None:
        os.environ[notify.WEBHOOK_ENV] = f"{self.base}/a, {self.base}/b"
        store = InboxStore()
        store.compose("laptop@dirgha.mail", "phone@dirgha.mail", "Fan-out", "one event, two endpoints")
        notify.wait_pending(5.0)
        paths = sorted(r["path"] for r in self.capture.snapshot())
        self.assertEqual(paths, ["/a", "/b"])

    def test_no_secret_means_no_signature_header(self) -> None:
        os.environ.pop(notify.SECRET_ENV, None)
        store = InboxStore()
        store.compose("laptop@dirgha.mail", "phone@dirgha.mail", "Unsigned", "no secret configured")
        notify.wait_pending(5.0)
        requests = self.capture.snapshot()
        self.assertEqual(len(requests), 1)
        self.assertNotIn("x-machine-mail-signature", requests[0]["headers"])


class TestWebhookFailures(_WebhookBase):
    def test_disabled_webhook_sends_nothing(self) -> None:
        os.environ[notify.WEBHOOK_ENV] = ""
        store = InboxStore()
        code, _out = store.compose("laptop@dirgha.mail", "phone@dirgha.mail", "Quiet", "no webhook configured")
        self.assertEqual(code, 200)
        notify.wait_pending(1.0)
        self.assertEqual(self.capture.snapshot(), [])

    def test_unreachable_endpoint_never_slows_or_fails_compose(self) -> None:
        os.environ[notify.WEBHOOK_ENV] = "http://127.0.0.1:1/hook"  # nothing listens on port 1
        os.environ[notify.RETRIES_ENV] = "0"
        os.environ[notify.TIMEOUT_ENV] = "0.5"
        store = InboxStore()
        started = time.monotonic()
        code, out = store.compose("laptop@dirgha.mail", "phone@dirgha.mail", "Resilient", "still delivered")
        elapsed = time.monotonic() - started
        self.assertEqual(code, 200, out)
        self.assertLess(elapsed, 1.0)
        self.assertTrue(store.thread(out["thread"]["id"]))
        notify.wait_pending(5.0)  # the background retry finishes without raising
        self.assertEqual(self.capture.snapshot(), [])

    def test_retries_after_500_then_succeeds(self) -> None:
        self.capture.statuses.extend([500, 200])
        store = InboxStore()
        store.compose("laptop@dirgha.mail", "phone@dirgha.mail", "Retry me", "second attempt wins")
        notify.wait_pending(5.0)
        requests = self.capture.snapshot()
        self.assertEqual(len(requests), 2)
        deliveries = {r["headers"]["x-machine-mail-delivery"] for r in requests}
        self.assertEqual(len(deliveries), 1)  # same delivery id on every attempt
        self.assertEqual(self._payload(requests[0])["message_id"], self._payload(requests[1])["message_id"])

    def test_same_message_id_is_not_notified_twice(self) -> None:
        common = dict(
            event="new_mail", thread_id="th-c999", message_id="m-c999", from_addr="a@dirgha.mail",
            to_addr="b@dirgha.mail", subject="once", body="dedupe", created_at=1_700_000_000, folder="inbox",
        )
        self.assertTrue(notify.notify_new_mail(**common))
        self.assertFalse(notify.notify_new_mail(**common))
        notify.wait_pending(5.0)
        self.assertEqual(len(self.capture.snapshot()), 1)


class TestSigning(unittest.TestCase):
    def test_sign_and_verify(self) -> None:
        body = b'{"event":"new_mail"}'
        signature = notify.sign_body(body, "key")
        self.assertTrue(signature.startswith("sha256="))
        self.assertTrue(notify.verify_signature(body, signature, "key"))
        self.assertFalse(notify.verify_signature(body, signature, "other-key"))
        self.assertFalse(notify.verify_signature(b"{}", signature, "key"))
        self.assertFalse(notify.verify_signature(body, "", "key"))

    def test_webhook_urls_parsing(self) -> None:
        saved = {key: os.environ.get(key) for key in ENV_KEYS}
        try:
            os.environ.pop(notify.WEBHOOK_ENV, None)
            self.assertEqual(notify.webhook_urls(), [])
            os.environ[notify.WEBHOOK_ENV] = "https://a.example/hook, ,ftp://nope,http://b.example/h"
            self.assertEqual(notify.webhook_urls(), ["https://a.example/hook", "http://b.example/h"])
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value


if __name__ == "__main__":
    unittest.main()
