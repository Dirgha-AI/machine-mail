"""Opt-in HTTP API rate limits, storage quotas, /api/usage and hardening."""
from __future__ import annotations

import base64
import http.client
import json
import os
import threading
import time
import unittest
from unittest import mock

from inbox.auth import ApiRateLimiter
from inbox.server import InboxHTTPServer
from inbox.store import InboxStore

# Explicit defaults so host environment variables cannot leak into these tests.
BASE_ENV = {
    "INBOX_CONSOLE_PASSWORD": "",
    "INBOX_CONSOLE_PASSWORD_FILE": "",
    "INBOX_AUTH_KEYS": "",
    "INBOX_AUTH_KEYS_FILE": "",
    "INBOX_RATE_LIMIT_PER_MIN": "0",
    "INBOX_RATE_LIMIT_BURST": "",
    "INBOX_RATE_WINDOW_S": "60",
    "INBOX_COMPOSE_PER_MIN": "",
    "INBOX_ATTACH_PER_MIN": "",
    "INBOX_TRUST_PROXY": "0",
    "INBOX_MAX_THREADS": "",
    "INBOX_MAX_STORAGE_MB": "",
    "INBOX_SECURITY_HEADERS": "",
    "INBOX_HSTS": "",
}

STAR = {"thread_id": "th-001", "starred": True}


class _HTTPServerCase(unittest.TestCase):
    def setUp(self) -> None:
        self._env = mock.patch.dict(os.environ, BASE_ENV)
        self._env.start()
        self.addCleanup(self._env.stop)
        self.store = InboxStore()
        self.httpd: InboxHTTPServer | None = None

    def start_server(self, **env: str) -> None:
        for key, value in env.items():
            os.environ[key] = str(value)
        self.httpd = InboxHTTPServer(("127.0.0.1", 0), self.store)
        self.port = self.httpd.server_port
        thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self._stop)

    def _stop(self) -> None:
        if self.httpd is not None:
            self.httpd.shutdown()
            self.httpd.server_close()
            self.httpd = None

    def req(
        self,
        method: str,
        path: str,
        body: bytes | str | dict | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, str, http.client.HTTPMessage, bytes]:
        hdrs = dict(headers or {})
        if isinstance(body, (dict, list)):
            body = json.dumps(body)
            hdrs.setdefault("Content-Type", "application/json")
        raw = body.encode("utf-8") if isinstance(body, str) else body
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request(method, path, body=raw, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, data.decode("utf-8", "replace"), resp.headers, data
        finally:
            conn.close()

    def post_json(self, path: str, body: dict, headers: dict[str, str] | None = None):
        return self.req("POST", path, body=body, headers=headers)

    @staticmethod
    def compose_body(subject: str, **extra) -> dict:
        body = {
            "from": "laptop@dirgha.mail",
            "to": "ops@dirgha.mail",
            "subject": subject,
            "body": f"body for {subject}",
        }
        body.update(extra)
        return body

    def subjects(self) -> list[str]:
        return [t.get("subject", "") for t in self.store.state()["threads"]]

    def non_deleted_threads(self) -> int:
        return sum(1 for t in self.store.threads if not t.get("deleted"))


class TestApiRateLimiterUnit(unittest.TestCase):
    def test_burst_refill_retry_and_keys(self) -> None:
        now = [100.0]
        lim = ApiRateLimiter(limit=2, burst=2, window_s=60.0, clock=lambda: now[0])
        self.assertEqual(lim.consume("a"), (True, 1, 0))
        self.assertEqual(lim.consume("a"), (True, 0, 0))
        self.assertEqual(lim.available("a"), (False, 0, 30))
        self.assertEqual(lim.consume("a"), (False, 0, 30))
        self.assertEqual(lim.consume("b"), (True, 1, 0))  # independent key
        now[0] += 30.0
        self.assertEqual(lim.available("a"), (True, 0, 0))
        self.assertEqual(lim.consume("a"), (True, 0, 0))
        self.assertEqual(lim.consume("a"), (False, 0, 30))
        now[0] += 60.0
        self.assertEqual(lim.consume("a"), (True, 1, 0))  # capped at burst = 2

    def test_threadsafe_and_bounded_key_table(self) -> None:
        lim = ApiRateLimiter(limit=100, burst=10, window_s=60.0)
        results: list[bool] = []
        lock = threading.Lock()

        def worker() -> None:
            for _ in range(5):
                ok = lim.allow("same")
                with lock:
                    results.append(ok)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(results), 40)
        self.assertEqual(sum(1 for ok in results if ok), 10)

        bounded = ApiRateLimiter(limit=5, burst=5, window_s=60.0, max_keys=3)
        for i in range(10):
            bounded.consume(f"k{i}")
        self.assertLessEqual(len(bounded), 3)

    def test_invalid_config_rejected(self) -> None:
        with self.assertRaises(ValueError):
            ApiRateLimiter(0)
        with self.assertRaises(ValueError):
            ApiRateLimiter(5, window_s=0)
        with self.assertRaises(ValueError):
            ApiRateLimiter(5, burst=0)


class TestRateLimits(_HTTPServerCase):
    def test_disabled_by_default(self) -> None:
        self.start_server()
        for _ in range(12):
            status, raw, headers, _ = self.post_json("/api/star", STAR)
            self.assertEqual(status, 200, raw)
            self.assertIsNone(headers.get("X-RateLimit-Limit"))
        status, raw, _, _ = self.req("GET", "/api/usage")
        self.assertEqual(status, 200)
        usage = json.loads(raw)
        self.assertEqual(usage["limits"], {"max_threads": None, "max_storage_mb": None})

    def test_general_limit_burst_429_headers_and_exempt_paths(self) -> None:
        self.start_server(INBOX_RATE_LIMIT_PER_MIN="3", INBOX_RATE_LIMIT_BURST="3")
        remaining_seen = []
        for _ in range(3):
            status, raw, headers, _ = self.post_json("/api/star", STAR)
            self.assertEqual(status, 200, raw)
            self.assertEqual(headers.get("X-RateLimit-Limit"), "3")
            remaining_seen.append(headers.get("X-RateLimit-Remaining"))
        self.assertEqual(remaining_seen, ["2", "1", "0"])

        threads_before = len(self.store.state()["threads"])
        status, raw, headers, _ = self.post_json("/api/compose", self.compose_body("Blocked by rate limit"))
        self.assertEqual(status, 429)
        payload = json.loads(raw)
        self.assertEqual(payload["error"], "rate limited")
        retry = int(payload["retry_after_s"])
        self.assertGreaterEqual(retry, 1)
        self.assertEqual(headers.get("Retry-After"), str(retry))
        self.assertEqual(headers.get("X-RateLimit-Limit"), "3")
        self.assertEqual(headers.get("X-RateLimit-Remaining"), "0")
        # Not processed: no thread was created.
        self.assertEqual(len(self.store.state()["threads"]), threads_before)
        self.assertNotIn("Blocked by rate limit", self.subjects())

        # GETs, health and metrics are not limited by the API limiter.
        status, raw, _, _ = self.req("GET", "/api/state")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["org"], "dirgha.mail")
        self.assertEqual(self.req("GET", "/healthz")[0], 200)
        self.assertEqual(self.req("GET", "/metrics")[0], 200)

        # Untrusted proxy header is ignored: X-Forwarded-For is still 127.0.0.1.
        status, raw, _, _ = self.post_json(
            "/api/star", STAR, headers={"X-Forwarded-For": "203.0.113.9"}
        )
        self.assertEqual(status, 429)
        self.assertEqual(json.loads(raw)["error"], "rate limited")

    def test_window_refill_allows_requests_again(self) -> None:
        # 2 tokens per 0.3s window, burst 2: one token refills every 0.15s.
        self.start_server(
            INBOX_RATE_LIMIT_PER_MIN="2",
            INBOX_RATE_LIMIT_BURST="2",
            INBOX_RATE_WINDOW_S="0.3",
        )
        self.assertEqual(self.post_json("/api/star", STAR)[0], 200)
        self.assertEqual(self.post_json("/api/star", STAR)[0], 200)
        status, raw, headers, _ = self.post_json("/api/star", STAR)
        self.assertEqual(status, 429)
        self.assertIsNotNone(headers.get("Retry-After"))
        self.assertEqual(json.loads(raw)["error"], "rate limited")
        time.sleep(0.3)
        self.assertEqual(self.post_json("/api/star", STAR)[0], 200)

    def test_trusted_proxy_uses_first_xff_hop(self) -> None:
        self.start_server(
            INBOX_RATE_LIMIT_PER_MIN="2",
            INBOX_RATE_LIMIT_BURST="2",
            INBOX_TRUST_PROXY="1",
        )
        first = {"X-Forwarded-For": "198.51.100.7, 10.0.0.1"}
        self.assertEqual(self.post_json("/api/star", STAR, headers=first)[0], 200)
        self.assertEqual(self.post_json("/api/star", STAR, headers=first)[0], 200)
        # Same first hop, different downstream proxy -> same bucket.
        same_hop = {"X-Forwarded-For": "198.51.100.7, 10.0.0.2"}
        self.assertEqual(self.post_json("/api/star", STAR, headers=same_hop)[0], 429)
        # Different first hop -> independent bucket.
        other = {"X-Forwarded-For": "198.51.100.8"}
        self.assertEqual(self.post_json("/api/star", STAR, headers=other)[0], 200)

    def test_compose_route_limit_does_not_limit_star(self) -> None:
        self.start_server(INBOX_COMPOSE_PER_MIN="2")
        status, _, headers, _ = self.post_json("/api/compose", self.compose_body("Compose one"))
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("X-RateLimit-Limit"), "2")
        self.assertEqual(self.post_json("/api/compose", self.compose_body("Compose two"))[0], 200)
        status, raw, headers, _ = self.post_json("/api/compose", self.compose_body("Compose three"))
        self.assertEqual(status, 429)
        self.assertEqual(json.loads(raw)["error"], "rate limited")
        self.assertGreaterEqual(int(headers.get("Retry-After")), 1)
        self.assertNotIn("Compose three", self.subjects())
        # A different route stays available.
        self.assertEqual(self.post_json("/api/star", STAR)[0], 200)

    def test_attach_route_limit(self) -> None:
        self.start_server(INBOX_ATTACH_PER_MIN="1")
        one = {"filename": "a.txt", "mime": "text/plain",
               "data_b64": base64.b64encode(b"attachment one").decode()}
        two = {"filename": "b.txt", "mime": "text/plain",
               "data_b64": base64.b64encode(b"attachment two").decode()}
        self.assertEqual(self.post_json("/api/attach", one)[0], 200)
        status, raw, headers, _ = self.post_json("/api/attach", two)
        self.assertEqual(status, 429)
        self.assertEqual(json.loads(raw)["error"], "rate limited")
        self.assertIsNotNone(headers.get("Retry-After"))
        self.assertEqual(self.post_json("/api/star", STAR)[0], 200)


class TestQuotas(_HTTPServerCase):
    def test_thread_quota_allows_reply_and_trash_frees_slot(self) -> None:
        current = self.non_deleted_threads()
        max_threads = current + 1
        self.start_server(INBOX_MAX_THREADS=str(max_threads))

        status, raw, _, _ = self.req("GET", "/api/usage")
        self.assertEqual(status, 200)
        usage = json.loads(raw)
        self.assertEqual(usage["threads"], current)
        self.assertEqual(usage["limits"], {"max_threads": max_threads, "max_storage_mb": None})
        for key in ("threads", "deleted_threads", "messages", "blobs", "storage_bytes"):
            self.assertIsInstance(usage[key], int, key)

        self.assertEqual(self.post_json("/api/compose", self.compose_body("Quota fill"))[0], 200)
        self.assertEqual(self.non_deleted_threads(), max_threads)

        status, raw, _, _ = self.post_json("/api/compose", self.compose_body("Quota overflow"))
        self.assertEqual(status, 507)
        self.assertEqual(json.loads(raw), {
            "error": "quota exceeded", "limit": "threads",
            "current": max_threads, "max": max_threads,
        })
        self.assertNotIn("Quota overflow", self.subjects())

        # Reply path does not add a thread, so it is allowed at the limit.
        reply = self.compose_body("Re: existing thread", reply_to_thread="th-001")
        status, raw, _, _ = self.post_json("/api/compose", reply)
        self.assertEqual(status, 200, raw)
        self.assertTrue(json.loads(raw).get("replied"))
        self.assertEqual(self.non_deleted_threads(), max_threads)

        # Trashing a thread frees a slot.
        status, raw, _, _ = self.post_json("/api/trash", {"thread_id": "th-001", "deleted": True})
        self.assertEqual(status, 200, raw)
        self.assertEqual(self.non_deleted_threads(), max_threads - 1)
        self.assertEqual(
            json.loads(self.req("GET", "/api/usage")[1])["deleted_threads"], 1
        )
        status, raw, _, _ = self.post_json("/api/compose", self.compose_body("Quota after trash"))
        self.assertEqual(status, 200, raw)
        self.assertEqual(self.non_deleted_threads(), max_threads)

    def test_storage_quota_blocks_attach_compose_and_reports_usage(self) -> None:
        self.start_server(INBOX_MAX_STORAGE_MB="1")
        status, raw, _, _ = self.req("GET", "/api/usage")
        self.assertEqual(status, 200)
        baseline = json.loads(raw)
        self.assertEqual(baseline["limits"], {"max_threads": None, "max_storage_mb": 1})
        self.assertEqual(baseline["blobs"], 0)
        self.assertGreater(baseline["storage_bytes"], 0)
        self.assertLess(baseline["storage_bytes"], 1024 * 1024)

        # Put a >1 MiB blob directly into the store (bypasses HTTP quota).
        big = b"\x00" * (1200 * 1024)
        code, meta = self.store.store_attachment("big.bin", "application/octet-stream", big)
        self.assertEqual(code, 200)
        self.assertEqual(meta["size"], len(big))

        usage = json.loads(self.req("GET", "/api/usage")[1])
        self.assertEqual(usage["blobs"], 1)
        self.assertGreaterEqual(usage["storage_bytes"], len(big))
        self.assertGreater(usage["storage_bytes"], 1024 * 1024)
        self.assertEqual(usage["limits"], {"max_threads": None, "max_storage_mb": 1})

        # /api/attach is over quota and rejected before storing the blob.
        attach = {"filename": "small.txt", "mime": "text/plain",
                  "data_b64": base64.b64encode(b"hello").decode()}
        status, raw, _, _ = self.post_json("/api/attach", attach)
        self.assertEqual(status, 507)
        self.assertEqual(json.loads(raw), {
            "error": "quota exceeded", "limit": "storage",
            "current": usage["storage_bytes"], "max": 1024 * 1024,
        })
        self.assertEqual(json.loads(self.req("GET", "/api/usage")[1])["blobs"], 1)

        # /api/compose (new thread and reply) is over quota too.
        threads_before = len(self.store.state()["threads"])
        status, raw, _, _ = self.post_json("/api/compose", self.compose_body("Over storage"))
        self.assertEqual(status, 507)
        payload = json.loads(raw)
        self.assertEqual(payload["error"], "quota exceeded")
        self.assertEqual(payload["limit"], "storage")
        self.assertEqual(payload["current"], usage["storage_bytes"])
        self.assertEqual(payload["max"], 1024 * 1024)
        reply = self.compose_body("Re: over storage", reply_to_thread="th-001")
        self.assertEqual(self.post_json("/api/compose", reply)[0], 507)
        self.assertEqual(len(self.store.state()["threads"]), threads_before)
        self.assertNotIn("Over storage", self.subjects())

    def test_attach_storage_estimate_and_small_compose_still_allowed(self) -> None:
        self.start_server(INBOX_MAX_STORAGE_MB="1")
        limit = 1024 * 1024
        first = b"\x01" * (600 * 1024)
        status, raw, _, _ = self.post_json("/api/attach", {
            "filename": "one.bin", "mime": "application/octet-stream",
            "data_b64": base64.b64encode(first).decode(),
        })
        self.assertEqual(status, 200, raw[:200])
        usage = json.loads(self.req("GET", "/api/usage")[1])
        self.assertEqual(usage["blobs"], 1)
        self.assertGreaterEqual(usage["storage_bytes"], len(first))
        self.assertLess(usage["storage_bytes"], limit)

        second = b"\x02" * (600 * 1024)
        status, raw, _, _ = self.post_json("/api/attach", {
            "filename": "two.bin", "mime": "application/octet-stream",
            "data_b64": base64.b64encode(second).decode(),
        })
        self.assertEqual(status, 507)
        payload = json.loads(raw)
        self.assertEqual(payload["error"], "quota exceeded")
        self.assertEqual(payload["limit"], "storage")
        self.assertEqual(payload["max"], limit)
        self.assertEqual(json.loads(self.req("GET", "/api/usage")[1])["blobs"], 1)

        # A small compose still fits under the 1 MB cap.
        self.assertEqual(self.post_json("/api/compose", self.compose_body("Still fits"))[0], 200)


class TestHardening(_HTTPServerCase):
    def test_security_headers_env_and_hsts(self) -> None:
        self.start_server(INBOX_SECURITY_HEADERS="1", INBOX_HSTS="1")
        status, _, headers, _ = self.req("GET", "/healthz")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(headers.get("Referrer-Policy"), "no-referrer")
        self.assertIn("frame-ancestors 'none'", headers.get("Content-Security-Policy", ""))
        self.assertIsNone(headers.get("Strict-Transport-Security"))

        status, _, headers, _ = self.req(
            "GET", "/healthz", headers={"X-Forwarded-Proto": "https"}
        )
        self.assertEqual(status, 200)
        hsts = headers.get("Strict-Transport-Security", "")
        self.assertIn("max-age=31536000", hsts)

        # HSTS also applies to the HTML shell when forwarded over HTTPS.
        status, _, headers, _ = self.req(
            "GET", "/", headers={"X-Forwarded-Proto": "https"}
        )
        self.assertEqual(status, 200)
        self.assertIn("max-age=", headers.get("Strict-Transport-Security", ""))

    def test_hsts_off_by_default_and_requires_https(self) -> None:
        self.start_server()
        status, _, headers, _ = self.req(
            "GET", "/healthz", headers={"X-Forwarded-Proto": "https"}
        )
        self.assertEqual(status, 200)
        self.assertIsNone(headers.get("Strict-Transport-Security"))
        self.assertIsNone(headers.get("X-Frame-Options"))

        os.environ["INBOX_HSTS"] = "1"
        status, _, headers, _ = self.req("GET", "/healthz")
        self.assertEqual(status, 200)
        self.assertIsNone(headers.get("Strict-Transport-Security"))
        status, _, headers, _ = self.req(
            "GET", "/healthz", headers={"X-Forwarded-Proto": "https"}
        )
        self.assertEqual(status, 200)
        self.assertIsNotNone(headers.get("Strict-Transport-Security"))

    def test_invalid_json_and_oversized_body_errors(self) -> None:
        self.start_server()
        status, raw, _, _ = self.req(
            "POST", "/api/compose", body=b"{not json",
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(raw), {"error": "invalid JSON body"})

        status, raw, _, _ = self.req(
            "POST", "/api/compose", body=b"[1, 2]",
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 400)

        status, raw, _, _ = self.req(
            "POST", "/api/action", body=b"x" * (70 * 1024),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 413)
        self.assertEqual(json.loads(raw), {"error": "body too large"})


if __name__ == "__main__":
    unittest.main()
