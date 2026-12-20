"""Optional console session auth: login page, cookie session, CSRF and headers."""
from __future__ import annotations

import http.client
import json
import os
import re
import secrets
import socket
import tempfile
import threading
import time
import unittest
import urllib.parse
from unittest import mock

from inbox.auth import (
    ConsoleAuth,
    clear_replay_cache,
    make_signed_headers,
)
from inbox.server import InboxHTTPServer
from inbox.store import InboxStore
from postboxd.crypto_hal import schnorr_derive_pubkey

PASSWORD = "correct-horse-console-pw"


def _csrf_from_login(html: str) -> str:
    m = re.search(r'name="csrf" value="([^"]+)"', html)
    assert m is not None, "login page has no csrf field"
    return m.group(1)


def _csrf_from_shell(html: str) -> str:
    m = re.search(r'<meta name="csrf-token" content="([^"]*)"/>', html)
    assert m is not None, "shell has no csrf meta"
    return m.group(1)


class _HTTPMixin:
    port: int

    def _req(
        self,
        method: str,
        path: str,
        body: bytes | str | dict | None = None,
        headers: dict[str, str] | None = None,
        cookie: str | None = None,
    ) -> tuple[int, str, http.client.HTTPMessage, bytes]:
        hdrs = dict(headers or {})
        if cookie:
            hdrs["Cookie"] = cookie
        if isinstance(body, (dict, list)):
            body = json.dumps(body)
            hdrs.setdefault("Content-Type", "application/json")
        raw = body.encode("utf-8") if isinstance(body, str) else body
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request(method, path, body=raw, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, data.decode("utf-8", "replace"), resp.headers, data
        finally:
            conn.close()

    def _cookie_from(self, headers: http.client.HTTPMessage) -> str:
        sc = headers.get("Set-Cookie", "")
        self.assertIn("mm_session=", sc)
        return sc.split(";", 1)[0]

    def _login(self, password: str = PASSWORD) -> tuple[str, str, str]:
        """Return (cookie_header_value, csrf_token, raw_set_cookie)."""
        status, page, _, _ = self._req("GET", "/")
        self.assertEqual(status, 401)
        login_csrf = _csrf_from_login(page)
        body = urllib.parse.urlencode({"password": password, "csrf": login_csrf})
        status, _, headers, _ = self._req(
            "POST", "/login", body=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(status, 303)
        sc = headers.get("Set-Cookie", "")
        cookie = self._cookie_from(headers)
        status, shell, _, _ = self._req("GET", "/", cookie=cookie)
        self.assertEqual(status, 200)
        csrf = _csrf_from_shell(shell)
        return cookie, csrf, sc


class TestConsoleDisabled(_HTTPMixin, unittest.TestCase):
    def setUp(self) -> None:
        self._env = mock.patch.dict(os.environ, {
            "INBOX_CONSOLE_PASSWORD": "",
            "INBOX_CONSOLE_PASSWORD_FILE": "",
            "INBOX_AUTH_KEYS": "",
            "INBOX_AUTH_KEYS_FILE": "",
        })
        self._env.start()
        self.addCleanup(self._env.stop)
        self.store = InboxStore()
        self.httpd = InboxHTTPServer(("127.0.0.1", 0), self.store)
        self.assertFalse(self.httpd.console.enabled)
        self.port = self.httpd.server_port
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop)

    def _stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def test_console_behaves_as_before(self) -> None:
        status, html, _, _ = self._req("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("Machine Mail", html)
        self.assertIn("Inbox", html)
        self.assertNotIn("Sign in", html.split("<body>")[0])

        status, raw, _, _ = self._req("GET", "/api/state")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["org"], "dirgha.mail")

        before = len(self.store.state()["threads"])
        status, raw, _, _ = self._req("POST", "/api/compose", body={
            "from": "laptop@dirgha.mail", "to": "ops@dirgha.mail",
            "subject": "No console auth", "body": "hello",
        })
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(raw)["ok"])
        self.assertEqual(len(self.store.state()["threads"]), before + 1)

        status, _, _, _ = self._req("POST", "/logout")
        self.assertEqual(status, 404)


class TestConsoleAuthUnit(unittest.TestCase):
    def test_disabled_instance(self) -> None:
        auth = ConsoleAuth("")
        self.assertFalse(auth.enabled)
        self.assertFalse(auth.check_password(""))
        self.assertIsNone(auth.verify_session("x.y"))
        with self.assertRaises(ValueError):
            auth.make_session()

    def test_session_roundtrip_expiry_tamper_revoke(self) -> None:
        auth = ConsoleAuth("pw", ttl_hours=1)
        self.assertTrue(auth.check_password("pw"))
        self.assertFalse(auth.check_password("PW"))
        token, csrf, max_age = auth.make_session(now=1000.0)
        self.assertEqual(max_age, 3600)
        payload = auth.verify_session(token, now=1001.0)
        self.assertIsNotNone(payload)
        assert payload is not None
        self.assertEqual(payload["role"], "admin")
        self.assertTrue(auth.verify_csrf(payload, csrf))
        self.assertFalse(auth.verify_csrf(payload, "0" * 64))
        self.assertIsNone(auth.verify_session(token, now=4600.0))
        # Signature/payload tampering fails.
        head, sig = token.split(".", 1)
        bad_sig = sig[:-1] + ("A" if sig[-1] != "A" else "B")
        self.assertIsNone(auth.verify_session(head + "." + bad_sig, now=1001.0))
        self.assertIsNone(auth.verify_session(token + "x", now=1001.0))
        # A second session has a distinct jti and CSRF token.
        token2, csrf2, _ = auth.make_session(now=1000.0)
        self.assertNotEqual(csrf, csrf2)
        self.assertNotEqual(token, token2)
        # Revocation invalidates only the revoked session.
        auth.revoke(payload)
        self.assertIsNone(auth.verify_session(token, now=1001.0))
        self.assertIsNotNone(auth.verify_session(token2, now=1001.0))

    def test_login_csrf_token(self) -> None:
        auth = ConsoleAuth("pw")
        tok = auth.make_login_csrf(now=1000.0)
        self.assertTrue(auth.verify_login_csrf(tok, now=1001.0))
        self.assertFalse(auth.verify_login_csrf(tok, now=1000.0 + 601))
        self.assertFalse(auth.verify_login_csrf(tok[:-1] + "x", now=1001.0))
        self.assertFalse(auth.verify_login_csrf("", now=1001.0))
        self.assertFalse(ConsoleAuth("other").verify_login_csrf(tok, now=1001.0))

    def test_login_throttle_window(self) -> None:
        auth = ConsoleAuth("pw", max_fails=3, fail_window=60.0)
        for i in range(3):
            self.assertFalse(auth.login_locked("1.2.3.4", now=100.0 + i))
            auth.record_login_failure("1.2.3.4", now=100.0 + i)
        self.assertTrue(auth.login_locked("1.2.3.4", now=103.0))
        self.assertFalse(auth.login_locked("5.6.7.8", now=103.0))
        self.assertFalse(auth.login_locked("1.2.3.4", now=161.0))
        auth.reset_login_failures("1.2.3.4")
        self.assertFalse(auth.login_locked("1.2.3.4", now=103.0))

    def test_env_password_file_and_ttl(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "console-pw.txt")
            with open(path, "w", encoding="utf-8") as f:
                f.write("file-secret\n")
            with mock.patch.dict(os.environ, {
                "INBOX_CONSOLE_PASSWORD": "",
                "INBOX_CONSOLE_PASSWORD_FILE": path,
                "INBOX_CONSOLE_TTL_HOURS": "2",
            }):
                auth = ConsoleAuth.from_env()
                self.assertTrue(auth.enabled)
                self.assertTrue(auth.check_password("file-secret"))
                self.assertEqual(auth.ttl_seconds, 7200)
            with mock.patch.dict(os.environ, {
                "INBOX_CONSOLE_PASSWORD": "inline-secret",
                "INBOX_CONSOLE_PASSWORD_FILE": path,
                "INBOX_CONSOLE_TTL_HOURS": "not-a-number",
            }):
                auth = ConsoleAuth.from_env()
                self.assertTrue(auth.check_password("inline-secret"))
                self.assertFalse(auth.check_password("file-secret"))
                self.assertEqual(auth.ttl_seconds, 12 * 3600)


class TestConsoleAuthHTTP(_HTTPMixin, unittest.TestCase):
    def setUp(self) -> None:
        self._env = mock.patch.dict(os.environ, {
            "INBOX_CONSOLE_PASSWORD": PASSWORD,
            "INBOX_CONSOLE_PASSWORD_FILE": "",
            "INBOX_CONSOLE_TTL_HOURS": "12",
            "INBOX_AUTH_KEYS": "",
            "INBOX_AUTH_KEYS_FILE": "",
        })
        self._env.start()
        self.addCleanup(self._env.stop)
        clear_replay_cache()
        self.store = InboxStore()
        self.httpd = InboxHTTPServer(("127.0.0.1", 0), self.store)
        self.assertTrue(self.httpd.console.enabled)
        self.port = self.httpd.server_port
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop)

    def _stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def test_root_without_session_returns_login_401(self) -> None:
        status, html, headers, _ = self._req("GET", "/")
        self.assertEqual(status, 401)
        self.assertIn("Machine Mail — Sign in", html)
        self.assertIn('action="/login"', html)
        self.assertIn('method="post"', html)
        self.assertIn('name="csrf"', html)
        self.assertIn('type="password"', html)
        self.assertNotIn("Inbox", html.split("<body>")[0])
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(headers.get("Referrer-Policy"), "no-referrer")
        csp = headers.get("Content-Security-Policy", "")
        self.assertIn("default-src 'self'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        # No external assets in the login page.
        self.assertNotIn("http://", html)
        self.assertNotIn("https://", html)

    def test_login_wrong_password_and_rate_limit(self) -> None:
        for _ in range(10):
            status, page, _, _ = self._req("GET", "/")
            self.assertEqual(status, 401)
            csrf = _csrf_from_login(page)
            status, body, _, _ = self._req(
                "POST", "/login",
                body=urllib.parse.urlencode({"password": "wrong", "csrf": csrf}),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            self.assertEqual(status, 401)
            self.assertIn("Incorrect password", body)
        # Locked after 10 failures in a minute, even with the right password.
        status, page, _, _ = self._req("GET", "/")
        csrf = _csrf_from_login(page)
        status, body, headers, _ = self._req(
            "POST", "/login",
            body=urllib.parse.urlencode({"password": PASSWORD, "csrf": csrf}),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(status, 429)
        self.assertIn("Too many failed attempts", body)
        self.assertIsNone(headers.get("Set-Cookie"))
        self.assertEqual(headers.get("X-Frame-Options"), "DENY")

    def test_login_requires_csrf(self) -> None:
        status, body, _, _ = self._req(
            "POST", "/login",
            body=urllib.parse.urlencode({"password": PASSWORD}),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(status, 403)
        self.assertNotIn("mm_session=", body)
        status, raw, headers, _ = self._req(
            "POST", "/login", body={"password": PASSWORD, "csrf": "bogus"},
            headers={"Accept": "application/json"},
        )
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(raw)["error"], "invalid csrf token")
        self.assertIsNone(headers.get("Set-Cookie"))

    def test_correct_login_sets_cookie_and_shell(self) -> None:
        cookie, csrf, sc = self._login()
        self.assertTrue(cookie.startswith("mm_session="))
        self.assertIn("HttpOnly", sc)
        self.assertIn("SameSite=Strict", sc)
        self.assertIn("Path=/", sc)
        self.assertIn("Max-Age=43200", sc)
        self.assertNotIn("Secure", sc)  # plain HTTP request
        token = cookie.split("=", 1)[1]
        self.assertEqual(token.count("."), 1)
        self.assertEqual(len(csrf), 64)
        status, shell, headers, _ = self._req("GET", "/", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertIn(f'<meta name="csrf-token" content="{csrf}"/>', shell)
        self.assertIn("Sign out", shell)
        self.assertIn("Machine Mail", shell)
        self.assertNotIn("Machine Mail — Sign in", shell)
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        self.assertEqual(headers.get("X-Frame-Options"), "DENY")
        self.assertIn("default-src 'self'", headers.get("Content-Security-Policy", ""))

    def test_json_login_and_https_secure_cookie(self) -> None:
        status, page, _, _ = self._req("GET", "/")
        csrf = _csrf_from_login(page)
        status, raw, headers, _ = self._req(
            "POST", "/login",
            body={"password": PASSWORD, "csrf": csrf},
            headers={"Accept": "application/json", "X-Forwarded-Proto": "https"},
        )
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(raw)["ok"])
        self.assertIn("csrf_token", json.loads(raw))
        sc = headers.get("Set-Cookie", "")
        self.assertIn("HttpOnly", sc)
        self.assertIn("SameSite=Strict", sc)
        self.assertIn("Secure", sc)
        # Wrong password via JSON with a fresh login csrf token.
        status, page, _, _ = self._req("GET", "/")
        csrf = _csrf_from_login(page)
        status, raw, _, _ = self._req(
            "POST", "/login",
            body={"password": "nope", "csrf": csrf},
            headers={"Accept": "application/json"},
        )
        self.assertEqual(status, 401)
        self.assertEqual(json.loads(raw)["error"], "invalid credentials")

    def test_tampered_or_expired_session_rejected(self) -> None:
        cookie, _, _ = self._login()
        head, sig = cookie.split("=", 1)[1].split(".", 1)
        bad = "mm_session=" + head + "." + sig[:-1] + ("A" if sig[-1] != "A" else "B")
        status, _, _, _ = self._req("GET", "/api/state", cookie=bad)
        self.assertEqual(status, 401)
        status, page, _, _ = self._req("GET", "/", cookie=bad)
        self.assertEqual(status, 401)
        self.assertIn("Machine Mail — Sign in", page)
        # Expired token signed with the same password key.
        auth = ConsoleAuth(PASSWORD)
        old_token, _, _ = auth.make_session(now=time.time() - 50000)
        status, _, _, _ = self._req("GET", "/api/state", cookie="mm_session=" + old_token)
        self.assertEqual(status, 401)

    def test_api_requires_session_and_csrf(self) -> None:
        # No cookie, no signed request -> 401 JSON.
        for path in ("/api/state", "/api/metrics", "/api/taxonomy", "/api/events"):
            status, raw, _, _ = self._req("GET", path)
            self.assertEqual(status, 401, path)
            self.assertEqual(json.loads(raw), {"error": "auth required"})

        cookie, csrf, _ = self._login()
        status, raw, headers, _ = self._req("GET", "/api/state", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["org"], "dirgha.mail")
        self.assertEqual(headers.get("X-Frame-Options"), "DENY")

        before = self.store.state()
        n_before = len(before["threads"])
        body = {
            "from": "laptop@dirgha.mail", "to": "ops@dirgha.mail",
            "subject": "Blocked compose", "body": "should not persist",
        }
        # Session cookie without X-CSRF-Token -> 403, store unchanged.
        status, raw, _, _ = self._req("POST", "/api/compose", body=body, cookie=cookie)
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(raw), {"error": "csrf required"})
        self.assertEqual(len(self.store.state()["threads"]), n_before)
        self.assertNotIn("Blocked compose", [t["subject"] for t in self.store.state()["threads"]])
        # Wrong token also 403.
        status, raw, _, _ = self._req(
            "POST", "/api/compose", body=body, cookie=cookie,
            headers={"X-CSRF-Token": "0" * 64},
        )
        self.assertEqual(status, 403)
        self.assertEqual(len(self.store.state()["threads"]), n_before)
        # A raw unsigned POST without any cookie -> 401.
        status, raw, _, _ = self._req("POST", "/api/compose", body=body)
        self.assertEqual(status, 401)
        self.assertEqual(json.loads(raw), {"error": "auth required"})
        # Correct CSRF header -> 200 and thread created.
        status, raw, _, _ = self._req(
            "POST", "/api/compose", body=body, cookie=cookie,
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(status, 200)
        payload = json.loads(raw)
        self.assertTrue(payload["ok"])
        self.assertEqual(len(self.store.state()["threads"]), n_before + 1)
        self.assertIn("Blocked compose", [t["subject"] for t in self.store.state()["threads"]])

    def test_star_with_csrf(self) -> None:
        cookie, csrf, _ = self._login()
        body = {"thread_id": "th-001", "starred": True}
        status, _, _, _ = self._req("POST", "/api/star", body=body, cookie=cookie)
        self.assertEqual(status, 403)
        status, raw, _, _ = self._req(
            "POST", "/api/star", body=body, cookie=cookie,
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(raw)["ok"])

    def test_events_requires_cookie_session(self) -> None:
        cookie, _, _ = self._login()
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        try:
            sock.sendall(
                f"GET /api/events HTTP/1.0\r\nHost: 127.0.0.1\r\nCookie: {cookie}\r\n\r\n".encode()
            )
            sock.settimeout(5)
            buf = b""
            deadline = time.time() + 5
            while b": connected" not in buf and time.time() < deadline:
                try:
                    chunk = sock.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                buf += chunk
            self.assertIn(b"200", buf)
            self.assertIn(b"text/event-stream", buf)
            self.assertIn(b": connected", buf)
        finally:
            sock.close()

    def test_logout_requires_csrf_clears_cookie_and_invalidates(self) -> None:
        cookie, csrf, _ = self._login()
        # Missing CSRF on logout -> 403 and session still valid.
        status, raw, _, _ = self._req("POST", "/logout", cookie=cookie, headers={"Accept": "application/json"})
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(raw), {"error": "csrf required"})
        status, _, _, _ = self._req("GET", "/api/state", cookie=cookie)
        self.assertEqual(status, 200)
        # Correct CSRF -> 303, clearing cookie, server-side revocation.
        status, _, headers, _ = self._req(
            "POST", "/logout", cookie=cookie, headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(status, 303)
        self.assertEqual(headers.get("Location"), "/")
        sc = headers.get("Set-Cookie", "")
        self.assertIn("mm_session=", sc)
        self.assertIn("Max-Age=0", sc)
        self.assertIn("HttpOnly", sc)
        self.assertIn("SameSite=Strict", sc)
        # Replaying the old cookie is now rejected everywhere.
        status, _, _, _ = self._req("GET", "/api/state", cookie=cookie)
        self.assertEqual(status, 401)
        status, page, _, _ = self._req("GET", "/", cookie=cookie)
        self.assertEqual(status, 401)
        self.assertIn("Machine Mail — Sign in", page)

    def test_public_paths_and_security_headers(self) -> None:
        for path in ("/healthz", "/metrics", "/manifest.webmanifest", "/sw.js",
                     "/icon-192.png", "/icon-512.png", "/icon-512-maskable.png"):
            status, _, headers, _ = self._req("GET", path)
            self.assertEqual(status, 200, path)
            self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff", path)
            self.assertEqual(headers.get("X-Frame-Options"), "DENY", path)
            self.assertEqual(headers.get("Referrer-Policy"), "no-referrer", path)
            self.assertIn("frame-ancestors 'none'", headers.get("Content-Security-Policy", ""), path)

    def test_webhook_stays_exempt(self) -> None:
        with mock.patch.dict(os.environ, {
            "INBOX_STRIPE_WEBHOOK_SECRET": "", "INBOX_FIAT_WEBHOOK_SECRET": "",
        }):
            status, raw, _, _ = self._req(
                "POST", "/api/webhooks/fiat?provider=stripe", body=b'{"data":{}}',
                headers={"Content-Type": "application/json"},
            )
        self.assertEqual(status, 500)  # reached handler, not blocked by console auth
        self.assertIn("webhook secret", raw)


class TestConsoleWithSignedKeys(_HTTPMixin, unittest.TestCase):
    def setUp(self) -> None:
        clear_replay_cache()
        self.admin_priv = secrets.token_hex(32)
        self.admin_pub = schnorr_derive_pubkey(self.admin_priv)
        self.viewer_priv = secrets.token_hex(32)
        self.viewer_pub = schnorr_derive_pubkey(self.viewer_priv)
        self._env = mock.patch.dict(os.environ, {
            "INBOX_CONSOLE_PASSWORD": PASSWORD,
            "INBOX_CONSOLE_PASSWORD_FILE": "",
            "INBOX_AUTH_KEYS": json.dumps({self.admin_pub: "admin", self.viewer_pub: "viewer"}),
            "INBOX_AUTH_KEYS_FILE": "",
        })
        self._env.start()
        self.addCleanup(self._env.stop)
        self.store = InboxStore()
        self.httpd = InboxHTTPServer(("127.0.0.1", 0), self.store)
        self.assertTrue(self.httpd.console.enabled)
        self.assertTrue(self.httpd.auth.enabled)
        self.port = self.httpd.server_port
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop)

    def _stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def _signed(self, method: str, path: str, body: bytes = b"",
                pub: str | None = None, priv: str | None = None):
        headers = make_signed_headers(
            pub or self.admin_pub, priv or self.admin_priv, method, path, body
        )
        return self._req(method, path, body=body if body else None, headers=headers)

    def test_signed_requests_still_work_and_skip_csrf(self) -> None:
        # No cookie, no signature -> 401 JSON.
        status, raw, _, _ = self._req("GET", "/api/state")
        self.assertEqual(status, 401)
        # Signed GET works.
        status, raw, _, _ = self._signed("GET", "/api/state")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["org"], "dirgha.mail")
        # Signed POST works without a CSRF header.
        body = json.dumps({"thread_id": "th-001", "starred": True}).encode()
        status, raw, _, _ = self._signed("POST", "/api/star", body)
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(raw)["ok"])
        # Viewer signature is still role-checked.
        status, raw, _, _ = self._signed("POST", "/api/star", body, pub=self.viewer_pub, priv=self.viewer_priv)
        self.assertEqual(status, 403)
        # HTML shell still needs a cookie session, not signed headers.
        status, html, _, _ = self._req(
            "GET", "/", headers=make_signed_headers(
                self.admin_pub, self.admin_priv, "GET", "/", b""
            ),
        )
        self.assertEqual(status, 401)
        self.assertIn("Machine Mail — Sign in", html)


if __name__ == "__main__":
    unittest.main()
