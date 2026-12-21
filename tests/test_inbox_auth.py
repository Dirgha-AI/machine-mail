"""NIP-98-style signed-request auth for the Inbox HTTP API and /mcp."""
from __future__ import annotations

import json
import os
import secrets
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

from inbox.auth import (
    AuthError,
    AuthPolicy,
    clear_replay_cache,
    load_keys_from_env,
    make_signed_headers,
    verify_signed_request,
)
from inbox.server import InboxHTTPServer
from inbox.store import InboxStore
from postboxd.crypto_hal import schnorr_derive_pubkey


def _new_key() -> tuple[str, str]:
    priv = secrets.token_hex(32)
    return schnorr_derive_pubkey(priv), priv


class TestVerifySignedRequest(unittest.TestCase):
    def setUp(self) -> None:
        clear_replay_cache()
        self.pub, self.priv = _new_key()

    def test_valid_get_returns_pubkey(self) -> None:
        headers = make_signed_headers(self.pub, self.priv, "GET", "/api/state")
        signer = verify_signed_request(headers["Authorization"], "GET", "/api/state", b"")
        self.assertEqual(signer, self.pub)

    def test_full_url_u_tag_compares_path_and_query(self) -> None:
        headers = make_signed_headers(
            self.pub, self.priv, "GET", "https://inbox.example/api/search?q=hi"
        )
        signer = verify_signed_request(headers["Authorization"], "GET", "/api/search?q=hi", b"")
        self.assertEqual(signer, self.pub)
        # Wrong query must fail.
        clear_replay_cache()
        with self.assertRaises(AuthError):
            verify_signed_request(headers["Authorization"], "GET", "/api/search?q=bye", b"")

    def test_unsigned_rejected(self) -> None:
        with self.assertRaises(AuthError):
            verify_signed_request("", "GET", "/api/state", b"")
        with self.assertRaises(AuthError):
            verify_signed_request("Bearer abc", "GET", "/api/state", b"")

    def test_wrong_method_tag_rejected(self) -> None:
        headers = make_signed_headers(self.pub, self.priv, "POST", "/api/state")
        with self.assertRaises(AuthError):
            verify_signed_request(headers["Authorization"], "GET", "/api/state", b"")

    def test_payload_hash_mismatch_rejected(self) -> None:
        body = json.dumps({"thread_id": "th-001", "starred": True}).encode()
        headers = make_signed_headers(self.pub, self.priv, "POST", "/api/star", body)
        # Tampered body.
        tampered = json.dumps({"thread_id": "th-001", "starred": False}).encode()
        with self.assertRaises(AuthError):
            verify_signed_request(headers["Authorization"], "POST", "/api/star", tampered)
        # Non-empty body without a payload tag.
        headers2 = make_signed_headers(self.pub, self.priv, "POST", "/api/star", b"")
        with self.assertRaises(AuthError):
            verify_signed_request(headers2["Authorization"], "POST", "/api/star", body)
        # Correct body verifies.
        self.assertEqual(
            verify_signed_request(headers["Authorization"], "POST", "/api/star", body), self.pub
        )

    def test_stale_created_at_rejected(self) -> None:
        headers = make_signed_headers(
            self.pub, self.priv, "GET", "/api/state", created_at=int(time.time()) - 1000
        )
        with self.assertRaises(AuthError):
            verify_signed_request(headers["Authorization"], "GET", "/api/state", b"")

    def test_future_created_at_rejected(self) -> None:
        headers = make_signed_headers(
            self.pub, self.priv, "GET", "/api/state", created_at=int(time.time()) + 1000
        )
        with self.assertRaises(AuthError):
            verify_signed_request(headers["Authorization"], "GET", "/api/state", b"")

    def test_replay_rejected(self) -> None:
        headers = make_signed_headers(self.pub, self.priv, "GET", "/api/state")
        self.assertEqual(
            verify_signed_request(headers["Authorization"], "GET", "/api/state", b""), self.pub
        )
        with self.assertRaises(AuthError):
            verify_signed_request(headers["Authorization"], "GET", "/api/state", b"")

    def test_tampered_signature_rejected(self) -> None:
        headers = make_signed_headers(self.pub, self.priv, "GET", "/api/state")
        token = headers["Authorization"].split(None, 1)[1]
        import base64

        ev = json.loads(base64.b64decode(token).decode("utf-8"))
        ev["sig"] = ("0" if ev["sig"][0] != "0" else "1") + ev["sig"][1:]
        bad = base64.b64encode(json.dumps(ev).encode()).decode()
        with self.assertRaises(AuthError):
            verify_signed_request("Nostr " + bad, "GET", "/api/state", b"")

    def test_priv_pub_mismatch_in_helper(self) -> None:
        other_pub, _ = _new_key()
        with self.assertRaises(ValueError):
            make_signed_headers(other_pub, self.priv, "GET", "/api/state")


class TestKeyStoreAndPolicy(unittest.TestCase):
    def setUp(self) -> None:
        self.admin_pub, _ = _new_key()
        self.approver_pub, _ = _new_key()
        self.viewer_pub, _ = _new_key()

    def test_load_keys_from_env_inline_and_file(self) -> None:
        mapping = {self.admin_pub: "admin", self.approver_pub: "approver", self.viewer_pub: "viewer"}
        with mock.patch.dict(os.environ, {"INBOX_AUTH_KEYS": json.dumps(mapping), "INBOX_AUTH_KEYS_FILE": ""}):
            self.assertEqual(load_keys_from_env(), mapping)
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "keys.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(mapping, f)
            with mock.patch.dict(os.environ, {"INBOX_AUTH_KEYS": "", "INBOX_AUTH_KEYS_FILE": path}):
                self.assertEqual(load_keys_from_env(), mapping)
        with mock.patch.dict(os.environ, {"INBOX_AUTH_KEYS": "", "INBOX_AUTH_KEYS_FILE": ""}):
            self.assertEqual(load_keys_from_env(), {})
        with mock.patch.dict(os.environ, {"INBOX_AUTH_KEYS": json.dumps({self.admin_pub: "superuser"})}):
            with self.assertRaises(ValueError):
                load_keys_from_env()

    def test_policy_matrix(self) -> None:
        policy = AuthPolicy(
            {self.admin_pub: "admin", self.approver_pub: "approver", self.viewer_pub: "viewer"}
        )
        self.assertTrue(policy.enabled)
        self.assertFalse(AuthPolicy({}).enabled)
        self.assertEqual(policy.role_for(self.admin_pub.upper()), "admin")
        self.assertIsNone(policy.role_for("ab" * 32))

        # viewer: GET only (plus read-only POST /jmap)
        self.assertTrue(policy.can("viewer", "GET", "/api/state"))
        self.assertTrue(policy.can("viewer", "POST", "/jmap"))
        self.assertFalse(policy.can("viewer", "POST", "/api/star"))
        self.assertFalse(policy.can("viewer", "POST", "/api/withdraw"))
        self.assertFalse(policy.can("viewer", "POST", "/mcp"))
        # approver: operational and paid-action POSTs allowed
        self.assertTrue(policy.can("approver", "GET", "/api/state"))
        self.assertTrue(policy.can("approver", "POST", "/api/star"))
        self.assertTrue(policy.can("approver", "POST", "/api/action"))
        self.assertTrue(policy.can("approver", "POST", "/api/verification/decide"))
        self.assertTrue(policy.can("approver", "POST", "/mcp"))
        for p in (
            "/api/swarm", "/api/assign", "/api/label", "/api/trash", "/api/archive",
            "/api/bulk", "/api/price", "/api/bid", "/api/auction/close", "/api/withdraw",
        ):
            self.assertTrue(policy.can("approver", "POST", p), p)
        # approver: compose/attach/admin config and unknown mutations denied
        for p in (
            "/api/compose", "/api/attach", "/api/avatar/budget", "/api/avatar/spend",
            "/api/reset", "/api/import", "/api/unknown-mutation",
        ):
            self.assertFalse(policy.can("approver", "POST", p), p)
        # admin: everything
        for p in (
            "/api/state", "/api/withdraw", "/api/price", "/api/avatar/budget",
            "/api/reset", "/api/compose", "/api/attach", "/api/import",
        ):
            self.assertTrue(policy.can("admin", "GET", p))
            self.assertTrue(policy.can("admin", "POST", p))
        self.assertFalse(policy.can(None, "GET", "/api/state"))


class _HTTPBase(unittest.TestCase):
    def setUp(self) -> None:
        clear_replay_cache()
        self.store = InboxStore()
        self.store.paid.rails["ledger"].balances["laptop@dirgha.mail"] = 1000
        self.admin_pub, self.admin_priv = _new_key()
        self.approver_pub, self.approver_priv = _new_key()
        self.viewer_pub, self.viewer_priv = _new_key()
        keys = {
            self.admin_pub: "admin",
            self.approver_pub: "approver",
            self.viewer_pub: "viewer",
        }
        self.httpd = InboxHTTPServer(("127.0.0.1", 0), self.store, auth=AuthPolicy(keys))
        self.port = self.httpd.server_port
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def _url(self, path: str) -> str:
        return f"http://127.0.0.1:{self.port}{path}"

    def _request(
        self, method: str, path: str, body: bytes | None = None, headers: dict[str, str] | None = None
    ) -> tuple[int, str]:
        req = urllib.request.Request(
            self._url(path), data=body, headers=headers or {}, method=method
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, r.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8")

    def _signed(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        *,
        priv: str | None = None,
        pub: str | None = None,
        sign_method: str | None = None,
        sign_path: str | None = None,
        created_at: int | None = None,
    ) -> tuple[int, str]:
        body = body or b""
        headers = make_signed_headers(
            pub if pub is not None else self.viewer_pub,
            priv if priv is not None else self.viewer_priv,
            sign_method or method,
            sign_path or path,
            body,
            created_at=created_at,
        )
        return self._request(method, path, body=body if method == "POST" else None, headers=headers)


class TestHTTPAuth(_HTTPBase):
    def test_viewer_get_state_200_and_unsigned_401(self) -> None:
        code, _ = self._signed("GET", "/api/state")
        self.assertEqual(code, 200)
        code, raw = self._request("GET", "/api/state")
        self.assertEqual(code, 401)
        self.assertEqual(json.loads(raw), {"error": "auth required"})

    def test_unknown_key_401(self) -> None:
        pub, priv = _new_key()
        code, raw = self._signed("GET", "/api/state", pub=pub, priv=priv)
        self.assertEqual(code, 401)
        self.assertEqual(json.loads(raw), {"error": "auth required"})

    def test_wrong_method_tag_401(self) -> None:
        code, _ = self._signed("GET", "/api/state", sign_method="POST")
        self.assertEqual(code, 401)

    def test_wrong_path_tag_401(self) -> None:
        code, _ = self._signed("GET", "/api/state", sign_path="/api/metrics")
        self.assertEqual(code, 401)

    def test_tampered_body_401(self) -> None:
        body = json.dumps({"thread_id": "th-001", "starred": True}).encode()
        headers = make_signed_headers(self.approver_pub, self.approver_priv, "POST", "/api/star", body)
        tampered = json.dumps({"thread_id": "th-001", "starred": False}).encode()
        code, raw = self._request("POST", "/api/star", body=tampered, headers=headers)
        self.assertEqual(code, 401)
        self.assertEqual(json.loads(raw), {"error": "auth required"})

    def test_stale_created_at_401(self) -> None:
        code, _ = self._signed(
            "GET", "/api/state", created_at=int(time.time()) - 1000
        )
        self.assertEqual(code, 401)

    def test_replay_401(self) -> None:
        body = json.dumps({"thread_id": "th-001", "starred": True}).encode()
        headers = make_signed_headers(self.approver_pub, self.approver_priv, "POST", "/api/star", body)
        code, _ = self._request("POST", "/api/star", body=body, headers=headers)
        self.assertEqual(code, 200)
        code, raw = self._request("POST", "/api/star", body=body, headers=headers)
        self.assertEqual(code, 401)
        self.assertEqual(json.loads(raw), {"error": "auth required"})

    def test_viewer_post_star_403(self) -> None:
        body = json.dumps({"thread_id": "th-001", "starred": True}).encode()
        code, raw = self._signed("POST", "/api/star", body)
        self.assertEqual(code, 403)
        self.assertEqual(
            json.loads(raw), {"error": "forbidden", "required": "approver", "role": "viewer"}
        )

    def test_approver_post_star_200(self) -> None:
        body = json.dumps({"thread_id": "th-001", "starred": True}).encode()
        code, raw = self._signed(
            "POST", "/api/star", body, pub=self.approver_pub, priv=self.approver_priv
        )
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(raw)["ok"])

    def test_approver_post_withdraw_200(self) -> None:
        body = json.dumps({"recipient": "laptop@dirgha.mail", "amount_sats": 10}).encode()
        code, raw = self._signed(
            "POST", "/api/withdraw", body, pub=self.approver_pub, priv=self.approver_priv
        )
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw)["amount_sats"], 10)

    def test_approver_post_compose_403(self) -> None:
        body = json.dumps({
            "from": "laptop@dirgha.mail", "to": "ops@dirgha.mail",
            "subject": "denied", "body": "approver cannot compose",
        }).encode()
        code, raw = self._signed(
            "POST", "/api/compose", body, pub=self.approver_pub, priv=self.approver_priv
        )
        self.assertEqual(code, 403)
        self.assertEqual(
            json.loads(raw), {"error": "forbidden", "required": "admin", "role": "approver"}
        )

    def test_admin_post_withdraw_200(self) -> None:
        body = json.dumps({"recipient": "laptop@dirgha.mail", "amount_sats": 10}).encode()
        code, raw = self._signed(
            "POST", "/api/withdraw", body, pub=self.admin_pub, priv=self.admin_priv
        )
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw)["amount_sats"], 10)

    def test_admin_post_price_and_reset_200(self) -> None:
        body = json.dumps({"recipient": "laptop@dirgha.mail", "base_price_sats": 50}).encode()
        code, _ = self._signed("POST", "/api/price", body, pub=self.admin_pub, priv=self.admin_priv)
        self.assertEqual(code, 200)
        code, _ = self._signed("POST", "/api/reset", b"{}", pub=self.admin_pub, priv=self.admin_priv)
        self.assertEqual(code, 200)

    def test_healthz_and_ui_open(self) -> None:
        code, raw = self._request("GET", "/healthz")
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(raw)["ok"])
        code, html = self._request("GET", "/")
        self.assertEqual(code, 200)
        self.assertIn("Inbox", html)

    def test_webhook_route_exempt_from_signed_auth(self) -> None:
        # Provider webhooks carry their own HMAC signature, not a NIP-98 event.
        with mock.patch.dict(os.environ, {"INBOX_STRIPE_WEBHOOK_SECRET": "", "INBOX_FIAT_WEBHOOK_SECRET": ""}):
            code, raw = self._request(
                "POST", "/api/webhooks/fiat?provider=stripe", body=b'{"data":{}}',
                headers={"Content-Type": "application/json"},
            )
        self.assertEqual(code, 500)  # reached the handler, not rejected as 401 auth required
        self.assertIn("webhook secret", raw)

    def test_mcp_post_requires_auth(self) -> None:
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}).encode()
        code, raw = self._request(
            "POST", "/mcp", body=body, headers={"Content-Type": "application/json"}
        )
        self.assertEqual(code, 401)
        self.assertEqual(json.loads(raw), {"error": "auth required"})
        # viewer cannot POST /mcp
        code, _ = self._signed("POST", "/mcp", body)
        self.assertEqual(code, 403)
        # admin can
        code, raw = self._signed("POST", "/mcp", body, pub=self.admin_pub, priv=self.admin_priv)
        self.assertEqual(code, 200)
        self.assertIn("result", json.loads(raw))


class TestNoKeysConfigured(unittest.TestCase):
    def test_env_keys_absent_auth_disabled(self) -> None:
        store = InboxStore()
        with mock.patch.dict(os.environ, {"INBOX_AUTH_KEYS": "", "INBOX_AUTH_KEYS_FILE": ""}):
            httpd = InboxHTTPServer(("127.0.0.1", 0), store)
        self.assertFalse(httpd.auth.enabled)
        port = httpd.server_port
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            base = f"http://127.0.0.1:{port}"
            with urllib.request.urlopen(base + "/api/state", timeout=5) as r:
                self.assertEqual(r.status, 200)
                self.assertEqual(json.loads(r.read().decode())["org"], "dirgha.mail")
            body = json.dumps({"thread_id": "th-001", "starred": True}).encode()
            req = urllib.request.Request(
                base + "/api/star", data=body,
                headers={"Content-Type": "application/json"}, method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as r:
                self.assertEqual(r.status, 200)
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_env_keys_present_enables_auth_automatically(self) -> None:
        store = InboxStore()
        pub, _ = _new_key()
        with mock.patch.dict(os.environ, {"INBOX_AUTH_KEYS": json.dumps({pub: "viewer"})}):
            httpd = InboxHTTPServer(("127.0.0.1", 0), store)
        self.assertTrue(httpd.auth.enabled)
        port = httpd.server_port
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/api/state", timeout=5)
                self.fail("expected 401")
            except urllib.error.HTTPError as e:
                self.assertEqual(e.code, 401)
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
