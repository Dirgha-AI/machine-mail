"""Per-route RBAC roles (viewer/approver/admin) and reverse-proxy header auth.

Covers:
  * required_role_for / role_satisfies policy unit tests
  * signed-request keys with viewer, approver and admin roles
  * console session roles via INBOX_CONSOLE_ROLE (interactive login + CSRF)
  * reverse-proxy / OIDC-style header auth (INBOX_PROXY_AUTH + INBOX_TRUST_PROXY)
  * auth-disabled behaviour staying open and unchanged
"""
from __future__ import annotations

import http.client
import json
import os
import re
import secrets
import threading
import unittest
from unittest import mock

from inbox.auth import (
    AuthPolicy,
    ConsoleAuth,
    ProxyAuth,
    clear_replay_cache,
    make_signed_headers,
    required_role_for,
    role_satisfies,
)
from inbox.server import InboxHTTPServer
from inbox.store import InboxStore
from postboxd.crypto_hal import schnorr_derive_pubkey

PASSWORD = "correct-horse-roles-pw"

# Explicit defaults so host environment variables cannot leak into these tests.
BASE_ENV = {
    "INBOX_CONSOLE_PASSWORD": "",
    "INBOX_CONSOLE_PASSWORD_FILE": "",
    "INBOX_CONSOLE_TTL_HOURS": "12",
    "INBOX_CONSOLE_ROLE": "",
    "INBOX_AUTH_KEYS": "",
    "INBOX_AUTH_KEYS_FILE": "",
    "INBOX_PROXY_AUTH": "",
    "INBOX_TRUST_PROXY": "",
    "INBOX_PROXY_USER_HEADER": "",
    "INBOX_PROXY_ROLE_HEADER": "",
    "INBOX_PROXY_ADMIN_ROLES": "",
    "INBOX_PROXY_DEFAULT_ROLE": "",
    "INBOX_RATE_LIMIT_PER_MIN": "0",
    "INBOX_RATE_LIMIT_BURST": "",
    "INBOX_RATE_WINDOW_S": "60",
    "INBOX_COMPOSE_PER_MIN": "",
    "INBOX_ATTACH_PER_MIN": "",
    "INBOX_MAX_THREADS": "",
    "INBOX_MAX_STORAGE_MB": "",
    "INBOX_SECURITY_HEADERS": "",
    "INBOX_HSTS": "",
}


def _new_key() -> tuple[str, str]:
    priv = secrets.token_hex(32)
    return schnorr_derive_pubkey(priv), priv


STAR = {"thread_id": "th-001", "starred": True}
COMPOSE = {
    "from": "laptop@dirgha.mail",
    "to": "ops@dirgha.mail",
    "subject": "RBAC compose",
    "body": "hello",
}


class _ServerCase(unittest.TestCase):
    def start_server(self, extra_env: dict[str, str] | None = None) -> None:
        env = dict(BASE_ENV)
        env.update(extra_env or {})
        patcher = mock.patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)
        clear_replay_cache()
        self.store = InboxStore()
        self.store.paid.rails["ledger"].balances["laptop@dirgha.mail"] = 1000
        self.httpd = InboxHTTPServer(("127.0.0.1", 0), self.store)
        self.port = self.httpd.server_port
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.addCleanup(self._stop)

    def _stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def req(
        self,
        method: str,
        path: str,
        body: bytes | str | dict | list | None = None,
        headers: dict[str, str] | None = None,
        cookie: str | None = None,
    ) -> tuple[int, str, http.client.HTTPMessage]:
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
            return resp.status, data.decode("utf-8", "replace"), resp.headers
        finally:
            conn.close()

    def login(self, password: str = PASSWORD) -> tuple[str, str]:
        """Log in via the JSON path; return (cookie_header, csrf_token)."""
        status, page, _ = self.req("GET", "/")
        self.assertEqual(status, 401)
        match = re.search(r'name="csrf" value="([^"]+)"', page)
        self.assertIsNotNone(match, "login page has no csrf field")
        assert match is not None
        status, raw, headers = self.req(
            "POST",
            "/login",
            body={"password": password, "csrf": match.group(1)},
            headers={"Accept": "application/json"},
        )
        self.assertEqual(status, 200, raw)
        payload = json.loads(raw)
        self.assertTrue(payload["ok"])
        set_cookie = headers.get("Set-Cookie", "")
        self.assertIn("mm_session=", set_cookie)
        return set_cookie.split(";", 1)[0], payload["csrf_token"]


class TestRolePolicyUnit(unittest.TestCase):
    def test_required_role_for_matrix(self) -> None:
        for path in ("/api/state", "/api/usage", "/api/search?q=x", "/metrics", "/api/thread/th-001"):
            self.assertEqual(required_role_for("GET", path), "viewer", path)
            self.assertEqual(required_role_for("get", path), "viewer", path)
        # Read-only POST
        self.assertEqual(required_role_for("POST", "/jmap"), "viewer")
        # Approver: operational + paid actions
        for path in (
            "/mcp",
            "/api/action",
            "/api/verification/decide",
            "/api/swarm",
            "/api/assign",
            "/api/star",
            "/api/label",
            "/api/trash",
            "/api/archive",
            "/api/bulk",
            "/api/price",
            "/api/bid",
            "/api/auction/close",
            "/api/withdraw",
        ):
            self.assertEqual(required_role_for("POST", path), "approver", path)
        self.assertEqual(required_role_for("POST", "/api/star?x=1"), "approver")
        # Admin: compose, attach, admin config, unknown mutations, other verbs
        for path in (
            "/api/compose",
            "/api/attach",
            "/api/reset",
            "/api/avatar/budget",
            "/api/avatar/spend",
            "/api/import",
            "/api/x402/settle",
            "/api/verification/observe",
            "/api/unknown-mutation",
        ):
            self.assertEqual(required_role_for("POST", path), "admin", path)
        self.assertEqual(required_role_for("DELETE", "/api/star"), "admin")
        self.assertEqual(required_role_for("PUT", "/api/state"), "admin")
        self.assertEqual(required_role_for("PATCH", "/api/star"), "admin")

    def test_role_satisfies_order(self) -> None:
        self.assertTrue(role_satisfies("viewer", "viewer"))
        self.assertFalse(role_satisfies("viewer", "approver"))
        self.assertFalse(role_satisfies("viewer", "admin"))
        self.assertTrue(role_satisfies("approver", "viewer"))
        self.assertTrue(role_satisfies("approver", "approver"))
        self.assertFalse(role_satisfies("approver", "admin"))
        for required in ("viewer", "approver", "admin"):
            self.assertTrue(role_satisfies("admin", required))
        self.assertFalse(role_satisfies(None, "viewer"))
        self.assertFalse(role_satisfies("superuser", "viewer"))
        self.assertFalse(role_satisfies("viewer", "nonsense"))

    def test_auth_policy_can_uses_required_role(self) -> None:
        pub, _ = _new_key()
        policy = AuthPolicy({pub: "viewer"})
        self.assertTrue(policy.can("viewer", "GET", "/api/state"))
        self.assertTrue(policy.can("viewer", "POST", "/jmap"))
        self.assertFalse(policy.can("viewer", "POST", "/api/star"))
        self.assertFalse(policy.can("viewer", "POST", "/mcp"))
        self.assertTrue(policy.can("approver", "POST", "/api/action"))
        self.assertTrue(policy.can("approver", "POST", "/api/withdraw"))
        self.assertFalse(policy.can("approver", "POST", "/api/compose"))
        self.assertTrue(policy.can("admin", "POST", "/api/compose"))
        self.assertFalse(policy.can("bogus", "GET", "/api/state"))


class TestProxyAuthUnit(unittest.TestCase):
    def test_from_env_trust_rule(self) -> None:
        with mock.patch.dict(os.environ, {
            "INBOX_PROXY_AUTH": "", "INBOX_TRUST_PROXY": "",
            "INBOX_PROXY_USER_HEADER": "", "INBOX_PROXY_ROLE_HEADER": "",
            "INBOX_PROXY_ADMIN_ROLES": "", "INBOX_PROXY_DEFAULT_ROLE": "",
        }):
            proxy = ProxyAuth.from_env()
            self.assertFalse(proxy.configured)
            self.assertFalse(proxy.enabled)
            self.assertEqual(proxy.warning, "")
        with mock.patch.dict(os.environ, {
            "INBOX_PROXY_AUTH": "1", "INBOX_TRUST_PROXY": "",
        }):
            proxy = ProxyAuth.from_env()
            self.assertTrue(proxy.configured)
            self.assertFalse(proxy.enabled)  # trust proxy missing -> headers ignored
            self.assertIn("INBOX_TRUST_PROXY", proxy.warning)
            self.assertIsNone(proxy.identity_from_headers({"X-Forwarded-User": "alice"}))
        with mock.patch.dict(os.environ, {
            "INBOX_PROXY_AUTH": "1", "INBOX_TRUST_PROXY": "1",
        }):
            proxy = ProxyAuth.from_env()
            self.assertTrue(proxy.enabled)
            self.assertEqual(proxy.warning, "")

    def test_role_header_mapping(self) -> None:
        proxy = ProxyAuth(enabled=True, trust_proxy=True)
        self.assertEqual(proxy.role_from_header("admin"), "admin")
        self.assertEqual(proxy.role_from_header("APPROVER"), "approver")
        self.assertEqual(proxy.role_from_header("Viewer"), "viewer")
        self.assertEqual(proxy.role_from_header("admins"), "admin")
        self.assertEqual(proxy.role_from_header("viewer,admins"), "admin")
        self.assertEqual(proxy.role_from_header("viewer,approver"), "approver")
        # Missing or unrecognized -> default role (approver)
        self.assertEqual(proxy.role_from_header(""), "approver")
        self.assertEqual(proxy.role_from_header(None), "approver")
        self.assertEqual(proxy.role_from_header("some-other-group"), "approver")
        # Explicit default role
        viewer_default = ProxyAuth(enabled=True, trust_proxy=True, default_role="viewer")
        self.assertEqual(viewer_default.role_from_header(""), "viewer")
        # Invalid default role falls back to least privilege
        self.assertEqual(ProxyAuth(enabled=True, trust_proxy=True, default_role="root").default_role, "viewer")
        # Custom admin group mapping
        staff = ProxyAuth(enabled=True, trust_proxy=True, admin_roles="staff-admins,ops")
        self.assertEqual(staff.role_from_header("staff-admins"), "admin")
        self.assertEqual(staff.role_from_header("ops"), "admin")

    def test_identity_from_headers(self) -> None:
        proxy = ProxyAuth(enabled=True, trust_proxy=True)
        self.assertEqual(
            proxy.identity_from_headers({
                "x-forwarded-user": "alice@example.com",
                "x-forwarded-role": "approver",
            }),
            ("alice@example.com", "approver"),
        )
        self.assertEqual(
            proxy.identity_from_headers({"X-Forwarded-User": "bob"}),
            ("bob", "approver"),
        )
        self.assertIsNone(proxy.identity_from_headers({"X-Forwarded-Role": "admin"}))
        self.assertIsNone(proxy.identity_from_headers({}))
        disabled = ProxyAuth(enabled=True, trust_proxy=False)
        self.assertIsNone(
            disabled.identity_from_headers({
                "X-Forwarded-User": "alice", "X-Forwarded-Role": "admin",
            })
        )


class TestConsoleRoleUnit(unittest.TestCase):
    def test_session_carries_configured_role(self) -> None:
        for role in ("viewer", "approver", "admin"):
            auth = ConsoleAuth("pw", role=role)
            self.assertEqual(auth.role, role)
            token, csrf, _ = auth.make_session(now=1000.0)
            payload = auth.verify_session(token, now=1001.0)
            self.assertIsNotNone(payload)
            assert payload is not None
            self.assertEqual(payload["role"], role)
            self.assertTrue(auth.verify_csrf(payload, csrf))
        with self.assertRaises(ValueError):
            ConsoleAuth("pw", role="superuser")

    def test_session_role_must_match_process_role(self) -> None:
        admin_auth = ConsoleAuth("pw", role="admin")
        viewer_auth = ConsoleAuth("pw", role="viewer")
        token, _, _ = admin_auth.make_session(now=1000.0)
        self.assertIsNotNone(admin_auth.verify_session(token, now=1001.0))
        # Same password, different configured role -> old admin cookie rejected.
        self.assertIsNone(viewer_auth.verify_session(token, now=1001.0))

    def test_from_env_console_role(self) -> None:
        base = {"INBOX_CONSOLE_PASSWORD": "pw", "INBOX_CONSOLE_PASSWORD_FILE": "", "INBOX_CONSOLE_TTL_HOURS": "12"}
        with mock.patch.dict(os.environ, {**base, "INBOX_CONSOLE_ROLE": ""}):
            self.assertEqual(ConsoleAuth.from_env().role, "admin")
        with mock.patch.dict(os.environ, {**base, "INBOX_CONSOLE_ROLE": "approver"}):
            self.assertEqual(ConsoleAuth.from_env().role, "approver")
        with mock.patch.dict(os.environ, {**base, "INBOX_CONSOLE_ROLE": "VIEWER"}):
            self.assertEqual(ConsoleAuth.from_env().role, "viewer")
        with mock.patch.dict(os.environ, {**base, "INBOX_CONSOLE_ROLE": "superuser"}):
            self.assertEqual(ConsoleAuth.from_env().role, "viewer")


class TestSignedRoleEnforcement(_ServerCase):
    def setUp(self) -> None:
        self.admin_pub, self.admin_priv = _new_key()
        self.approver_pub, self.approver_priv = _new_key()
        self.viewer_pub, self.viewer_priv = _new_key()
        self.start_server({
            "INBOX_AUTH_KEYS": json.dumps({
                self.admin_pub: "admin",
                self.approver_pub: "approver",
                self.viewer_pub: "viewer",
            }),
        })

    def signed(
        self,
        method: str,
        path: str,
        body: bytes = b"",
        *,
        role: str = "viewer",
    ) -> tuple[int, str, http.client.HTTPMessage]:
        keys = {
            "viewer": (self.viewer_pub, self.viewer_priv),
            "approver": (self.approver_pub, self.approver_priv),
            "admin": (self.admin_pub, self.admin_priv),
        }
        pub, priv = keys[role]
        headers = make_signed_headers(pub, priv, method, path, body)
        return self.req(method, path, body=body if body else None, headers=headers)

    def test_viewer_get_allowed_and_read_only(self) -> None:
        code, raw, _ = self.signed("GET", "/api/state")
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw)["org"], "dirgha.mail")
        code, raw, _ = self.signed("GET", "/api/usage")
        self.assertEqual(code, 200)
        self.assertIn("threads", json.loads(raw))
        code, raw, _ = self.signed("GET", "/api/search?q=zfs")
        self.assertEqual(code, 200)

    def test_viewer_post_compose_star_withdraw_reset_denied(self) -> None:
        code, raw, _ = self.signed("POST", "/api/compose", json.dumps(COMPOSE).encode())
        self.assertEqual(code, 403)
        self.assertEqual(
            json.loads(raw), {"error": "forbidden", "required": "admin", "role": "viewer"}
        )
        code, raw, _ = self.signed("POST", "/api/star", json.dumps(STAR).encode())
        self.assertEqual(code, 403)
        self.assertEqual(
            json.loads(raw), {"error": "forbidden", "required": "approver", "role": "viewer"}
        )
        for path, body in (
            ("/api/withdraw", {"recipient": "laptop@dirgha.mail", "amount_sats": 10}),
            ("/api/reset", {}),
            ("/api/avatar/budget", {"avatar_id": "a1", "budget_sats": 10}),
        ):
            code, raw, _ = self.signed("POST", path, json.dumps(body).encode())
            self.assertEqual(code, 403, path)
            expected = "admin" if path in ("/api/reset", "/api/avatar/budget") else "approver"
            self.assertEqual(
                json.loads(raw), {"error": "forbidden", "required": expected, "role": "viewer"}
            )
        self.assertFalse(self.store.thread("th-001").get("starred"))
        n_before = len(self.store.state()["threads"])
        self.assertEqual(n_before, 6)  # nothing was composed

    def test_viewer_post_jmap_allowed_but_mcp_denied(self) -> None:
        jmap_body = json.dumps({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
            "methodCalls": [["Identity/get", {}, "c1"]],
        }).encode()
        code, raw, _ = self.signed("POST", "/jmap", jmap_body)
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw)["methodResponses"][0][0], "Identity/get")

        mcp_body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}).encode()
        code, raw, _ = self.signed("POST", "/mcp", mcp_body)
        self.assertEqual(code, 403)
        self.assertEqual(
            json.loads(raw), {"error": "forbidden", "required": "approver", "role": "viewer"}
        )

    def test_approver_allowed_actions_and_denied_admin_routes(self) -> None:
        code, raw, _ = self.signed("POST", "/api/star", json.dumps(STAR).encode(), role="approver")
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(raw)["ok"])

        code, raw, _ = self.signed(
            "POST", "/api/action",
            json.dumps({"thread_id": "th-002", "action": "approve"}).encode(),
            role="approver",
        )
        self.assertEqual(code, 200, raw)

        code, raw, _ = self.signed(
            "POST", "/api/withdraw",
            json.dumps({"recipient": "laptop@dirgha.mail", "amount_sats": 10}).encode(),
            role="approver",
        )
        self.assertEqual(code, 200, raw)
        self.assertEqual(json.loads(raw)["amount_sats"], 10)

        code, raw, _ = self.signed(
            "POST", "/api/price",
            json.dumps({"recipient": "laptop@dirgha.mail", "base_price_sats": 50}).encode(),
            role="approver",
        )
        self.assertEqual(code, 200, raw)

        code, raw, _ = self.signed(
            "POST", "/api/label",
            json.dumps({"thread_id": "th-001", "label": "priority"}).encode(),
            role="approver",
        )
        self.assertEqual(code, 200, raw)

        # compose / attach / reset / avatar config require admin
        code, raw, _ = self.signed("POST", "/api/compose", json.dumps(COMPOSE).encode(), role="approver")
        self.assertEqual(code, 403)
        self.assertEqual(
            json.loads(raw), {"error": "forbidden", "required": "admin", "role": "approver"}
        )
        for path, body in (
            ("/api/attach", {"filename": "a.txt", "mime": "text/plain", "data_b64": "aGk="}),
            ("/api/reset", {}),
            ("/api/avatar/budget", {"avatar_id": "a1", "budget_sats": 10}),
        ):
            code, raw, _ = self.signed("POST", path, json.dumps(body).encode(), role="approver")
            self.assertEqual(code, 403, path)
            self.assertEqual(
                json.loads(raw), {"error": "forbidden", "required": "admin", "role": "approver"}
            )

    def test_approver_can_post_mcp(self) -> None:
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}).encode()
        code, raw, _ = self.signed("POST", "/mcp", body, role="approver")
        self.assertEqual(code, 200, raw)
        self.assertIn("result", json.loads(raw))

    def test_admin_all_allowed(self) -> None:
        code, raw, _ = self.signed("GET", "/api/state", role="admin")
        self.assertEqual(code, 200)
        n_before = len(self.store.state()["threads"])
        code, raw, _ = self.signed("POST", "/api/compose", json.dumps(COMPOSE).encode(), role="admin")
        self.assertEqual(code, 200, raw)
        self.assertTrue(json.loads(raw)["ok"])
        self.assertEqual(len(self.store.state()["threads"]), n_before + 1)
        code, raw, _ = self.signed(
            "POST", "/api/attach",
            json.dumps({"filename": "a.txt", "mime": "text/plain", "data_b64": "aGk="}).encode(),
            role="admin",
        )
        self.assertEqual(code, 200, raw)
        code, raw, _ = self.signed("POST", "/api/star", json.dumps(STAR).encode(), role="admin")
        self.assertEqual(code, 200, raw)
        code, raw, _ = self.signed(
            "POST", "/api/withdraw",
            json.dumps({"recipient": "laptop@dirgha.mail", "amount_sats": 5}).encode(),
            role="admin",
        )
        self.assertEqual(code, 200, raw)
        code, raw, _ = self.signed(
            "POST", "/api/price",
            json.dumps({"recipient": "laptop@dirgha.mail", "base_price_sats": 50}).encode(),
            role="admin",
        )
        self.assertEqual(code, 200, raw)
        code, raw, _ = self.signed("POST", "/api/reset", b"{}", role="admin")
        self.assertEqual(code, 200, raw)


class TestConsoleSessionRoles(_ServerCase):
    def test_default_console_role_is_admin(self) -> None:
        self.start_server({"INBOX_CONSOLE_PASSWORD": PASSWORD})
        self.assertEqual(self.httpd.console.role, "admin")
        cookie, csrf = self.login()
        code, raw, _ = self.req("GET", "/api/state", cookie=cookie)
        self.assertEqual(code, 200)
        code, raw, _ = self.req(
            "POST", "/api/compose", body=COMPOSE, cookie=cookie,
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(code, 200, raw)
        self.assertTrue(json.loads(raw)["ok"])

    def test_console_viewer_denied_mutations_allowed_reads(self) -> None:
        self.start_server({"INBOX_CONSOLE_PASSWORD": PASSWORD, "INBOX_CONSOLE_ROLE": "viewer"})
        self.assertEqual(self.httpd.console.role, "viewer")
        cookie, csrf = self.login()
        code, raw, _ = self.req("GET", "/api/state", cookie=cookie)
        self.assertEqual(code, 200)
        code, raw, _ = self.req("GET", "/api/usage", cookie=cookie)
        self.assertEqual(code, 200)

        # Role check runs after CSRF: missing CSRF still fails with csrf required.
        code, raw, _ = self.req("POST", "/api/compose", body=COMPOSE, cookie=cookie)
        self.assertEqual(code, 403)
        self.assertEqual(json.loads(raw), {"error": "csrf required"})

        # With the CSRF token present the viewer is denied by role.
        code, raw, _ = self.req(
            "POST", "/api/compose", body=COMPOSE, cookie=cookie,
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(code, 403)
        self.assertEqual(
            json.loads(raw), {"error": "forbidden", "required": "admin", "role": "viewer"}
        )
        code, raw, _ = self.req(
            "POST", "/api/star", body=STAR, cookie=cookie,
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(code, 403)
        self.assertEqual(
            json.loads(raw), {"error": "forbidden", "required": "approver", "role": "viewer"}
        )
        self.assertEqual(len(self.store.state()["threads"]), 6)
        self.assertFalse(self.store.thread("th-001").get("starred"))

        # Read-only POST /jmap remains allowed (CSRF-exempt) for a viewer session.
        status, page, _ = self.req("GET", "/", cookie=cookie)
        self.assertEqual(status, 200)
        code, raw, _ = self.req(
            "POST", "/jmap",
            body={"methodCalls": [["Identity/get", {}, "c1"]]},
            cookie=cookie,
        )
        self.assertEqual(code, 200, raw)
        self.assertEqual(json.loads(raw)["methodResponses"][0][0], "Identity/get")

    def test_console_approver_star_allowed_compose_denied(self) -> None:
        self.start_server({"INBOX_CONSOLE_PASSWORD": PASSWORD, "INBOX_CONSOLE_ROLE": "approver"})
        self.assertEqual(self.httpd.console.role, "approver")
        cookie, csrf = self.login()
        code, raw, _ = self.req(
            "POST", "/api/star", body=STAR, cookie=cookie,
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(code, 200, raw)
        self.assertTrue(json.loads(raw)["ok"])
        code, raw, _ = self.req(
            "POST", "/api/compose", body=COMPOSE, cookie=cookie,
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(code, 403)
        self.assertEqual(
            json.loads(raw), {"error": "forbidden", "required": "admin", "role": "approver"}
        )
        self.assertEqual(len(self.store.state()["threads"]), 6)
        code, raw, _ = self.req(
            "POST", "/api/withdraw",
            body={"recipient": "laptop@dirgha.mail", "amount_sats": 5},
            cookie=cookie,
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(code, 200, raw)

    def test_console_invalid_role_falls_back_to_viewer(self) -> None:
        self.start_server({"INBOX_CONSOLE_PASSWORD": PASSWORD, "INBOX_CONSOLE_ROLE": "superuser"})
        self.assertEqual(self.httpd.console.role, "viewer")
        cookie, csrf = self.login()
        code, raw, _ = self.req(
            "POST", "/api/compose", body=COMPOSE, cookie=cookie,
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(code, 403)
        self.assertEqual(
            json.loads(raw), {"error": "forbidden", "required": "admin", "role": "viewer"}
        )


class TestProxyAuthHTTP(_ServerCase):
    def test_proxy_roles_without_cookie_or_csrf(self) -> None:
        self.start_server({"INBOX_PROXY_AUTH": "1", "INBOX_TRUST_PROXY": "1"})
        self.assertTrue(self.httpd.proxy_auth.enabled)

        def h(user: str, role: str | None = "viewer") -> dict[str, str]:
            out = {"X-Forwarded-User": user}
            if role is not None:
                out["X-Forwarded-Role"] = role
            return out

        # viewer: reads allowed, mutations denied
        code, raw, _ = self.req("GET", "/api/state", headers=h("alice", "viewer"))
        self.assertEqual(code, 200)
        code, raw, _ = self.req("GET", "/api/usage", headers=h("alice", "viewer"))
        self.assertEqual(code, 200)
        code, raw, _ = self.req("POST", "/api/star", body=STAR, headers=h("alice", "viewer"))
        self.assertEqual(code, 403)
        self.assertEqual(
            json.loads(raw), {"error": "forbidden", "required": "approver", "role": "viewer"}
        )
        code, raw, _ = self.req("POST", "/api/compose", body=COMPOSE, headers=h("alice", "viewer"))
        self.assertEqual(code, 403)
        self.assertEqual(
            json.loads(raw), {"error": "forbidden", "required": "admin", "role": "viewer"}
        )
        code, raw, _ = self.req(
            "POST", "/jmap",
            body={"methodCalls": [["Identity/get", {}, "c1"]]},
            headers=h("alice", "viewer"),
        )
        self.assertEqual(code, 200, raw)

        # approver: operational actions allowed, compose denied
        code, raw, _ = self.req("POST", "/api/star", body=STAR, headers=h("bob", "approver"))
        self.assertEqual(code, 200, raw)
        code, raw, _ = self.req("POST", "/api/compose", body=COMPOSE, headers=h("bob", "approver"))
        self.assertEqual(code, 403)
        self.assertEqual(
            json.loads(raw), {"error": "forbidden", "required": "admin", "role": "approver"}
        )
        self.assertEqual(len(self.store.state()["threads"]), 6)

        # admin: everything, still without cookie/CSRF
        code, raw, _ = self.req("GET", "/api/state", headers=h("carol", "admin"))
        self.assertEqual(code, 200)
        code, raw, _ = self.req("POST", "/api/compose", body=COMPOSE, headers=h("carol", "admin"))
        self.assertEqual(code, 200, raw)
        self.assertTrue(json.loads(raw)["ok"])
        self.assertEqual(len(self.store.state()["threads"]), 7)

        # missing role header -> default role "approver"
        code, raw, _ = self.req("POST", "/api/star", body=STAR, headers=h("dave", None))
        self.assertEqual(code, 200, raw)
        code, raw, _ = self.req("POST", "/api/compose", body=COMPOSE, headers=h("dave", None))
        self.assertEqual(code, 403)
        self.assertEqual(
            json.loads(raw), {"error": "forbidden", "required": "admin", "role": "approver"}
        )

    def test_proxy_bypasses_console_cookie_and_csrf(self) -> None:
        self.start_server({
            "INBOX_PROXY_AUTH": "1",
            "INBOX_TRUST_PROXY": "1",
            "INBOX_CONSOLE_PASSWORD": PASSWORD,
        })
        # Without proxy headers, normal console auth applies.
        code, raw, _ = self.req("GET", "/api/state")
        self.assertEqual(code, 401)
        self.assertEqual(json.loads(raw), {"error": "auth required"})
        code, raw, _ = self.req("POST", "/api/compose", body=COMPOSE)
        self.assertEqual(code, 401)

        # Trusted proxy admin header: no cookie, no CSRF needed.
        admin = {"X-Forwarded-User": "admin@example.com", "X-Forwarded-Role": "admin"}
        code, raw, _ = self.req("GET", "/api/state", headers=admin)
        self.assertEqual(code, 200)
        code, raw, _ = self.req("GET", "/", headers=admin)
        self.assertEqual(code, 200)
        self.assertIn("Machine Mail", raw)
        code, raw, _ = self.req("POST", "/api/compose", body=COMPOSE, headers=admin)
        self.assertEqual(code, 200, raw)
        self.assertEqual(len(self.store.state()["threads"]), 7)

        # Viewer proxy header on console-protected server -> 403 (not 401).
        viewer = {"X-Forwarded-User": "viewer@example.com", "X-Forwarded-Role": "viewer"}
        code, raw, _ = self.req("POST", "/api/compose", body=COMPOSE, headers=viewer)
        self.assertEqual(code, 403)
        self.assertEqual(
            json.loads(raw), {"error": "forbidden", "required": "admin", "role": "viewer"}
        )
        code, raw, _ = self.req("GET", "/api/state", headers=viewer)
        self.assertEqual(code, 200)

        # Approver proxy header: star allowed without CSRF, compose denied.
        approver = {"X-Forwarded-User": "ap@example.com", "X-Forwarded-Role": "approver"}
        code, raw, _ = self.req("POST", "/api/star", body=STAR, headers=approver)
        self.assertEqual(code, 200, raw)
        code, raw, _ = self.req("POST", "/api/compose", body=COMPOSE, headers=approver)
        self.assertEqual(code, 403)

    def test_proxy_header_ignored_without_trust_proxy(self) -> None:
        self.start_server({
            "INBOX_PROXY_AUTH": "1",
            "INBOX_TRUST_PROXY": "0",
            "INBOX_CONSOLE_PASSWORD": PASSWORD,
        })
        self.assertFalse(self.httpd.proxy_auth.enabled)
        self.assertTrue(self.httpd.proxy_auth.warning)
        admin = {"X-Forwarded-User": "admin@example.com", "X-Forwarded-Role": "admin"}
        code, raw, _ = self.req("GET", "/api/state", headers=admin)
        self.assertEqual(code, 401)
        self.assertEqual(json.loads(raw), {"error": "auth required"})
        code, raw, _ = self.req("POST", "/api/compose", body=COMPOSE, headers=admin)
        self.assertEqual(code, 401)
        self.assertEqual(len(self.store.state()["threads"]), 6)

    def test_proxy_auth_enabled_but_trust_unset_with_signed_keys(self) -> None:
        self.start_server({
            "INBOX_PROXY_AUTH": "1",
            "INBOX_TRUST_PROXY": "",
            "INBOX_AUTH_KEYS": "",
        })
        self.assertFalse(self.httpd.proxy_auth.enabled)
        # With everything else disabled, the request takes the normal open path.
        admin = {"X-Forwarded-User": "admin@example.com", "X-Forwarded-Role": "admin"}
        code, raw, _ = self.req("GET", "/api/state", headers=admin)
        self.assertEqual(code, 200)
        # A viewer header does not restrict an otherwise open server.
        viewer = {"X-Forwarded-User": "v@example.com", "X-Forwarded-Role": "viewer"}
        code, raw, _ = self.req("POST", "/api/compose", body=COMPOSE, headers=viewer)
        self.assertEqual(code, 200, raw)

    def test_missing_header_falls_back_to_normal_auth(self) -> None:
        pub, priv = _new_key()
        self.start_server({
            "INBOX_PROXY_AUTH": "1",
            "INBOX_TRUST_PROXY": "1",
            "INBOX_CONSOLE_PASSWORD": PASSWORD,
            "INBOX_AUTH_KEYS": json.dumps({pub: "viewer"}),
        })
        self.assertTrue(self.httpd.proxy_auth.enabled)
        # No proxy header, no cookie, no signature -> 401.
        code, raw, _ = self.req("GET", "/api/state")
        self.assertEqual(code, 401)
        code, raw, _ = self.req("POST", "/api/compose", body=COMPOSE)
        self.assertEqual(code, 401)
        # Cookie session still works.
        cookie, csrf = self.login()
        code, raw, _ = self.req("GET", "/api/state", cookie=cookie)
        self.assertEqual(code, 200)
        code, raw, _ = self.req(
            "POST", "/api/compose", body=COMPOSE, cookie=cookie,
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(code, 200, raw)
        # Signed-request key still works.
        headers = make_signed_headers(pub, priv, "GET", "/api/state", b"")
        code, raw, _ = self.req("GET", "/api/state", headers=headers)
        self.assertEqual(code, 200)

    def test_proxy_default_role_env_and_custom_admin_groups(self) -> None:
        self.start_server({
            "INBOX_PROXY_AUTH": "1",
            "INBOX_TRUST_PROXY": "1",
            "INBOX_PROXY_DEFAULT_ROLE": "viewer",
            "INBOX_PROXY_ADMIN_ROLES": "staff-admins,ops",
        })
        # No role header -> INBOX_PROXY_DEFAULT_ROLE=viewer
        user_only = {"X-Forwarded-User": "eve"}
        code, raw, _ = self.req("GET", "/api/state", headers=user_only)
        self.assertEqual(code, 200)
        code, raw, _ = self.req("POST", "/api/star", body=STAR, headers=user_only)
        self.assertEqual(code, 403)
        self.assertEqual(
            json.loads(raw), {"error": "forbidden", "required": "approver", "role": "viewer"}
        )
        # Custom admin group value maps to admin.
        staff = {"X-Forwarded-User": "frank", "X-Forwarded-Role": "staff-admins"}
        code, raw, _ = self.req("POST", "/api/compose", body=COMPOSE, headers=staff)
        self.assertEqual(code, 200, raw)
        # Unrecognized role value falls back to the configured default (viewer).
        unknown = {"X-Forwarded-User": "grace", "X-Forwarded-Role": "contractors"}
        code, raw, _ = self.req("POST", "/api/star", body=STAR, headers=unknown)
        self.assertEqual(code, 403)
        self.assertEqual(
            json.loads(raw), {"error": "forbidden", "required": "approver", "role": "viewer"}
        )
        # Comma-separated groups pick the highest recognized role.
        multi = {"X-Forwarded-User": "heidi", "X-Forwarded-Role": "viewer,staff-admins"}
        code, raw, _ = self.req("POST", "/api/compose", body=COMPOSE, headers=multi)
        self.assertEqual(code, 200, raw)

    def test_proxy_custom_header_names(self) -> None:
        self.start_server({
            "INBOX_PROXY_AUTH": "1",
            "INBOX_TRUST_PROXY": "1",
            "INBOX_CONSOLE_PASSWORD": PASSWORD,
            "INBOX_PROXY_USER_HEADER": "X-Auth-User",
            "INBOX_PROXY_ROLE_HEADER": "X-Auth-Role",
        })
        # Default header names are no longer the identity headers -> falls back to console auth.
        code, raw, _ = self.req(
            "GET", "/api/state",
            headers={"X-Forwarded-User": "a", "X-Forwarded-Role": "admin"},
        )
        self.assertEqual(code, 401)
        # Configured header names are honoured.
        custom = {"X-Auth-User": "a", "X-Auth-Role": "admin"}
        code, raw, _ = self.req("GET", "/api/state", headers=custom)
        self.assertEqual(code, 200)
        code, raw, _ = self.req("POST", "/api/compose", body=COMPOSE, headers=custom)
        self.assertEqual(code, 200, raw)

    def test_everything_disabled_behaves_as_before(self) -> None:
        self.start_server({})
        self.assertFalse(self.httpd.auth.enabled)
        self.assertFalse(self.httpd.console.enabled)
        self.assertFalse(self.httpd.proxy_auth.enabled)
        code, raw, _ = self.req("GET", "/api/state")
        self.assertEqual(code, 200)
        code, raw, _ = self.req("POST", "/api/compose", body=COMPOSE)
        self.assertEqual(code, 200, raw)
        self.assertTrue(json.loads(raw)["ok"])
        # Untrusted headers have no effect when proxy auth is off.
        code, raw, _ = self.req(
            "POST", "/api/star", body=STAR,
            headers={"X-Forwarded-User": "x", "X-Forwarded-Role": "viewer"},
        )
        self.assertEqual(code, 200, raw)


if __name__ == "__main__":
    unittest.main()
