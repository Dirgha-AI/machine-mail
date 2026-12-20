"""PAY3 tests: Abundance HTTP backend auth/CSRF, idempotent authorize, AP2, rail persistence.

The mock daemon below enforces the real daemon's auth/CSRF contract:
  - `/api/bank/*` requires `x-api-key` or `Authorization: Bearer`
  - bearer-authenticated POSTs require `X-CSRF-Token`
  - `Idempotency-Key` replays the original response without a second escrow/debit
  - policy/balance denials return 403 with a reason and never debit

No live network is used; the server binds 127.0.0.1:0.
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from inbox.paid import AbundanceRail, PaidInboxEngine
from inbox.store import InboxStore
from postboxd.abundance_backend import (
    AbundanceBackend,
    AbundanceHttpError,
    FixtureAp2MandateProvider,
    FixtureAp2MandateSigner,
    mandate_fingerprint,
    verify_ap2_mandate,
)
from postboxd.abundance_escrow import AbundanceEscrowEngine, AbundanceHodlClient

RECIPIENT = "laptop@dirgha.mail"
API_KEY = "test-api-key"
BEARER = "test-bearer-token"
CSRF = "test-csrf-token"


class _MockDaemonState:
    def __init__(self) -> None:
        self.requests: list[dict] = []
        self.escrows: dict[str, dict] = {}
        self.idempotency: dict[str, dict] = {}
        self.created_count = 0
        self.advance_calls: list[tuple[str, str]] = []
        self.deny_status: int | None = None
        self.deny_reason: str = ""
        self.delay_seconds: float = 0.0
        self._next = 1

    def new_escrow(self, payload: dict) -> dict:
        escrow_id = f"esc-{self._next}"
        self._next += 1
        escrow = {
            "id": escrow_id,
            "status": "locked",
            "entityId": payload.get("entityId"),
            "payerAgentId": payload.get("payerAgentId"),
            "description": payload.get("description"),
            "amountTusd8": payload.get("amountTusd8"),
        }
        self.escrows[escrow_id] = escrow
        self.created_count += 1
        return {
            "created": True,
            "escrow": dict(escrow),
            "transaction": {"id": f"tx-{self.created_count}", "status": "escrow_lock"},
        }


class _MockDaemonHandler(BaseHTTPRequestHandler):
    server: "_MockDaemonServer"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        pass

    def _send(self, code: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            # A client may close after reading only the status line (e.g. an
            # error response it refuses); the peer is gone, nothing to send.
            pass

    def _authenticated(self, state: _MockDaemonState) -> tuple[bool, bool]:
        api_key = self.headers.get("x-api-key")
        auth = self.headers.get("Authorization", "")
        if api_key:
            if api_key != API_KEY:
                return False, False
            return True, True  # API-key auth skips CSRF in the daemon
        if auth == f"Bearer {BEARER}":
            return True, False
        return False, False

    def _require_bank_auth(self) -> bool:
        state = self.server.state
        ok, via_api_key = self._authenticated(state)
        if not ok:
            self._send(401, {"error": "Authentication required. Please sign in or provide API key."})
            return False
        if self.command in ("POST", "PUT", "PATCH", "DELETE") and not via_api_key:
            if self.headers.get("X-CSRF-Token") != CSRF:
                self._send(403, {"error": "CSRF token required or invalid", "code": "CSRF_TOKEN_INVALID"})
                return False
        return True

    def do_GET(self) -> None:  # noqa: N802
        state = self.server.state
        state.requests.append(
            {"method": "GET", "path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}}
        )
        if self.path == "/api/health":
            return self._send(200, {"status": "healthy", "nodeId": "mock-abundance"})
        if self.path.startswith("/api/bank/"):
            if not self._require_bank_auth():
                return
            if self.path.split("?")[0] == "/api/bank/state":
                return self._send(200, {"escrows": list(state.escrows.values())})
        return self._send(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(length) if length else b""
        body = json.loads(raw) if raw else {}
        state = self.server.state
        state.requests.append(
            {
                "method": "POST",
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": body,
            }
        )
        if self.path.startswith("/api/bank/"):
            if not self._require_bank_auth():
                return
            if self.path == "/api/bank/escrows":
                if state.delay_seconds:
                    time.sleep(state.delay_seconds)
                key = self.headers.get("Idempotency-Key")
                if key and key in state.idempotency:
                    cached = dict(state.idempotency[key])
                    cached["idempotent"] = True
                    return self._send(201, cached)
                if state.deny_status is not None:
                    return self._send(
                        state.deny_status,
                        {"error": state.deny_reason, "transaction": {"status": "blocked"}},
                    )
                result = state.new_escrow(body)
                if key:
                    state.idempotency[key] = result
                return self._send(201, result)
            if self.path.startswith("/api/bank/escrows/") and self.path.endswith("/advance"):
                escrow_id = self.path.split("/")[4]
                escrow = state.escrows.get(escrow_id)
                if escrow is None:
                    return self._send(404, {"error": f"Escrow {escrow_id} not found"})
                action = body.get("action")
                state.advance_calls.append((escrow_id, action))
                if action == "verify":
                    escrow["status"] = "verifying"
                elif action == "settle":
                    escrow["status"] = "settled"
                elif action == "refund":
                    escrow["status"] = "refunded"
                return self._send(200, {"escrow": dict(escrow)})
        return self._send(404, {"error": "not found"})


class _MockDaemonServer(ThreadingHTTPServer):
    state: _MockDaemonState


class _DaemonCase(unittest.TestCase):
    def setUp(self) -> None:
        self.server = _MockDaemonServer(("127.0.0.1", 0), _MockDaemonHandler)
        self.server.state = _MockDaemonState()
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


class TestAuthAndCsrf(_DaemonCase):
    def test_bank_endpoint_401_without_headers_then_success_with(self) -> None:
        unauth = AbundanceHodlClient(self.url, timeout=2.0)
        with self.assertRaises(AbundanceHttpError) as raised:
            unauth.create_tusd8_escrow("bid", 1.0, "ent-1", "agent-1")
        self.assertEqual(raised.exception.status, 401)
        self.assertEqual(raised.exception.reason_code, "AUTH_REQUIRED")

        authed = AbundanceHodlClient(
            self.url, timeout=2.0, bearer_token=BEARER, csrf_token=CSRF
        )
        response = authed.create_tusd8_escrow("bid", 1.0, "ent-1", "agent-1")
        self.assertTrue(response["created"])
        self.assertEqual(self.server.state.created_count, 1)
        last = self.server.state.requests[-1]
        self.assertEqual(last["headers"].get("authorization"), f"Bearer {BEARER}")
        self.assertEqual(last["headers"].get("x-csrf-token"), CSRF)
        self.assertIn("XSRF-TOKEN=", last["headers"].get("cookie", ""))

    def test_bearer_without_csrf_rejected_and_api_key_succeeds(self) -> None:
        bearer_only = AbundanceHodlClient(self.url, timeout=2.0, bearer_token=BEARER)
        with self.assertRaises(AbundanceHttpError) as raised:
            bearer_only.create_tusd8_escrow("bid", 1.0, "ent-1", "agent-1")
        self.assertEqual(raised.exception.status, 403)
        self.assertEqual(raised.exception.reason_code, "CSRF_TOKEN_INVALID")

        api_key = AbundanceHodlClient(self.url, timeout=2.0, api_key=API_KEY)
        response = api_key.create_tusd8_escrow("bid", 1.0, "ent-1", "agent-1")
        self.assertTrue(response["created"])
        last = self.server.state.requests[-1]
        self.assertEqual(last["headers"].get("x-api-key"), API_KEY)

    def test_env_credentials_are_resolved(self) -> None:
        env = {
            "ABUNDANCE_API_KEY": API_KEY,
            "ABUNDANCE_CSRF_TOKEN": CSRF,
        }
        with mock.patch.dict(os.environ, env, clear=False):
            client = AbundanceHodlClient(self.url, timeout=2.0)
            client.get_state()
        last = self.server.state.requests[-1]
        self.assertEqual(last["headers"].get("x-api-key"), API_KEY)

    def test_readiness_probe(self) -> None:
        backend = AbundanceBackend(self.url, api_key=API_KEY, timeout=2.0)
        ready = backend.readiness()
        self.assertTrue(ready["ready"])
        self.assertEqual(ready["status"], "healthy")
        self.assertIsNone(ready["reason_code"])
        self.assertEqual(backend.require_ready()["node_id"], "mock-abundance")


class TestAuthorizeAndErrors(_DaemonCase):
    def _backend(self, **kwargs: object) -> AbundanceBackend:
        return AbundanceBackend(
            self.url, api_key=API_KEY, bearer_token=BEARER, csrf_token=CSRF, timeout=2.0, **kwargs
        )

    def _request(self, key: str = "idem-1", amount_micro: int = 1_500_000) -> dict:
        return {
            "actionId": "act-1",
            "actionDigest": "sha256:" + "a" * 64,
            "idempotencyKey": key,
            "entityId": "ent-1",
            "payerAgentId": "agent-1",
            "workerAddress": "0x4B20993Bc481177ec7E8f571ceCaE8A9e22C02db",
            "description": "paid inbox bid",
            "amountMicro": amount_micro,
        }

    def test_authorize_allowed_and_replay_idempotent(self) -> None:
        backend = self._backend()
        first = backend.authorize_spend(self._request())
        self.assertEqual(first["status"], "allowed")
        self.assertEqual(first["escrowId"], "esc-1")
        self.assertFalse(first["debit"])
        self.assertEqual(self.server.state.created_count, 1)

        replay = backend.authorize_spend(self._request())
        self.assertEqual(replay["status"], "allowed")
        self.assertEqual(replay["escrowId"], "esc-1")
        self.assertTrue(replay.get("idempotent"))
        self.assertEqual(self.server.state.created_count, 1)

        # Same key, different action -> conflict, no second escrow.
        conflict = backend.authorize_spend(self._request(amount_micro=2_000_000))
        self.assertEqual(conflict["status"], "denied")
        self.assertEqual(conflict["reasonCode"], "IDEMPOTENCY_CONFLICT")
        self.assertEqual(conflict["escrowId"], None)
        self.assertEqual(self.server.state.created_count, 1)

    def test_idempotency_key_required(self) -> None:
        backend = self._backend()
        req = self._request()
        req.pop("idempotencyKey")
        out = backend.authorize_spend(req)
        self.assertEqual(out["status"], "denied")
        self.assertEqual(out["reasonCode"], "IDEMPOTENCY_KEY_REQUIRED")
        self.assertEqual(self.server.state.created_count, 0)

    def test_insufficient_balance_surfaces_reason_without_debit(self) -> None:
        self.server.state.deny_status = 403
        self.server.state.deny_reason = "Insufficient balance: available 0.50 tUSD8"
        backend = self._backend()
        out = backend.authorize_spend(self._request(key="idem-low-bal"))
        self.assertEqual(out["status"], "denied")
        self.assertEqual(out["reasonCode"], "INSUFFICIENT_BALANCE")
        self.assertIn("Insufficient balance", out["reason"])
        self.assertFalse(out["debit"])
        self.assertIsNone(out["escrowId"])
        self.assertEqual(self.server.state.created_count, 0)
        self.assertEqual(self.server.state.escrows, {})

    def test_policy_deny_surfaces_reason_without_debit(self) -> None:
        self.server.state.deny_status = 403
        self.server.state.deny_reason = "Cedar Authorization: payee not on allowlist"
        backend = self._backend()
        out = backend.authorize_spend(self._request(key="idem-policy"))
        self.assertEqual(out["status"], "denied")
        self.assertIn(out["reasonCode"], ("PAYEE_NOT_ALLOWED", "POLICY_DENIED"))
        self.assertIn("payee not on allowlist", out["reason"])
        self.assertFalse(out["debit"])
        self.assertEqual(self.server.state.created_count, 0)

    def test_timeout_maps_to_unknown_without_debit(self) -> None:
        self.server.state.delay_seconds = 0.6
        backend = AbundanceBackend(self.url, api_key=API_KEY, timeout=0.15)
        out = backend.authorize_spend(self._request(key="idem-timeout"))
        self.assertEqual(out["status"], "unknown")
        self.assertEqual(out["reasonCode"], "TIMEOUT")
        self.assertFalse(out["debit"])
        self.assertIsNone(out["escrowId"])

    def test_retry_same_idempotency_key_returns_same_escrow(self) -> None:
        self.server.state.delay_seconds = 0.0
        backend = self._backend(retries=1)
        out = backend.authorize_spend(self._request(key="idem-retry"))
        self.assertEqual(out["status"], "allowed")
        again = backend.authorize_spend(self._request(key="idem-retry"))
        self.assertEqual(again["escrowId"], out["escrowId"])
        self.assertEqual(self.server.state.created_count, 1)

    def test_authorize_with_valid_mandate_and_nonce_reuse_refused(self) -> None:
        provider = FixtureAp2MandateProvider()
        backend = self._backend(mandate_provider=provider)
        issued = provider.issue(
            entity_id="ent-1",
            issuer="0x" + "1" * 40,
            agent_id="agent-1",
            subject="0x" + "2" * 40,
            payee="0x4B20993Bc481177ec7E8f571ceCaE8A9e22C02db",
            max_amount_micro=5_000_000,
            purpose="paid inbox priority",
            ttl_seconds=300,
        )
        req = self._request(key="idem-mandate")
        req["mandate"] = issued["mandate"]
        req["mandateSignature"] = issued["signature"]
        first = backend.authorize_spend(req)
        self.assertEqual(first["status"], "allowed")
        self.assertEqual(first["mandateId"], issued["mandate"]["mandateId"])
        self.assertEqual(self.server.state.created_count, 1)

        # A different idempotency key cannot replay the same one-time mandate nonce.
        second = backend.authorize_spend({**req, "idempotencyKey": "idem-mandate-2"})
        self.assertEqual(second["status"], "denied")
        self.assertEqual(second["reasonCode"], "MANDATE_NONCE_REUSED")
        self.assertEqual(self.server.state.created_count, 1)

    def test_authorize_expired_mandate_denied_without_http_call(self) -> None:
        provider = FixtureAp2MandateProvider()
        backend = self._backend(mandate_provider=provider)
        issued = provider.issue(
            entity_id="ent-1",
            issuer="0x" + "1" * 40,
            agent_id="agent-1",
            subject="0x" + "2" * 40,
            payee="0x4B20993Bc481177ec7E8f571ceCaE8A9e22C02db",
            max_amount_micro=5_000_000,
            purpose="expired fixture",
            issued_at=1_700_000_000,
            expires_at=1_700_000_100,
        )
        req = self._request(key="idem-expired-mandate")
        req["mandate"] = issued["mandate"]
        req["mandateSignature"] = issued["signature"]
        out = backend.authorize_spend(req, now_seconds=1_800_000_000)
        self.assertEqual(out["status"], "denied")
        self.assertEqual(out["reasonCode"], "MANDATE_EXPIRED")
        self.assertFalse(out["debit"])
        self.assertEqual(self.server.state.created_count, 0)


class TestAp2Mandates(unittest.TestCase):
    def setUp(self) -> None:
        self.provider = FixtureAp2MandateProvider(clock=lambda: 1_800_000_000)
        self.issued = self.provider.issue(
            entity_id="ent-1",
            issuer="0x" + "1" * 40,
            agent_id="agent-1",
            subject="0x" + "2" * 40,
            payee="0x" + "3" * 40,
            max_amount_micro=5_000_000,
            chain_id=31337,
            escrow="0x" + "4" * 40,
            purpose="paid inbox priority slot",
            ttl_seconds=300,
        )

    def test_issue_and_verify_fixture_mandate(self) -> None:
        mandate = self.issued["mandate"]
        signature = self.issued["signature"]
        self.assertEqual(mandate["version"], "ap2/0.2")
        self.assertEqual(self.issued["fingerprint"], mandate_fingerprint(mandate))
        ok = verify_ap2_mandate(
            mandate,
            signature=signature,
            provider=self.provider,
            now_seconds=1_800_000_100,
            payment={
                "entityId": "ent-1",
                "payee": "0x" + "3" * 40,
                "amountMicro": 2_000_000,
                "asset": "tUSD8",
                "chainId": 31337,
                "escrow": "0x" + "4" * 40,
            },
        )
        self.assertTrue(ok["ok"])
        self.assertEqual(ok["mandateId"], mandate["mandateId"])

    def test_refusals_name_reason_codes(self) -> None:
        mandate = self.issued["mandate"]
        signature = self.issued["signature"]

        def refused(**overrides: object) -> str | None:
            payment = {
                "entityId": "ent-1",
                "payee": mandate["payee"],
                "amountMicro": 2_000_000,
                "asset": "tUSD8",
                "chainId": 31337,
                "escrow": mandate["escrow"],
            }
            payment.update(overrides)
            result = verify_ap2_mandate(
                mandate,
                signature=signature,
                provider=self.provider,
                now_seconds=1_800_000_100,
                payment=payment,
            )
            return result.get("code")

        self.assertEqual(refused(amountMicro=6_000_000), "amount-exceeds-mandate")
        self.assertEqual(refused(payee="0x" + "5" * 40), "payee-mismatch")
        self.assertEqual(refused(chainId=1), "chain-mismatch")
        self.assertEqual(
            verify_ap2_mandate(
                mandate,
                signature=signature,
                provider=self.provider,
                now_seconds=1_800_000_400,
            )["code"],
            "expired",
        )
        self.assertEqual(
            verify_ap2_mandate(
                mandate,
                signature="fixture-hmac-sha256:" + "00" * 32,
                provider=self.provider,
                now_seconds=1_800_000_100,
            )["code"],
            "signature",
        )

    def test_nonce_consumed_once(self) -> None:
        mandate = self.issued["mandate"]
        first = self.provider.verify(
            mandate, signature=self.issued["signature"], now_seconds=1_800_000_100, consume_nonce=True
        )
        self.assertTrue(first["ok"])
        second = self.provider.verify(
            mandate, signature=self.issued["signature"], now_seconds=1_800_000_100, consume_nonce=True
        )
        self.assertFalse(second["ok"])
        self.assertEqual(second["code"], "nonce-reused")

    def test_fixture_file_mandate_verifies(self) -> None:
        fixture_path = Path(__file__).parent / "fixtures" / "ap2_mandate_v02.json"
        fixture = json.loads(fixture_path.read_text())
        result = verify_ap2_mandate(
            fixture["mandate"],
            signature=fixture["signature"],
            provider=FixtureAp2MandateProvider(clock=lambda: fixture["now"]),
            now_seconds=fixture["now"],
            payment=fixture["payment"],
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["mandateId"], fixture["mandate"]["mandateId"])

    def test_backend_issue_verify_roundtrip(self) -> None:
        backend = AbundanceBackend("http://127.0.0.1:1", mandate_provider=self.provider)
        issued = backend.issue_mandate(
            entity_id="ent-1",
            issuer="0x" + "1" * 40,
            agent_id="agent-1",
            subject="0x" + "2" * 40,
            payee="0x" + "3" * 40,
            purpose="fixture",
        )
        result = backend.verify_mandate(
            issued["mandate"],
            signature=issued["signature"],
            now_seconds=1_800_000_050,
        )
        self.assertTrue(result["ok"])


class TestAbundanceRailPersistence(_DaemonCase):
    def _env(self) -> dict[str, str]:
        return {
            "ABUNDANCE_URL": self.url,
            "ABUNDANCE_API_KEY": API_KEY,
            "ABUNDANCE_CSRF_TOKEN": CSRF,
            "ABUNDANCE_ENTITY_ID": "ent-1",
        }

    def test_duplicate_bid_is_idempotent_and_terminal_ops_are_once(self) -> None:
        rail = AbundanceRail(
            daemon_url=self.url, api_key=API_KEY, csrf_token=CSRF, sats_per_tusd8=1000.0
        )
        first = rail.hold("b1", "sender@x", RECIPIENT, 200)
        second = rail.hold("b1", "sender@x", RECIPIENT, 200)
        self.assertEqual(first["escrow_id"], second["escrow_id"])
        self.assertEqual(second["settlement"], "tusd8_escrow")
        self.assertTrue(second.get("idempotent"))
        self.assertEqual(self.server.state.created_count, 1)

        rail.capture("b1")
        rail.capture("b1")
        self.assertEqual(self.server.state.advance_calls, [("esc-1", "settle")])
        with self.assertRaises(ValueError):
            rail.release("b1")
        self.assertEqual(self.server.state.advance_calls, [("esc-1", "settle")])

    def test_escrow_id_persists_across_store_reopen(self) -> None:
        with tempfile.TemporaryDirectory(prefix="inbox_ab_") as tmp:
            db = str(Path(tmp) / "inbox.db")
            with mock.patch.dict(os.environ, self._env(), clear=False):
                store = InboxStore(db_path=db)
                store.set_price_policy(RECIPIENT, base_price_sats=100, auction=True, slots=1)
                code, bid = store.place_bid(
                    "th-001", "agent@a.mimp", RECIPIENT, 200, rail="abundance"
                )
                self.assertEqual(code, 200)
                bid_id = bid["bid_id"]
                self.assertEqual(store.paid.rails["abundance"].escrow_id_for(bid_id), "esc-1")
                store.close()

                reopened = InboxStore(db_path=db)
                rail = reopened.paid.rails["abundance"]
                self.assertEqual(rail.escrow_id_for(bid_id), "esc-1")
                code, res = reopened.close_auction(RECIPIENT)
                self.assertEqual(code, 200)
                self.assertEqual([w["bid_id"] for w in res["winners"]], [bid_id])
                self.assertEqual(self.server.state.created_count, 1)
                self.assertEqual(self.server.state.advance_calls, [("esc-1", "settle")])
                reopened.close()

    def test_denied_bid_surfaces_reason_and_leaves_no_debit(self) -> None:
        self.server.state.deny_status = 403
        self.server.state.deny_reason = "Insufficient balance: available 0 tUSD8"
        with mock.patch.dict(os.environ, self._env(), clear=False):
            store = InboxStore()
            store.set_price_policy(RECIPIENT, base_price_sats=100, auction=False)
            code, body = store.place_bid(
                "th-002", "agent@a.mimp", RECIPIENT, 200, rail="abundance"
            )
            self.assertEqual(code, 402)
            self.assertEqual(body["reason_code"], "INSUFFICIENT_BALANCE")
            self.assertIn("Insufficient balance", body["reason"])
            self.assertEqual(store.paid.earnings(RECIPIENT)["captured_sats"], 0)
            self.assertEqual(store.paid.earnings(RECIPIENT)["escrowed_sats"], 0)
            self.assertEqual(self.server.state.created_count, 0)


class TestNoFakeInvoice(unittest.TestCase):
    def test_standalone_engine_does_not_fabricate_bolt11_invoice(self) -> None:
        mesh = mock.MagicMock()
        mesh.org_domain = "dirgha.mail"
        mesh.nodes = {}
        mesh.dispatch_email.return_value = {"claimed_by": None}
        engine = AbundanceEscrowEngine(
            mesh=mesh,
            abundance_url=None,
            lnd_rest_url=None,
            bucky_daemon_url=None,
        )
        job = engine.create_hodl_job(
            requester_addr="requester@dirgha.mail",
            target_addr="worker@dirgha.mail",
            subject="no invoice test",
            amount_sats=1000,
        )
        self.assertIsNone(job["bolt11_hodl_invoice"])
        self.assertEqual(job["escrow_kind"], "none")


if __name__ == "__main__":
    unittest.main()
