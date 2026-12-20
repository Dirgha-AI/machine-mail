"""
Wiring tests for `postboxd.abundance_escrow.AbundanceHodlClient` against the real
Abundance daemon HTTP surfaces (read from the TypeScript sources):

  GET  /api/health                      -> src/daemon/app.ts:159
  POST /api/bank/escrows                -> src/routes/bank.ts:1200 (engine src/bank/engine.ts:1444)
  GET  /api/bank/state                  -> src/routes/bank.ts:542  (snapshot src/bank/engine.ts:546)
  POST /api/bank/escrows/:id/advance    -> src/routes/bank.ts:1227 (engine src/bank/engine.ts:1664)

The mock daemon below is a local `ThreadingHTTPServer` on 127.0.0.1:0, matching the
pattern used by `tests/test_v10_complete.py`.

`TestLNDRestHodlAdapter` covers the direct LND REST v2 HODL adapter against a
mock LND server (the optional Lightning rail, no live node needed).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import ssl
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from postboxd.abundance_escrow import (
    AbundanceEscrowEngine,
    AbundanceHodlClient,
    AbundanceHttpError,
    LNDRestHodlAdapter,
)

_ESCROW_ID = "esc-test-1"
_WORKER_ADDRESS = "0x4B20993Bc481177ec7E8f571ceCaE8A9e22C02db"


class _MockAbundanceState:
    def __init__(self) -> None:
        self.requests: list[dict] = []
        self.escrow_status = "locked"
        self.fail_path: str | None = None
        self.fail_status = 500
        self.fail_body: dict = {"error": "treasury kill switch active"}


class _MockAbundanceHandler(BaseHTTPRequestHandler):
    server: "_MockAbundanceServer"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - stdlib signature
        pass

    def _escrow(self) -> dict:
        state = self.server.state
        return {
            "id": _ESCROW_ID,
            "taskId": "task-1",
            "entityId": "ent-1",
            "payerAgentId": "agent-1",
            "workerAgentId": "worker-1",
            "workerName": "worker@dirgha.mail",
            "workerAddress": _WORKER_ADDRESS,
            "description": "wiring job",
            "amountMicro": 5_000_000,
            "split": {"workerMicro": 3_500_000, "protocolMicro": 1_000_000, "treasuryMicro": 500_000},
            "status": state.escrow_status,
            "commitmentHash": None,
            "revealProof": None,
            "consensusVotes": 0,
            "txHash": "0xescrowtx",
            "settlementTxHash": None,
            "settlementMode": "sandbox",
            "deadline": "2026-12-20T00:00:00.000Z",
            "createdAt": "2026-12-19T00:00:00.000Z",
        }

    def _send(self, code: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _record(self, body: dict | None = None) -> None:
        self.server.state.requests.append(
            {"method": self.command, "path": self.path, "body": body}
        )

    def do_GET(self) -> None:  # noqa: N802 - stdlib signature
        self._record()
        state = self.server.state
        if state.fail_path == self.path:
            return self._send(state.fail_status, state.fail_body)
        if self.path == "/api/health":
            return self._send(200, {"status": "healthy", "nodeId": "abundance-test-node"})
        if self.path == "/api/bank/state":
            return self._send(200, {"escrows": [self._escrow()]})
        return self._send(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802 - stdlib signature
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b""
        body = json.loads(raw) if raw else {}
        self._record(body)
        state = self.server.state
        if state.fail_path == self.path:
            return self._send(state.fail_status, state.fail_body)
        if self.path == "/api/bank/escrows":
            return self._send(
                201,
                {"created": True, "escrow": self._escrow(), "transaction": {"id": "tx-1"}},
            )
        if self.path == f"/api/bank/escrows/{_ESCROW_ID}/advance":
            action = body.get("action")
            if action == "verify":
                state.escrow_status = "verifying"
            elif action == "settle":
                state.escrow_status = "settled"
            elif action == "refund":
                state.escrow_status = "refunded"
            return self._send(200, {"escrow": self._escrow()})
        return self._send(404, {"error": "not found"})


class _MockAbundanceServer(ThreadingHTTPServer):
    state: _MockAbundanceState


class TestAbundanceWiring(unittest.TestCase):
    def setUp(self) -> None:
        self.server = _MockAbundanceServer(("127.0.0.1", 0), _MockAbundanceHandler)
        self.server.state = _MockAbundanceState()
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self.client = AbundanceHodlClient(self.url, timeout=5.0)

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.server_thread_join = self.thread.join(timeout=5)

    def test_health_hits_documented_path(self) -> None:
        health = self.client.health()
        self.assertEqual(health["status"], "healthy")
        self.assertEqual(self.server.state.requests[-1]["path"], "/api/health")

    def test_create_escrow_posts_documented_payload(self) -> None:
        response = self.client.create_hodl_escrow(
            description="job-1: inference",
            amount_tusd8=5.0,
            entity_id="ent-1",
            payer_agent_id="agent-1",
        )
        self.assertTrue(response["created"])
        self.assertEqual(response["escrow"]["id"], _ESCROW_ID)

        request = self.server.state.requests[-1]
        self.assertEqual((request["method"], request["path"]), ("POST", "/api/bank/escrows"))
        body = request["body"]
        self.assertEqual(body["entityId"], "ent-1")
        self.assertEqual(body["payerAgentId"], "agent-1")
        self.assertEqual(body["amountTusd8"], 5.0)
        self.assertEqual(body["description"], "job-1: inference")
        self.assertEqual(body["workerAddress"], _WORKER_ADDRESS)

    def test_status_maps_held_settled_cancelled(self) -> None:
        held = self.client.get_hodl_status(_ESCROW_ID)
        self.assertEqual((held["status"], held["raw_status"]), ("HELD", "locked"))

        self.server.state.escrow_status = "settled"
        self.assertEqual(self.client.get_hodl_status(_ESCROW_ID)["status"], "SETTLED")

        self.server.state.escrow_status = "refunded"
        self.assertEqual(self.client.get_hodl_status(_ESCROW_ID)["status"], "CANCELLED")

        self.assertEqual(
            [r["path"] for r in self.server.state.requests],
            ["/api/bank/state", "/api/bank/state", "/api/bank/state"],
        )

    def test_settle_with_preimage_and_cancel(self) -> None:
        preimage = "11" * 32
        payment_hash = hashlib.sha256(bytes.fromhex(preimage)).hexdigest()

        settled = self.client.settle_hodl_escrow(
            _ESCROW_ID, preimage=preimage, payment_hash=payment_hash
        )
        self.assertEqual(settled["status"], "settled")
        request = self.server.state.requests[-1]
        self.assertEqual(request["path"], f"/api/bank/escrows/{_ESCROW_ID}/advance")
        self.assertEqual(request["body"], {"action": "settle"})

        cancelled = self.client.cancel_hodl_escrow(_ESCROW_ID)
        self.assertEqual(cancelled["status"], "refunded")
        request = self.server.state.requests[-1]
        self.assertEqual(request["path"], f"/api/bank/escrows/{_ESCROW_ID}/advance")
        self.assertEqual(request["body"], {"action": "refund"})

    def test_settle_rejects_mismatched_preimage_without_http_call(self) -> None:
        with self.assertRaises(ValueError):
            self.client.settle_hodl_escrow(
                _ESCROW_ID, preimage="11" * 32, payment_hash="22" * 32
            )
        self.assertEqual(self.server.state.requests, [])

    def test_error_response_surfaces_status_and_body(self) -> None:
        self.server.state.fail_path = "/api/bank/escrows"
        with self.assertRaises(AbundanceHttpError) as raised:
            self.client.create_hodl_escrow(
                description="job-1",
                amount_tusd8=1.0,
                entity_id="ent-1",
                payer_agent_id="agent-1",
            )
        self.assertEqual(raised.exception.status, 500)
        self.assertIn("treasury kill switch active", str(raised.exception))
        self.assertIn("treasury kill switch active", raised.exception.body)

    def test_tls_verified_by_default(self) -> None:
        with mock.patch.dict(os.environ, {"POSTBOX_ALLOW_INSECURE_TLS": "0"}):
            client = AbundanceHodlClient("https://127.0.0.1:3443")
            self.assertTrue(client.verify_tls)
            with mock.patch(
                "ssl._create_unverified_context",
                side_effect=AssertionError("insecure TLS context used on the default path"),
            ):
                context = client._ssl_context()
        self.assertIsNotNone(context)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)

    def test_engine_prefers_abundance_client_over_lnd(self) -> None:
        mesh = mock.MagicMock()
        mesh.org_domain = "dirgha.mail"
        mesh.nodes = {}
        mesh.dispatch_email.return_value = {"claimed_by": None}
        engine = AbundanceEscrowEngine(
            mesh=mesh,
            abundance_url=self.url,
            abundance_entity_id="ent-1",
            abundance_payer_agent_id="agent-1",
            lnd_rest_url="http://127.0.0.1:1",  # unreachable: proves Abundance is preferred
        )
        job = engine.create_hodl_job(
            requester_addr="salik@dirgha.mail",
            target_addr="worker@dirgha.mail",
            subject="Abundance wiring",
            amount_sats=1000,
            amount_tusd8=1.5,
        )
        self.assertEqual(job["abundance_escrow_id"], _ESCROW_ID)
        self.assertIn("ABUNDANCE_TUSD8_ESCROW_LOCKED", job["abundance_status"])
        self.assertNotIn("HODL_ESCROW", job["abundance_status"])
        self.assertEqual(job["escrow_kind"], "tusd8")
        self.assertEqual(job["status"], "TUSD8_ESCROW_LOCKED")
        self.assertEqual(job["lnd_backend_status"], "LOCAL_HODL_ESCROW")
        self.assertIsNone(job["bolt11_hodl_invoice"])
        self.assertEqual(self.server.state.requests[-1]["path"], "/api/bank/escrows")


class _MockLNDHandler(BaseHTTPRequestHandler):
    server: "_MockLNDServer"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - stdlib signature
        pass

    def do_POST(self) -> None:  # noqa: N802 - stdlib signature
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b""
        self.server.calls.append(
            {
                "path": self.path,
                "macaroon": self.headers.get("Grpc-Metadata-macaroon"),
                "body": json.loads(raw) if raw else {},
            }
        )
        payload = (
            {"payment_request": "lnbc2500n1mock_hodl_invoice"}
            if self.path == "/v2/invoices/hodl"
            else {"state": "SETTLED"}
        )
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _MockLNDServer(ThreadingHTTPServer):
    calls: list[dict]


class TestLNDRestHodlAdapter(unittest.TestCase):
    """The REST adapter's real HTTP path (regression: urllib was never imported)."""

    def setUp(self) -> None:
        self.server = _MockLNDServer(("127.0.0.1", 0), _MockLNDHandler)
        self.server.calls = []
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.adapter = LNDRestHodlAdapter(
            f"http://127.0.0.1:{self.server.server_port}", macaroon_hex="deadbeef01"
        )

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def test_hodl_and_settle_hit_the_v2_rest_paths(self) -> None:
        payment_hash = "11" * 32
        created = self.adapter.add_hold_invoice(payment_hash, 2500, "job-1: hodl")
        self.assertEqual(created["payment_request"], "lnbc2500n1mock_hodl_invoice")

        preimage = "22" * 32
        settled = self.adapter.settle_hold_invoice(preimage)
        self.assertEqual(settled["state"], "SETTLED")

        self.assertEqual(
            [call["path"] for call in self.server.calls],
            ["/v2/invoices/hodl", "/v2/invoices/settle"],
        )
        hodl, settle = self.server.calls
        self.assertEqual(hodl["macaroon"], "deadbeef01")
        self.assertEqual(hodl["body"]["value"], "2500")
        self.assertEqual(hodl["body"]["hash"], base64.b64encode(bytes.fromhex(payment_hash)).decode())
        self.assertEqual(settle["body"]["preimage"], base64.b64encode(bytes.fromhex(preimage)).decode())


if __name__ == "__main__":
    unittest.main()
