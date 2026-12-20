"""Wave B rail tests: live Abundance escrow, Stripe/Razorpay webhooks, store rails."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from inbox.paid import (
    AbundanceRail,
    ESCROWED,
    FiatInvoiceRail,
    PaidInboxEngine,
    PRIORITY,
    default_rails,
)
from inbox.server import InboxHTTPServer
from inbox.store import InboxStore

RECIPIENT = "laptop@dirgha.mail"


class _MockAbundance:
    """Minimal Abundance daemon: escrows + advance."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, dict]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):  # noqa: D401
                pass

            def _json(self, code: int, payload: dict) -> None:
                body = json.dumps(payload).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):  # noqa: N802
                if self.path == "/api/health":
                    self._json(200, {"ok": True})
                elif self.path == "/api/bank/state":
                    self._json(200, {"escrows": []})
                else:
                    self._json(404, {"error": "not found"})

            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length", "0") or 0)
                body = json.loads(self.rfile.read(length) or b"{}")
                outer.calls.append(("POST", self.path, body))
                if self.path == "/api/bank/escrows":
                    self._json(201, {"created": True, "escrow": {"id": "esc-1", "status": "locked"}})
                elif self.path.endswith("/advance"):
                    self._json(200, {"escrow": {"id": "esc-1", "status": body.get("action")}})
                else:
                    self._json(404, {"error": "not found"})

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_port
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


class TestAbundanceRailLive(unittest.TestCase):
    def setUp(self) -> None:
        self.mock = _MockAbundance()
        self.rail = AbundanceRail(daemon_url=f"http://127.0.0.1:{self.mock.port}")

    def tearDown(self) -> None:
        self.mock.close()

    def test_fixed_price_bid_creates_and_settles_escrow(self) -> None:
        eng = PaidInboxEngine({"abundance": self.rail})
        eng.set_policy(RECIPIENT, base_price_sats=100, auction=False)
        bid = eng.place_bid("th-1", "agent@a.mimp", RECIPIENT, 200, rail="abundance")
        self.assertEqual(bid["state"], PRIORITY)
        self.assertEqual(bid["receipt"]["escrow_id"], "esc-1")
        paths = [(m, p) for m, p, _ in self.mock.calls]
        self.assertIn(("POST", "/api/bank/escrows"), paths)
        self.assertIn(("POST", "/api/bank/escrows/esc-1/advance"), paths)
        settle = [b for _, p, b in self.mock.calls if p.endswith("/advance")]
        self.assertEqual(settle[-1]["action"], "settle")

    def test_auction_release_refunds_escrow(self) -> None:
        eng = PaidInboxEngine({"abundance": self.rail})
        eng.set_policy(RECIPIENT, base_price_sats=100, auction=True, slots=1)
        eng.place_bid("th-1", "a@x", RECIPIENT, 300, rail="abundance")
        eng.place_bid("th-2", "b@x", RECIPIENT, 100, rail="abundance")
        res = eng.close_auction(RECIPIENT)
        self.assertEqual([w["amount_sats"] for w in res["winners"]], [300])
        actions = [b.get("action") for _, p, b in self.mock.calls if p.endswith("/advance")]
        self.assertEqual(actions.count("settle"), 1)
        self.assertEqual(actions.count("refund"), 1)

    def test_without_daemon_stays_offline(self) -> None:
        rail = AbundanceRail(daemon_url="")
        eng = PaidInboxEngine({"abundance": rail})
        eng.set_policy(RECIPIENT, base_price_sats=10, auction=False)
        bid = eng.place_bid("th-1", "a@x", RECIPIENT, 20, rail="abundance")
        self.assertEqual(bid["state"], PRIORITY)
        self.assertEqual(rail.pending_settlement, [{"bid_id": bid["bid_id"], "op": "capture"}])


class TestFiatWebhooks(unittest.TestCase):
    SECRET = "whsec_test_123"

    def _stripe_sig(self, payload: bytes, secret: str, ts: int | None = None) -> str:
        ts = int(time.time()) if ts is None else ts
        sig = hmac.new(secret.encode(), str(ts).encode() + b"." + payload, hashlib.sha256).hexdigest()
        return f"t={ts},v1={sig}"

    def test_stripe_webhook_marks_invoice_paid(self) -> None:
        rail = FiatInvoiceRail("stripe")
        rec = rail.hold("bid-1", "sender@x", RECIPIENT, 250)
        payload = json.dumps({"type": "checkout.session.completed", "data": {"object": {"client_reference_id": rec["invoice_id"]}}}).encode()
        out = rail.handle_webhook(payload, self._stripe_sig(payload, self.SECRET), self.SECRET)
        self.assertTrue(out["ok"])
        self.assertEqual(out["bid_id"], "bid-1")
        rail.capture("bid-1")
        self.assertEqual(rail._local.balances.get(RECIPIENT), 250)

    def test_stripe_bad_signature_and_stale_timestamp_rejected(self) -> None:
        rail = FiatInvoiceRail("stripe")
        rec = rail.hold("bid-1", "sender@x", RECIPIENT, 250)
        payload = json.dumps({"data": {"object": {"client_reference_id": rec["invoice_id"]}}}).encode()
        with self.assertRaises(PermissionError):
            rail.handle_webhook(payload, "t=1,v1=deadbeef", self.SECRET)
        old = self._stripe_sig(payload, self.SECRET, ts=int(time.time()) - 3600)
        with self.assertRaises(PermissionError):
            rail.handle_webhook(payload, old, self.SECRET)
        unknown = json.dumps({"data": {"object": {"client_reference_id": "inv_unknown"}}}).encode()
        with self.assertRaises(KeyError):
            rail.handle_webhook(unknown, self._stripe_sig(unknown, self.SECRET), self.SECRET)

    def test_razorpay_webhook(self) -> None:
        rail = FiatInvoiceRail("razorpay")
        rec = rail.hold("bid-2", "sender@x", RECIPIENT, 500)
        payload = json.dumps({"payload": {"payment": {"entity": {"notes": {"invoice_id": rec["invoice_id"]}}}}}).encode()
        sig = hmac.new(self.SECRET.encode(), payload, hashlib.sha256).hexdigest()
        out = rail.handle_webhook(payload, sig, self.SECRET, provider="razorpay")
        self.assertEqual(out["bid_id"], "bid-2")
        with self.assertRaises(PermissionError):
            rail.handle_webhook(payload, "00" * 32, self.SECRET, provider="razorpay")


class TestStoreRails(unittest.TestCase):
    def test_default_rails_present(self) -> None:
        rails = default_rails()
        self.assertEqual(set(rails), {"ledger", "cashu", "abundance", "fiat", "x402"})

    def test_store_bid_on_cashu_and_fiat(self) -> None:
        store = InboxStore()
        store.set_price_policy(RECIPIENT, base_price_sats=50, auction=False)
        code, bid = store.place_bid("th-001", "ops@dirgha.mail", RECIPIENT, 60, rail="cashu")
        self.assertEqual(code, 200)
        self.assertEqual(bid["state"], PRIORITY)
        code, fiat_bid = store.place_bid("th-005", "drone-04@dirgha.mail", RECIPIENT, 70, rail="fiat")
        self.assertEqual(code, 200)
        self.assertEqual(fiat_bid["state"], ESCROWED)  # awaits webhook
        self.assertEqual(fiat_bid["receipt"]["state"], "INVOICE_OPEN")


class TestWebhookHTTP(unittest.TestCase):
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

    def test_webhook_endpoint(self) -> None:
        secret = "whsec_env_test"
        # place a fiat bid directly through the store's fiat rail
        code, bid = self.store.place_bid("th-006", "inverter-09@microgrid.mimp", RECIPIENT, 120, rail="fiat")
        self.assertEqual(code, 200)
        inv = bid["receipt"]["invoice_id"]
        payload = json.dumps({"data": {"object": {"client_reference_id": inv}}}).encode()
        ts = int(time.time())
        sig = f"t={ts},v1=" + hmac.new(secret.encode(), f"{ts}.".encode() + payload, hashlib.sha256).hexdigest()
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/api/webhooks/fiat?provider=stripe", data=payload,
            headers={"Content-Type": "application/json", "Stripe-Signature": sig}, method="POST",
        )
        with mock.patch.dict(os.environ, {"INBOX_STRIPE_WEBHOOK_SECRET": secret}):
            with urllib.request.urlopen(req, timeout=5) as r:
                out = json.loads(r.read().decode())
            self.assertTrue(out["ok"])
            # bad signature -> 401
            bad = urllib.request.Request(
                f"http://127.0.0.1:{self.port}/api/webhooks/fiat?provider=stripe", data=payload,
                headers={"Content-Type": "application/json", "Stripe-Signature": "t=1,v1=dead"}, method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(bad, timeout=5)
            self.assertEqual(ctx.exception.code, 401)


if __name__ == "__main__":
    unittest.main()
