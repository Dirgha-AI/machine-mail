"""Pre-store relay policy, quotas, admission and external spam-signal adapters (MM9)."""
from __future__ import annotations

import json
import socket
import unittest

from postboxd.crypto_hal import HardwareEnclaveHAL, compute_event_id, curve_sign
from postboxd.firewall import CashuPostageEngine
from postboxd.nostr_relay import LocalNostrRelayServer, NostrRelayClient
from postboxd.ratelimit import AdmissionController, TokenBucketLimiter
from postboxd.relay_policy import (
    REJECT,
    UNAVAILABLE,
    CashuPostageCheck,
    CrowdSecAdapter,
    CrowdSecCheck,
    HttpRequest,
    HttpResponse,
    PoWCheck,
    QuotaCheck,
    RelayPolicy,
    RelayQuota,
    ReputationCheck,
    RspamdAdapter,
    RspamdCheck,
    event_id_bits,
)


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class MockHTTPClient:
    """Records requests and replays canned responses (no sockets)."""

    def __init__(self, responses: list[HttpResponse]) -> None:
        self.responses = list(responses)
        self.requests: list[HttpRequest] = []

    def __call__(self, request: HttpRequest) -> HttpResponse:
        self.requests.append(request)
        if not self.responses:
            raise AssertionError("mock HTTP client ran out of responses")
        return self.responses.pop(0)


def _event(**overrides):
    ev = {"pubkey": "ab" * 32, "kind": 1059, "tags": [], "content": "sealed", "created_at": 1_700_000_000}
    ev.update(overrides)
    return ev


def _id_with_bits(bits: int) -> str:
    """64-hex id with exactly ``bits`` leading zero bits (0 < bits < 64)."""
    full, rem = divmod(bits, 8)
    if rem:
        return "00" * full + format(0x80 >> rem, "02x") + "ab" * ((62 - full * 2) // 2)
    return "00" * full + "ab" * ((64 - full * 2) // 2)


class TestPoWCheck(unittest.TestCase):
    def test_accepts_enough_work(self) -> None:
        from postboxd.relay_policy import PolicyContext

        check = PoWCheck(min_bits=8)
        self.assertEqual(check.evaluate(PolicyContext(_event(id=_id_with_bits(8)))).status, "pass")

    def test_rejects_insufficient_work(self) -> None:
        from postboxd.relay_policy import PolicyContext

        check = PoWCheck(min_bits=12)
        result = check.evaluate(PolicyContext(_event(id=_id_with_bits(8))))
        self.assertEqual(result.status, REJECT)
        self.assertIn("insufficient proof-of-work", result.reason)

    def test_committed_target_below_minimum_is_rejected(self) -> None:
        from postboxd.relay_policy import PolicyContext

        check = PoWCheck(min_bits=12)
        ev = _event(id=_id_with_bits(16), tags=[["nonce", "1", "4"]])
        result = check.evaluate(PolicyContext(ev))
        self.assertEqual(result.status, REJECT)
        self.assertIn("below minimum", result.reason)

    def test_committed_target_must_be_met(self) -> None:
        from postboxd.relay_policy import PolicyContext

        check = PoWCheck(min_bits=4)
        ev = _event(id=_id_with_bits(8), tags=[["nonce", "1", "16"]])
        self.assertEqual(check.evaluate(PolicyContext(ev)).status, REJECT)
        ev = _event(id=_id_with_bits(16), tags=[["nonce", "1", "16"]])
        self.assertEqual(check.evaluate(PolicyContext(ev)).status, "pass")

    def test_malformed_id_is_rejected(self) -> None:
        from postboxd.relay_policy import PolicyContext

        for bad in (None, "xyz", "g" * 64, 123, ["a"]):
            result = PoWCheck(min_bits=1).evaluate(PolicyContext(_event(id=bad)))
            self.assertEqual(result.status, REJECT)

    def test_event_id_bits_helper(self) -> None:
        self.assertEqual(event_id_bits(_event(id=_id_with_bits(9))), 9)
        self.assertIsNone(event_id_bits(_event(id="zz")))


class TestReputationCheck(unittest.TestCase):
    class Provider:
        def __init__(self, scores):
            self.scores = scores

        def score_for(self, did):
            return self.scores.get(did)

    def test_accepts_high_score_and_rejects_low(self) -> None:
        from postboxd.relay_policy import PolicyContext

        check = ReputationCheck(self.Provider({"did:a": 700, "did:b": 100}), min_score=300)
        self.assertEqual(check.evaluate(PolicyContext(_event(), did="did:a")).status, "pass")
        result = check.evaluate(PolicyContext(_event(), did="did:b"))
        self.assertEqual(result.status, REJECT)
        self.assertIn("reputation too low", result.reason)

    def test_missing_record_is_unavailable_not_zero(self) -> None:
        from postboxd.relay_policy import PolicyContext

        optional = ReputationCheck(self.Provider({}), min_score=300)
        self.assertEqual(optional.evaluate(PolicyContext(_event(), did="did:x")).status, UNAVAILABLE)
        required = ReputationCheck(self.Provider({}), min_score=300, required=True)
        policy = RelayPolicy([required])
        decision = policy.evaluate(_event(), did="did:x")
        self.assertFalse(decision.allowed)
        self.assertIn("unavailable", decision.reason)

    def test_no_provider_is_honest_unavailable(self) -> None:
        from postboxd.relay_policy import PolicyContext

        self.assertEqual(
            ReputationCheck(None).evaluate(PolicyContext(_event())).status, UNAVAILABLE
        )

    def test_mapping_record_and_callable_provider(self) -> None:
        from postboxd.relay_policy import PolicyContext

        check = ReputationCheck(lambda did: {"score": 500}, min_score=400)
        self.assertEqual(check.evaluate(PolicyContext(_event())).status, "pass")


class TestCashuPostageCheck(unittest.TestCase):
    def test_verifies_minted_note(self) -> None:
        from postboxd.relay_policy import PolicyContext

        engine = CashuPostageEngine(live_mint_url=None)
        token = engine.mint_note(5)
        check = CashuPostageCheck(engine, min_sats=2)
        ev = _event(tags=[["cashu", token]])
        self.assertEqual(check.evaluate(PolicyContext(ev)).status, "pass")

    def test_rejects_missing_unknown_or_underfunded_token(self) -> None:
        from postboxd.relay_policy import PolicyContext

        engine = CashuPostageEngine(live_mint_url=None)
        engine.mint_note(1)
        check = CashuPostageCheck(engine, min_sats=2)
        self.assertEqual(check.evaluate(PolicyContext(_event())).status, REJECT)
        self.assertEqual(
            check.evaluate(PolicyContext(_event(tags=[["cashu", "cashuA_nope"]]))).status,
            REJECT,
        )
        token = next(iter(engine.unspent_notes))
        self.assertEqual(
            check.evaluate(PolicyContext(_event(tags=[["postage", token]]))).status, REJECT
        )

    def test_no_engine_is_unavailable_and_required_fails_closed(self) -> None:
        from postboxd.relay_policy import PolicyContext

        check = CashuPostageCheck(None)
        self.assertEqual(check.evaluate(PolicyContext(_event())).status, UNAVAILABLE)
        decision = RelayPolicy([CashuPostageCheck(None, required=True)]).evaluate(_event())
        self.assertFalse(decision.allowed)
        self.assertIn("unavailable", decision.reason)

    def test_engine_exception_is_unavailable_not_crash(self) -> None:
        from postboxd.relay_policy import PolicyContext

        class Broken:
            def verify_note(self, token, min_sats):
                raise RuntimeError("mint down")

        result = CashuPostageCheck(Broken()).evaluate(
            PolicyContext(_event(tags=[["cashu", "tok"]]))
        )
        self.assertEqual(result.status, UNAVAILABLE)


class TestQuotaCheck(unittest.TestCase):
    def test_event_quota_rejects_and_per_did_isolates(self) -> None:
        quota = RelayQuota(max_events_per_did=2)
        ev = _event()
        for _ in range(2):
            self.assertTrue(quota.check("did:a", 10)[0])
            quota.record("did:a", 10)
        ok, reason = quota.check("did:a", 10)
        self.assertFalse(ok)
        self.assertIn("quota exceeded", reason)
        self.assertTrue(quota.check("did:b", 10)[0])

    def test_byte_quota_and_release(self) -> None:
        quota = RelayQuota(max_events_per_did=10, max_bytes_per_did=25)
        quota.record("did:a", 20)
        self.assertFalse(quota.check("did:a", 10)[0])
        quota.release("did:a", 20)
        self.assertEqual(quota.usage("did:a"), (0, 0))
        self.assertTrue(quota.check("did:a", 10)[0])

    def test_tracked_dids_are_bounded(self) -> None:
        quota = RelayQuota(max_tracked_dids=3)
        for n in range(10):
            quota.record(f"did:{n}", 1)
        self.assertLessEqual(len(quota), 3)
        self.assertEqual(quota.usage("did:0"), (0, 0))
        self.assertEqual(quota.usage("did:9"), (1, 1))

    def test_policy_commit_and_release(self) -> None:
        quota = RelayQuota(max_events_per_did=2)
        policy = RelayPolicy([QuotaCheck(quota)])
        ev = _event()
        self.assertTrue(policy.evaluate(ev).allowed)
        policy.commit(ev)
        policy.commit(ev)
        self.assertFalse(policy.evaluate(ev).allowed)
        policy.release(ev)
        self.assertTrue(policy.evaluate(ev).allowed)

    def test_non_serialisable_event_rejected(self) -> None:
        from postboxd.relay_policy import PolicyContext

        result = QuotaCheck(RelayQuota()).evaluate(PolicyContext(_event(content=object())))
        self.assertEqual(result.status, REJECT)


class TestRspamdAdapter(unittest.TestCase):
    def _adapter(self, response: HttpResponse, **kwargs) -> tuple[RspamdAdapter, MockHTTPClient]:
        client = MockHTTPClient([response])
        adapter = RspamdAdapter("http://rspamd.local:11333/", http_client=client, **kwargs)
        return adapter, client

    def test_pass_low_score(self) -> None:
        adapter, client = self._adapter(
            HttpResponse(200, json.dumps({"score": 1.5, "action": "no action"}).encode())
        )
        result = adapter.scan("hello", sender="a@b.mimp", recipients=["c@d.mimp"], ip="1.2.3.4")
        self.assertEqual(result.status, "pass")
        req = client.requests[0]
        self.assertEqual(req.method, "POST")
        self.assertTrue(req.url.startswith("http://rspamd.local:11333/checkv2?"))
        self.assertIn("from=a%40b.mimp", req.url)
        self.assertEqual(req.body, b"hello")

    def test_reject_high_score_or_action(self) -> None:
        adapter, _ = self._adapter(
            HttpResponse(200, json.dumps({"score": 20, "action": "add header"}).encode())
        )
        self.assertEqual(adapter.scan("x").status, REJECT)
        adapter, _ = self._adapter(
            HttpResponse(200, json.dumps({"score": 1, "action": "reject"}).encode())
        )
        self.assertEqual(adapter.scan("x").status, REJECT)

    def test_http_error_is_unavailable_or_fail_closed(self) -> None:
        adapter, _ = self._adapter(HttpResponse(500, b"boom"))
        self.assertEqual(adapter.scan("x").status, UNAVAILABLE)
        adapter, _ = self._adapter(HttpResponse(500, b"boom"), fail_closed=True)
        self.assertEqual(adapter.scan("x").status, REJECT)

    def test_garbage_body_is_unavailable(self) -> None:
        for body in (b"not json", b"[]", b'{"score": "NaN?"}', b'{"score": true}'):
            adapter, _ = self._adapter(HttpResponse(200, body))
            self.assertEqual(adapter.scan("x").status, UNAVAILABLE, body)

    def test_transport_exception_is_unavailable(self) -> None:
        def boom(request):
            raise OSError("connection refused")

        adapter = RspamdAdapter("http://rspamd.local", http_client=boom)
        self.assertEqual(adapter.scan("x").status, UNAVAILABLE)

    def test_policy_check_uses_event_content(self) -> None:
        from postboxd.relay_policy import PolicyContext

        client = MockHTTPClient([HttpResponse(200, b'{"score": 0, "action": "no action"}')])
        check = RspamdCheck(RspamdAdapter("http://rspamd.local", http_client=client))
        ev = _event(content="body", tags=[["from", "s@x.mimp"], ["p", "r@y.mimp"]])
        self.assertEqual(check.evaluate(PolicyContext(ev, ip="9.9.9.9")).status, "pass")
        self.assertEqual(client.requests[0].body, b"body")


class TestCrowdSecAdapter(unittest.TestCase):
    def test_decision_blocks_with_421(self) -> None:
        body = json.dumps([{"scope": "Ip", "type": "ban", "value": "1.2.3.4"}]).encode()
        client = MockHTTPClient([HttpResponse(200, body)])
        adapter = CrowdSecAdapter("http://crowdsec:8080", http_client=client, api_key="k")
        self.assertTrue(adapter.is_blocked("1.2.3.4"))
        req = client.requests[0]
        self.assertEqual(req.method, "GET")
        self.assertIn("/v1/decisions?ip=1.2.3.4", req.url)
        self.assertIn(("X-Api-Key", "k"), req.headers)

    def test_no_decision_passes(self) -> None:
        for body in (b"null", b"[]"):
            client = MockHTTPClient([HttpResponse(200, body)])
            adapter = CrowdSecAdapter(http_client=client)
            self.assertFalse(adapter.is_blocked("1.2.3.4"))

    def test_errors_are_unavailable(self) -> None:
        for response in (HttpResponse(500, b"err"), HttpResponse(200, b"garbage"), HttpResponse(200, b"{}")):
            adapter = CrowdSecAdapter(http_client=MockHTTPClient([response]))
            self.assertFalse(adapter.is_blocked("1.2.3.4"))

    def test_check_requires_ip_and_attaches_421(self) -> None:
        from postboxd.relay_policy import PolicyContext

        blocked = CrowdSecAdapter(
            http_client=MockHTTPClient(
                [HttpResponse(200, json.dumps([{"type": "ban"}]).encode())]
            )
        )
        check = CrowdSecCheck(blocked)
        result = check.evaluate(PolicyContext(_event(), ip="1.2.3.4"))
        self.assertEqual(result.status, REJECT)
        self.assertEqual(result.status_code, 421)
        self.assertEqual(
            check.evaluate(PolicyContext(_event(), ip=None)).status, UNAVAILABLE
        )


class TestRelayPolicyComposition(unittest.TestCase):
    def test_short_circuits_on_first_rejection(self) -> None:
        calls: list[str] = []

        class Probe:
            name = "probe"
            required = False

            def __init__(self, label, verdict):
                self.label = label
                self.verdict = verdict

            def evaluate(self, ctx):
                calls.append(self.label)
                return self.verdict

        from postboxd.relay_policy import CheckResult

        policy = RelayPolicy([
            Probe("first", CheckResult.ok("first")),
            Probe("second", CheckResult.reject("second", "nope")),
            Probe("third", CheckResult.ok("third")),
        ])
        decision = policy.evaluate(_event())
        self.assertFalse(decision.allowed)
        self.assertEqual(calls, ["first", "second"])
        self.assertEqual(len(decision.results), 2)
        self.assertEqual(decision.as_tuple(), (False, "nope"))

    def test_check_exception_becomes_unavailable(self) -> None:
        class Exploding:
            name = "boom"
            required = False

            def evaluate(self, ctx):
                raise ValueError("bad input")

        decision = RelayPolicy([Exploding()]).evaluate(_event())
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.results[0].status, UNAVAILABLE)
        required = Exploding()
        required.required = True
        self.assertFalse(RelayPolicy([required]).evaluate(_event()).allowed)

    def test_callable_compatibility(self) -> None:
        policy = RelayPolicy([PoWCheck(min_bits=1)])
        ok, reason = policy(_event(id=_id_with_bits(4)))
        self.assertTrue(ok, reason)


class TestRelayIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.hal = HardwareEnclaveHAL(
            handle="mm9", enclave_profile="TPM2.0", org_domain="dirgha.mail"
        )

    def _signed(self, created_at: int = 1_700_000_000, content: str = "x", kind: int = 1059):
        ev = {
            "pubkey": self.hal.nostr_pub_hex,
            "created_at": created_at,
            "kind": kind,
            "tags": [],
            "content": content,
        }
        ev["id"] = compute_event_id(ev)
        ev["sig"] = curve_sign(self.hal._nostr_priv, ev["id"], "secp256k1")
        return ev

    def _mined(self, bits: int, *, content: str = "mined", kind: int = 1059):
        for created_at in range(1_700_000_000, 1_700_000_500):
            ev = self._signed(created_at, content, kind)
            if event_id_bits(ev) >= bits:
                return ev
        self.fail("could not mine a low-difficulty test event")

    def test_policy_rejects_and_accepts_over_the_wire(self) -> None:
        relay = LocalNostrRelayServer("127.0.0.1", 0, policy=RelayPolicy([PoWCheck(min_bits=4)]))
        host, port = relay.start()
        try:
            client = NostrRelayClient(host, port)
            weak = None
            for created_at in range(1_700_100_000, 1_700_100_100):
                candidate = self._signed(created_at, "weak")
                if event_id_bits(candidate) < 4:
                    weak = candidate
                    break
            self.assertIsNotNone(weak, "could not find a below-threshold test event")
            ok, reason = client.publish_event(weak)
            self.assertFalse(ok)
            self.assertIn("policy", reason)
            ok, reason = client.publish_event(self._mined(4))
            self.assertTrue(ok, reason)
            self.assertEqual(len(client.query("q", {"kinds": [1059]})), 1)
        finally:
            relay.stop()

    def test_quota_integration_and_replaceable_release(self) -> None:
        quota = RelayQuota(max_events_per_did=3)
        relay = LocalNostrRelayServer(
            "127.0.0.1", 0, policy=RelayPolicy([QuotaCheck(quota)])
        )
        try:
            plain = self._signed(kind=1059)
            self.assertTrue(relay.ingest_event(plain)[0])
            replaceable_a = self._signed(created_at=1_700_000_010, kind=10051)
            self.assertTrue(relay.ingest_event(replaceable_a)[0])
            replaceable_b = self._signed(created_at=1_700_000_011, kind=10051)
            self.assertTrue(relay.ingest_event(replaceable_b)[0])
            # Replacement released the old event: usage stays at 2 live events.
            events, _bytes = quota.usage(self.hal.nostr_pub_hex)
            self.assertEqual(events, 2)
            extra = self._signed(created_at=1_700_000_012, content="extra")
            self.assertTrue(relay.ingest_event(extra)[0])
            over = self._signed(created_at=1_700_000_013, content="over")
            ok, reason = relay.ingest_event(over)
            self.assertFalse(ok)
            self.assertIn("quota exceeded", reason)
        finally:
            relay.stop()

    def test_admission_429_and_421(self) -> None:
        clock = FakeClock()
        admission = AdmissionController(
            did_limiter=TokenBucketLimiter(rate=0.001, burst=1.0, clock=clock),
            ip_limiter=TokenBucketLimiter(rate=100.0, burst=100.0, clock=clock),
        )
        relay = LocalNostrRelayServer("127.0.0.1", 0, admission=admission)
        try:
            first = self._signed(created_at=1_700_000_020)
            second = self._signed(created_at=1_700_000_021)
            self.assertTrue(relay.ingest_event(first)[0])
            limited = relay.ingest_event_ex(second, ip="127.0.0.1")
            self.assertEqual((limited.allowed, limited.status_code), (False, 429))
            self.assertIn("rate-limited", limited.reason)
            self.assertGreater(limited.retry_after, 0)
            admission.block(self.hal.nostr_pub_hex)
            banned = relay.ingest_event_ex(self._signed(created_at=1_700_000_022), ip="127.0.0.1")
            self.assertEqual((banned.allowed, banned.status_code), (False, 421))
            self.assertIn("blocked", banned.reason)
        finally:
            relay.stop()

    def test_websocket_handshake_429_with_retry_after(self) -> None:
        clock = FakeClock()
        ip_limiter = TokenBucketLimiter(rate=0.001, burst=1.0, clock=clock)
        admission = AdmissionController(ip_limiter=ip_limiter)
        relay = LocalNostrRelayServer("127.0.0.1", 0, admission=admission)
        host, port = relay.start()
        try:
            self.assertTrue(ip_limiter.allow("127.0.0.1"))  # exhaust the single token
            with socket.create_connection((host, port), timeout=5) as sock:
                sock.sendall(
                    b"GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n"
                    b"Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
                )
                response = sock.recv(4096).decode("ascii", errors="replace")
            self.assertIn("429 Too Many Requests", response)
            self.assertIn("Retry-After:", response)
        finally:
            relay.stop()

    def test_websocket_handshake_421_for_blocked_ip(self) -> None:
        admission = AdmissionController(blocked_ips=["127.0.0.1"])
        relay = LocalNostrRelayServer("127.0.0.1", 0, admission=admission)
        host, port = relay.start()
        try:
            with socket.create_connection((host, port), timeout=5) as sock:
                sock.sendall(
                    b"GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n"
                    b"Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
                )
                response = sock.recv(4096).decode("ascii", errors="replace")
            self.assertIn("421 Misdirected Request", response)
        finally:
            relay.stop()


if __name__ == "__main__":
    unittest.main()
