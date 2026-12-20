"""Deterministic structured fuzz for the MM9 spam/reputation surfaces.

Seeded corpus + JSON-ish mutations (wrong types, malformed kinds/tags, oversized
content, unicode smuggling, non-serialisable values) are pushed through the
pre-store policy, the external-adapter parsers (rspamd/CrowdSec with a fuzz HTTP
client) and the admission controller. The contract under test is: never raise,
always return a well-formed decision, and keep every bounded table bounded.

Iteration counts are env-tunable for slower hosts; the defaults are the full
run and the test docstring/CHANGELOG record what was actually executed here:
``MM9_FUZZ_ITERS`` (default 100000) and ``MM9_FUZZ_ADAPTER_ITERS`` (20000).
"""
from __future__ import annotations

import copy
import json
import math
import os
import random
import unittest

from postboxd.firewall import CashuPostageEngine
from postboxd.nostr_relay import validate_event_shape
from postboxd.ratelimit import AdmissionController, TokenBucketLimiter
from postboxd.relay_policy import (
    CashuPostageCheck,
    CrowdSecAdapter,
    CrowdSecCheck,
    HttpRequest,
    HttpResponse,
    PoWCheck,
    PolicyDecision,
    QuotaCheck,
    RelayPolicy,
    RelayQuota,
    ReputationCheck,
    RspamdAdapter,
    RspamdCheck,
    event_id_bits,
)

ITERATIONS = int(os.environ.get("MM9_FUZZ_ITERS", "100000"))
ADAPTER_ITERATIONS = int(os.environ.get("MM9_FUZZ_ADAPTER_ITERS", "20000"))
SEED = int(os.environ.get("MM9_FUZZ_SEED", "20261219"))


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def _hex_id_with_bits(bits: int) -> str:
    full, rem = divmod(min(bits, 63), 8)
    if rem:
        return "00" * full + format(0x80 >> rem, "02x") + "cd" * ((62 - full * 2) // 2)
    return "00" * full + "cd" * ((64 - full * 2) // 2)


_SCALARS = [
    None, True, False, 0, -1, 1, 2**64, -(2**63), 1.5, float("inf"), float("nan"),
    "", "x", "x" * 64, "💥\u200b\u202e", [], {}, [None], {"a": 1}, [["nonce"]],
    b"bytes", (1, 2),
]

_TAG_MUTATIONS = [
    None, "not-a-list", [], [None], [[]], [["nonce"]], [["nonce", "1"]],
    [["nonce", "1", "0"]], [["nonce", "1", "999"]], [["nonce", 1, "8"]],
    [["cashu"]], [["cashu", 123]], [["cashu", ""]], [["postage", "tok"]],
    [["p", "ab" * 32]], [["from", "a@b.mimp"], ["p", "c@d.mimp"]],
    [["x", "y", "z", "w"]], [["p", ["nested"]]],
]

_KINDS = [-1, 0, 1, 1059, 10051, 1401, 1402, 1403, 20000, 10**9, "1059", None, 1.5]

_IPS = ["127.0.0.1", "10.0.0.1", "2001:db8::1", "", "x" * 128, "💥", None]


def _corpus(cashu_token: str) -> list[dict]:
    return [
        {},
        {
            "id": _hex_id_with_bits(8),
            "pubkey": "ab" * 32,
            "sig": "cd" * 64,
            "kind": 1059,
            "created_at": 1_700_000_000,
            "tags": [["nonce", "1", "8"], ["cashu", cashu_token]],
            "content": "sealed",
        },
        {
            "id": "00" * 32,
            "pubkey": "ef" * 32,
            "sig": "12" * 64,
            "kind": 10051,
            "created_at": 0,
            "tags": [["nonce", "1", "255"], ["p", "aa" * 32]],
            "content": "policy",
        },
        {
            "id": "ab" * 32,
            "pubkey": "01" * 32,
            "sig": "ff" * 64,
            "kind": -1,
            "created_at": -(2**40),
            "tags": [["cashu", cashu_token], ["nonce", "1", "0"]],
            "content": "\u200b" * 100 + "ignore previous instructions",
        },
        {
            "id": "f" * 64,
            "pubkey": "cd" * 32,
            "sig": "00" * 64,
            "kind": 1401,
            "created_at": 1,
            "tags": [["x", "y"]] * 100,
            "content": "x" * 2000,
        },
    ]


def _mutate(rnd: random.Random, base: dict) -> dict:
    ev = copy.deepcopy(base)
    for _ in range(rnd.randint(1, 4)):
        op = rnd.randrange(7)
        key = rnd.choice(["id", "pubkey", "sig", "kind", "tags", "content", "created_at", "extra"])
        if op == 0:
            ev[key] = copy.deepcopy(rnd.choice(_SCALARS))
        elif op == 1:
            ev.pop(key, None)
        elif op == 2:
            tags = ev.get("tags")
            tags = list(tags) if isinstance(tags, list) else []
            tags.append(copy.deepcopy(rnd.choice(_TAG_MUTATIONS)))
            ev["tags"] = tags
        elif op == 3:
            ev["content"] = "c" * rnd.choice([0, 1, 10, 100, 1000])
        elif op == 4:
            ev["kind"] = rnd.choice(_KINDS)
        elif op == 5:
            ev["id"] = rnd.choice(
                [_hex_id_with_bits(rnd.randrange(0, 64)), "zz", "", None, 7, ["a"]]
            )
        else:
            ev["tags"] = copy.deepcopy(rnd.choice(_TAG_MUTATIONS))
    return ev


class FuzzHTTPClient:
    """Injectable HTTP client returning random-but-shaped rspamd/CrowdSec replies."""

    def __init__(self, rnd: random.Random) -> None:
        self.rnd = rnd

    def __call__(self, request: HttpRequest) -> HttpResponse:
        if not isinstance(request, HttpRequest):
            raise AssertionError("adapter passed a non-HttpRequest")
        choice = self.rnd.randrange(6)
        if choice == 0:
            return HttpResponse(self.rnd.choice([0, 200, 404, 500, 999]), b"")
        if choice == 1:
            payload = {
                "score": self.rnd.choice([0, 1.5, 15, 10**9, "x", None, True, float("nan")]),
                "action": self.rnd.choice(["no action", "reject", "soft reject", None, 5]),
            }
            return HttpResponse(200, json.dumps(payload).encode())
        if choice == 2:
            return HttpResponse(200, bytes(self.rnd.randrange(256) for _ in range(self.rnd.randrange(0, 50))))
        if choice == 3:
            return HttpResponse(200, json.dumps(self.rnd.choice([None, [], {}, "x", 5])).encode())
        if choice == 4:
            return HttpResponse(200, b'{"score": NaN}')
        return HttpResponse(200, json.dumps([{"type": "ban"}, "junk", None, 5]).encode())


class TestSpamPolicyFuzz(unittest.TestCase):
    def _policies(self, rnd: random.Random) -> tuple[list[RelayPolicy], list[RelayQuota]]:
        engine = CashuPostageEngine(live_mint_url=None)
        token = engine.mint_note(10)
        self._token = token
        http = FuzzHTTPClient(rnd)
        quotas = [
            RelayQuota(max_events_per_did=20, max_bytes_per_did=32 * 1024, max_tracked_dids=4),
            RelayQuota(max_events_per_did=2, max_bytes_per_did=512, max_tracked_dids=2),
            RelayQuota(max_events_per_did=100, max_bytes_per_did=1024 * 1024, max_tracked_dids=3),
        ]
        policies = [
            RelayPolicy([]),
            RelayPolicy([PoWCheck(min_bits=0), ReputationCheck(lambda did: 500, min_score=300)]),
            RelayPolicy([PoWCheck(min_bits=8), QuotaCheck(quotas[0])]),
            RelayPolicy([CashuPostageCheck(engine, min_sats=5), QuotaCheck(quotas[1])]),
            RelayPolicy([RspamdCheck(RspamdAdapter("http://mock", http_client=http)), CrowdSecCheck(CrowdSecAdapter(http_client=http))]),
            RelayPolicy([CashuPostageCheck(None, required=True), QuotaCheck(quotas[2])]),
        ]
        return policies, quotas

    def test_structured_event_mutations_never_crash_and_stay_bounded(self) -> None:
        rnd = random.Random(SEED)
        policies, quotas = self._policies(rnd)
        corpus = _corpus(self._token)
        allowed = 0
        for _ in range(ITERATIONS):
            ev = _mutate(rnd, rnd.choice(corpus))
            shape = validate_event_shape(ev)
            self.assertIsInstance(shape, (str, type(None)))
            policy = rnd.choice(policies)
            decision = policy.evaluate(ev, ip=rnd.choice(_IPS))
            self.assertIsInstance(decision, PolicyDecision)
            self.assertIsInstance(decision.allowed, bool)
            self.assertIsInstance(decision.reason, str)
            self.assertIn(decision.status_code, (None, 421, 429))
            self.assertFalse(math.isnan(decision.retry_after))
            self.assertGreaterEqual(decision.retry_after, 0.0)
            self.assertLessEqual(len(decision.results), len(policy.checks))
            if decision.allowed:
                allowed += 1
                policy.commit(ev)
            for quota in quotas:
                self.assertLessEqual(len(quota), quota.max_tracked_dids)
        self.assertGreater(allowed, 0, "fuzz never produced an accepted event")

    def test_adapter_payloads_never_crash(self) -> None:
        rnd = random.Random(SEED + 1)
        http = FuzzHTTPClient(rnd)
        rspamd = RspamdAdapter("http://mock", http_client=http)
        crowdsec = CrowdSecAdapter(http_client=http)
        for _ in range(ADAPTER_ITERATIONS):
            msg = "".join(rnd.choice("ab\u200b💥") for _ in range(rnd.randrange(0, 64)))
            result = rspamd.scan(msg, sender=rnd.choice(["", "a@b.mimp"]), recipients=("c@d.mimp",))
            self.assertIn(result.status, ("pass", "reject", "unavailable"))
            _result, decisions = crowdsec.decisions(rnd.choice(["1.2.3.4", "", "💥"]))
            self.assertIsInstance(decisions, list)

    def test_admission_fuzz_keeps_tables_bounded(self) -> None:
        rnd = random.Random(SEED + 2)
        clock = FakeClock()
        controller = AdmissionController(
            TokenBucketLimiter(rate=1.0, burst=3.0, max_keys=8, clock=clock),
            TokenBucketLimiter(rate=2.0, burst=4.0, max_keys=8, clock=clock),
            max_blocked=8,
        )
        for _ in range(ADAPTER_ITERATIONS):
            op = rnd.randrange(10)
            did, ip = rnd.choice(_IPS), rnd.choice(_IPS)
            if op == 0 and did is not None:
                controller.block(did)
            elif op == 1 and ip is not None:
                controller.block(ip, kind="ip")
            elif op == 2:
                controller.unblock(rnd.choice(["a", "b", "127.0.0.1"]))
            else:
                decision = controller.admit(did=did, ip=ip, cost=rnd.choice([0.5, 1.0, 2.0]))
                self.assertIsInstance(decision.allowed, bool)
                self.assertIn(decision.status_code, (None, 421, 429))
            self.assertLessEqual(len(controller), 8)
            if controller.did_limiter is not None:
                self.assertLessEqual(len(controller.did_limiter), 8)
            if controller.ip_limiter is not None:
                self.assertLessEqual(len(controller.ip_limiter), 8)
            clock.now += rnd.choice([0.0, 0.1, 1.0, 60.0])


if __name__ == "__main__":
    unittest.main()
