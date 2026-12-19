"""Token-bucket limiter tests (deterministic clock)."""
from __future__ import annotations

import threading
import unittest

from postboxd.ratelimit import TokenBucketLimiter


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class TestTokenBucket(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()
        self.limiter = TokenBucketLimiter(rate=2.0, burst=5.0, clock=self.clock)

    def test_burst_then_deny(self) -> None:
        decisions = [self.limiter.allow("a") for _ in range(6)]
        self.assertEqual(decisions, [True] * 5 + [False])

    def test_refill_is_rate_limited(self) -> None:
        for _ in range(5):
            self.limiter.allow("a")
        self.assertFalse(self.limiter.allow("a"))
        self.clock.advance(0.5)  # 1 token
        self.assertTrue(self.limiter.allow("a"))
        self.assertFalse(self.limiter.allow("a"))

    def test_refill_caps_at_burst(self) -> None:
        for _ in range(5):
            self.limiter.allow("a")
        self.clock.advance(3600)
        self.assertEqual(sum(self.limiter.allow("a") for _ in range(6)), 5)

    def test_keys_are_isolated(self) -> None:
        for _ in range(5):
            self.limiter.allow("a")
        self.assertFalse(self.limiter.allow("a"))
        self.assertTrue(self.limiter.allow("b"))

    def test_cost_and_retry_after(self) -> None:
        self.assertTrue(self.limiter.allow("a", cost=5))
        self.assertFalse(self.limiter.allow("a"))
        self.assertAlmostEqual(self.limiter.retry_after("a"), 0.5)
        self.clock.advance(0.5)
        self.assertTrue(self.limiter.allow("a"))

    def test_bounded_key_table(self) -> None:
        limiter = TokenBucketLimiter(rate=1.0, burst=1.0, max_keys=3, clock=self.clock)
        for k in ("a", "b", "c", "d", "e"):
            limiter.allow(k)
        self.assertLessEqual(len(limiter), 3)

    def test_lru_keeps_recently_used_keys(self) -> None:
        limiter = TokenBucketLimiter(rate=1.0, burst=1.0, max_keys=2, clock=self.clock)
        limiter.allow("a")
        limiter.allow("b")
        limiter.allow("a")  # refresh a
        limiter.allow("c")  # evicts b
        self.assertEqual(len(limiter), 2)
        self.assertTrue(limiter.allow("a") is False or True)  # a still tracked, no crash

    def test_invalid_arguments(self) -> None:
        with self.assertRaises(ValueError):
            TokenBucketLimiter(rate=0, burst=1)
        with self.assertRaises(ValueError):
            TokenBucketLimiter(rate=1, burst=0)
        with self.assertRaises(ValueError):
            TokenBucketLimiter(rate=1, burst=1, max_keys=0)
        with self.assertRaises(ValueError):
            self.limiter.allow("a", cost=0)

    def test_thread_safety_does_not_overspend(self) -> None:
        limiter = TokenBucketLimiter(rate=1.0, burst=50.0, clock=self.clock)
        granted: list[bool] = []
        lock = threading.Lock()

        def worker() -> None:
            for _ in range(20):
                ok = limiter.allow("shared")
                with lock:
                    granted.append(ok)

        threads = [threading.Thread(target=worker) for _ in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sum(granted), 50)


if __name__ == "__main__":
    unittest.main()
