"""Token-bucket rate limiting for loopback and relay servers (L0 defense).

Every server in postboxd can be flooded by a local misbehaving process or, when
bound to a non-loopback host, by the network. This module supplies a small,
thread-safe, stdlib-only limiter with:

- sustained + burst control (classic token bucket),
- per-key isolation (IP, DID, connection id),
- a bounded key table (LRU eviction) so attacker-chosen keys cannot exhaust memory,
- an injectable clock for deterministic tests,
- ``retry_after`` so handlers can send ``Retry-After`` / 429 / 421 responses.

See docs/20-SPAM-AND-DDOS-DEFENSE.md (layer L0).
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from collections.abc import Callable


class TokenBucketLimiter:
    """Thread-safe multi-key token bucket.

    ``rate`` tokens per second are added, up to ``burst`` per key. ``allow(key)``
    consumes one token (or ``cost``) when available.
    """

    def __init__(
        self,
        rate: float,
        burst: float,
        max_keys: int = 4096,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if rate <= 0 or burst <= 0:
            raise ValueError("rate and burst must be positive")
        if max_keys <= 0:
            raise ValueError("max_keys must be positive")
        self.rate = float(rate)
        self.burst = float(burst)
        self.max_keys = int(max_keys)
        self._clock = clock
        self._lock = threading.Lock()
        # key -> (tokens, last_refill_time)
        self._buckets: OrderedDict[str, tuple[float, float]] = OrderedDict()

    def _refill(self, key: str, now: float) -> tuple[float, float]:
        tokens, last = self._buckets.get(key, (self.burst, now))
        tokens = min(self.burst, tokens + (now - last) * self.rate)
        return tokens, now

    def allow(self, key: str, cost: float = 1.0) -> bool:
        """Consumes ``cost`` tokens for ``key`` if available; returns the decision."""
        if cost <= 0:
            raise ValueError("cost must be positive")
        with self._lock:
            now = self._clock()
            tokens, last = self._refill(key, now)
            allowed = tokens >= cost
            self._buckets[key] = (tokens - cost if allowed else tokens, last)
            self._buckets.move_to_end(key)
            self._evict()
            return allowed

    def retry_after(self, key: str, cost: float = 1.0) -> float:
        """Seconds until ``cost`` tokens would be available for ``key`` (0 if now)."""
        with self._lock:
            tokens, _ = self._refill(key, self._clock())
        missing = cost - tokens
        return 0.0 if missing <= 0 else missing / self.rate

    def _evict(self) -> None:
        while len(self._buckets) > self.max_keys:
            self._buckets.popitem(last=False)

    def __len__(self) -> int:
        with self._lock:
            return len(self._buckets)
