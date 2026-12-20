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

import math
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable
from dataclasses import dataclass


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


@dataclass(frozen=True)
class AdmissionDecision:
    """Outcome of an admission check, including the HTTP status to surface.

    ``status_code`` is ``429`` for rate limiting (with ``retry_after`` seconds)
    and ``421`` for a banned/blocked DID or address, so callers can emit
    ``Retry-After`` headers or NIP-01 ``rate-limited:`` / ``blocked:`` reasons.
    """

    allowed: bool
    status_code: int | None = None
    reason: str = ""
    retry_after: float = 0.0

    def headers(self) -> dict[str, str]:
        """HTTP headers to send with this decision (``Retry-After`` on 429)."""
        if self.status_code == 429:
            return {"Retry-After": str(max(1, math.ceil(self.retry_after)))}
        return {}

    def http_status_line(self) -> str | None:
        """HTTP status line text for 429/421, or ``None`` when allowed."""
        if self.status_code == 429:
            return "429 Too Many Requests"
        if self.status_code == 421:
            return "421 Misdirected Request"
        return None


class AdmissionController:
    """Per-DID + per-IP admission control on top of :class:`TokenBucketLimiter`.

    Two independent token buckets (either may be ``None``) isolate senders:
    one keyed by DID, one by client address. A bounded LRU blocklist answers
    ``421`` for banned DIDs/addresses; exhausted buckets answer ``429`` with a
    ``Retry-After`` estimate. The key tables are bounded by the limiters and
    the blocklist, so attacker-chosen keys cannot grow memory without limit.
    """

    def __init__(
        self,
        did_limiter: TokenBucketLimiter | None = None,
        ip_limiter: TokenBucketLimiter | None = None,
        *,
        blocked_dids: Iterable[str] = (),
        blocked_ips: Iterable[str] = (),
        max_blocked: int = 4096,
    ) -> None:
        if max_blocked <= 0:
            raise ValueError("max_blocked must be positive")
        self.did_limiter = did_limiter
        self.ip_limiter = ip_limiter
        self.max_blocked = int(max_blocked)
        self._blocked: OrderedDict[tuple[str, str], None] = OrderedDict()
        for did in blocked_dids:
            self.block(did, kind="did")
        for ip in blocked_ips:
            self.block(ip, kind="ip")

    def block(self, key: str, *, kind: str = "did") -> None:
        """Ban ``key`` (DID or IP); oldest bans are evicted past ``max_blocked``."""
        if kind not in ("did", "ip"):
            raise ValueError("kind must be 'did' or 'ip'")
        entry = (kind, str(key))
        self._blocked[entry] = None
        self._blocked.move_to_end(entry)
        while len(self._blocked) > self.max_blocked:
            self._blocked.popitem(last=False)

    def unblock(self, key: str, *, kind: str = "did") -> bool:
        entry = (kind, str(key))
        if entry not in self._blocked:
            return False
        del self._blocked[entry]
        return True

    def is_blocked(self, key: str, *, kind: str = "did") -> bool:
        return (kind, str(key)) in self._blocked

    def __len__(self) -> int:
        return len(self._blocked)

    def admit(self, *, did: str | None = None, ip: str | None = None, cost: float = 1.0) -> AdmissionDecision:
        """Consume one (or ``cost``) token for DID and IP; return the decision."""
        did = None if did is None else str(did)
        ip = None if ip is None else str(ip)
        if did is not None and self.is_blocked(did, kind="did"):
            return AdmissionDecision(False, 421, "blocked: DID is banned")
        if ip is not None and self.is_blocked(ip, kind="ip"):
            return AdmissionDecision(False, 421, "blocked: address is banned")

        gates = [
            ("address", ip, self.ip_limiter),
            ("DID", did, self.did_limiter),
        ]
        # Check availability first so a denial on the second bucket does not
        # silently spend a token from the first.
        for label, key, limiter in gates:
            if limiter is None or key is None:
                continue
            wait = limiter.retry_after(key, cost)
            if wait > 0:
                return AdmissionDecision(
                    False, 429, f"rate-limited: {label} bucket exhausted", wait
                )
        for label, key, limiter in gates:
            if limiter is None or key is None:
                continue
            if not limiter.allow(key, cost):
                wait = limiter.retry_after(key, cost)
                return AdmissionDecision(
                    False, 429, f"rate-limited: {label} bucket exhausted", wait
                )
        return AdmissionDecision(True)
