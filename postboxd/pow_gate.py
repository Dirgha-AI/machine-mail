"""Hashcash proof-of-work gate: one-time challenges with adaptive difficulty.

Design ported from BaseSecrete/active_hashcash (MIT): a server issues a
one-time stamp, the client must find a nonce whose SHA-256 has ``bits``
leading zero bits, and the server verifies it cheaply and remembers it so a
stamp cannot be replayed. Difficulty rises with the requester's recent
request count so floods get progressively more expensive for the attacker
while an occasional legitimate sender pays almost nothing.

Stamp format (Hashcash v1 style)::

    1:<bits>:<date>:<resource>:<ext>:<rand>:<counter>

See docs/20-SPAM-AND-DDOS-DEFENSE.md (layer L2) and docs/23-PUBLIC-INFRASTRUCTURE.md.
"""

from __future__ import annotations

import hashlib
import math
import secrets
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass

MAX_AGE_SECONDS = 3600


def leading_zero_bits(digest: bytes) -> int:
    """Count leading zero bits in a byte string."""
    count = 0
    for byte in digest:
        if byte == 0:
            count += 8
            continue
        count += 8 - byte.bit_length()
        break
    return count


def mint_stamp(
    resource: str,
    bits: int,
    *,
    date: int | None = None,
    rand: str | None = None,
    ext: str = "",
    max_iters: int | None = None,
) -> str:
    """Solve a Hashcash stamp for ``resource`` with ``bits`` leading zero bits."""
    if bits < 1 or bits > 32:
        raise ValueError("bits must be between 1 and 32")
    date = int(time.time()) if date is None else int(date)
    rand = secrets.token_hex(8) if rand is None else rand
    prefix = f"1:{bits}:{date}:{resource}:{ext}:{rand}:"
    limit = max_iters if max_iters is not None else (1 << (bits + 4))
    for counter in range(limit):
        stamp = f"{prefix}{counter}"
        if leading_zero_bits(hashlib.sha256(stamp.encode("utf-8")).digest()) >= bits:
            return stamp
    raise RuntimeError(f"no stamp found within {limit} iterations (bits={bits})")


def verify_stamp(
    stamp: str,
    *,
    resource: str | None = None,
    min_bits: int = 1,
    now: int | None = None,
    max_age: int = MAX_AGE_SECONDS,
) -> bool:
    """Cheaply verify a Hashcash stamp: format, difficulty, resource, age."""
    parts = stamp.split(":")
    if len(parts) != 7 or parts[0] != "1":
        return False
    try:
        bits = int(parts[1])
        date = int(parts[2])
    except ValueError:
        return False
    if bits < min_bits:
        return False
    if resource is not None and parts[3] != resource:
        return False
    now = int(time.time()) if now is None else int(now)
    if date > now + 300 or now - date > max_age:
        return False
    return leading_zero_bits(hashlib.sha256(stamp.encode("utf-8")).digest()) >= bits


@dataclass
class _Issued:
    stamp_prefix: str
    bits: int
    expires_at: float


class HashcashGate:
    """Issue-once / verify-once PoW gate with adaptive difficulty.

    ``difficulty_for(key)`` starts at ``base_bits`` and adds one bit per
    doubling of the requester's request count inside ``window_seconds`` (capped
    at ``max_bits``), mirroring active_hashcash's adaptive scheme.
    """

    def __init__(
        self,
        base_bits: int = 12,
        max_bits: int = 28,
        window_seconds: float = 60.0,
        ttl_seconds: float = 300.0,
        max_tracked_keys: int = 4096,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not (1 <= base_bits <= max_bits <= 32):
            raise ValueError("need 1 <= base_bits <= max_bits <= 32")
        self.base_bits = base_bits
        self.max_bits = max_bits
        self.window_seconds = window_seconds
        self.ttl_seconds = ttl_seconds
        self.max_tracked_keys = max_tracked_keys
        self._clock = clock
        self._requests: dict[str, deque[float]] = {}
        self._issued: dict[str, _Issued] = {}
        self._spent: set[str] = set()

    def difficulty_for(self, key: str) -> int:
        now = self._clock()
        recent = self._requests.setdefault(key, deque())
        while recent and now - recent[0] > self.window_seconds:
            recent.popleft()
        recent.append(now)
        if len(self._requests) > self.max_tracked_keys:
            # Drop the oldest tracked key (dict preserves insertion order).
            self._requests.pop(next(iter(self._requests)))
        count = len(recent)
        extra = int(math.floor(math.log2(count))) if count > 1 else 0
        return min(self.max_bits, self.base_bits + extra)

    def issue(self, key: str, resource: str) -> dict[str, object]:
        """Create a challenge for ``key``; the client must mint a stamp for it."""
        bits = self.difficulty_for(key)
        date = int(self._clock())
        rand = secrets.token_hex(8)
        prefix = f"1:{bits}:{date}:{resource}::"
        challenge = f"{prefix}{rand}:"  # client appends the counter
        expires_at = self._clock() + self.ttl_seconds
        self._issued[challenge] = _Issued(prefix, bits, expires_at)
        self._prune_issued()
        return {"challenge": challenge, "bits": bits, "resource": resource}

    def verify_and_spend(self, key: str, stamp: str, resource: str) -> bool:
        """Verify a stamp issued for ``key``/``resource`` and burn it (one-time)."""
        if stamp in self._spent or not stamp.startswith("1:"):
            return False
        challenge_prefix = stamp.rsplit(":", 1)[0] + ":"
        issued = self._issued.get(challenge_prefix)
        if issued is None or issued.expires_at < self._clock():
            return False
        if not verify_stamp(stamp, resource=resource, min_bits=issued.bits, now=int(self._clock())):
            return False
        self._issued.pop(challenge_prefix, None)
        self._spent.add(stamp)
        return True

    def _prune_issued(self) -> None:
        now = self._clock()
        expired = [k for k, v in self._issued.items() if v.expires_at < now]
        for k in expired:
            self._issued.pop(k, None)
