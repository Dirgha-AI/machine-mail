"""Pre-store relay policy, per-DID quotas and external spam-signal adapters.

The relay validates an event's shape, id and signature before this module runs
(see :mod:`postboxd.nostr_relay`). A :class:`RelayPolicy` then evaluates an
ordered list of pluggable checks *before* the event is stored and returns a
:class:`PolicyDecision` with a machine-readable rejection reason:

- :class:`PoWCheck` - NIP-13 proof of work: enough leading zero bits in the
  event id, optionally honouring (and never trusting below the minimum) the
  difficulty committed in a ``["nonce", ..., "<target>"]`` tag.
- :class:`CashuPostageCheck` - Cashu postage token from an event tag, verified
  through an existing :class:`~postboxd.firewall.CashuPostageEngine`. When no
  engine is configured the check reports an honest ``unavailable`` instead of
  pretending to verify anything.
- :class:`ReputationCheck` - sender score (0..1000) from an injected provider,
  e.g. the local TrustGrid ledger's ``get_or_init_sender`` record.
- :class:`QuotaCheck` - per-DID event/byte quotas backed by :class:`RelayQuota`.
- :class:`RspamdCheck` / :class:`CrowdSecCheck` - external rspamd scoring and
  CrowdSec decisions through injectable HTTP clients. Neither daemon is bundled
  or imported: tests use mock HTTP clients, deployments point them at a sidecar.

Failures are explicit: a check that raises becomes ``unavailable`` (never a
relay crash), a required unavailable check rejects, and an optional one is
skipped with its note recorded in the decision. Nothing here performs network
I/O unless an adapter is configured with a URL and its default client.
"""

from __future__ import annotations

import json
import math
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from .pow_gate import leading_zero_bits

PASS = "pass"
REJECT = "reject"
UNAVAILABLE = "unavailable"

# NIP-01 machine-readable OK-message prefixes for rejected events.
REASON_PREFIX = {
    421: "blocked:",
    429: "rate-limited:",
}


@dataclass(frozen=True)
class CheckResult:
    """Verdict from one policy check."""

    check: str
    status: str
    reason: str = ""
    status_code: int | None = None
    retry_after: float = 0.0

    @classmethod
    def ok(cls, check: str, note: str = "") -> CheckResult:
        return cls(check, PASS, note)

    @classmethod
    def reject(
        cls,
        check: str,
        reason: str,
        *,
        status_code: int | None = None,
        retry_after: float = 0.0,
    ) -> CheckResult:
        return cls(check, REJECT, reason, status_code, retry_after)

    @classmethod
    def unavailable(cls, check: str, reason: str) -> CheckResult:
        return cls(check, UNAVAILABLE, reason)


@dataclass(frozen=True)
class PolicyDecision:
    """Overall pre-store decision: allowed only when no required check fails."""

    allowed: bool
    reason: str = ""
    status_code: int | None = None
    retry_after: float = 0.0
    results: tuple[CheckResult, ...] = ()

    def as_tuple(self) -> tuple[bool, str]:
        """Backward-compatible ``(allowed, reason)`` for the relay policy hook."""
        return self.allowed, self.reason

    def reason_with_prefix(self) -> str:
        """Reason prefixed with the NIP-01 machine token for 429/421 decisions."""
        if not self.reason:
            return ""
        prefix = REASON_PREFIX.get(self.status_code or 0)
        if prefix and not self.reason.startswith(prefix):
            return f"{prefix} {self.reason}"
        return self.reason


@dataclass(frozen=True)
class PolicyContext:
    """Inputs a check may inspect; ``did`` defaults to the event pubkey."""

    event: Mapping[str, Any]
    ip: str | None = None
    did: str | None = None

    def __post_init__(self) -> None:
        if self.did is None:
            pubkey = self.event.get("pubkey") if isinstance(self.event, Mapping) else None
            object.__setattr__(self, "did", pubkey if isinstance(pubkey, str) else None)


class PolicyCheck:
    """Base class for a pluggable pre-store check.

    ``required`` checks reject when they report ``unavailable`` (fail closed);
    optional checks are skipped with their note recorded. ``status_code`` is
    the HTTP-style status attached when this check rejects (e.g. 421).
    """

    name = "check"
    required = False
    status_code: int | None = None

    def evaluate(self, ctx: PolicyContext) -> CheckResult:  # pragma: no cover - interface
        raise NotImplementedError

    def commit(self, event: Mapping[str, Any]) -> None:
        """Called by the relay after the event was stored (accounting hooks)."""

    def release(self, event: Mapping[str, Any]) -> None:
        """Called when a stored event is replaced or deleted (accounting hooks)."""


# ---------------------------------------------------------------------------
# Event helpers (defensive: every field may be missing or the wrong type)
# ---------------------------------------------------------------------------

def event_id_bits(event: Mapping[str, Any]) -> int | None:
    """Leading zero bits of a well-formed 64-hex event id, else ``None``."""
    ev_id = event.get("id")
    if not isinstance(ev_id, str) or len(ev_id) != 64:
        return None
    try:
        raw = bytes.fromhex(ev_id)
    except ValueError:
        return None
    return leading_zero_bits(raw)


def committed_pow_target(event: Mapping[str, Any]) -> int | None:
    """Target difficulty from a NIP-13 ``nonce`` tag, if present and valid."""
    tags = event.get("tags")
    if not isinstance(tags, list):
        return None
    for tag in tags:
        if isinstance(tag, list) and len(tag) >= 3 and tag[0] == "nonce":
            try:
                return int(tag[2])
            except (TypeError, ValueError):
                return None
    return None


def first_tag_value(event: Mapping[str, Any], names: Iterable[str]) -> str | None:
    """First string value of a tag whose name is in ``names``."""
    wanted = set(names)
    tags = event.get("tags")
    if not isinstance(tags, list):
        return None
    for tag in tags:
        if (
            isinstance(tag, (list, tuple))
            and len(tag) >= 2
            and isinstance(tag[0], str)
            and tag[0] in wanted
            and isinstance(tag[1], str)
            and tag[1]
        ):
            return tag[1]
    return None


def event_size_bytes(event: Mapping[str, Any]) -> int | None:
    """Canonical compact JSON size in bytes, or ``None`` if not serialisable."""
    try:
        encoded = json.dumps(event, separators=(",", ":"), ensure_ascii=False)
    except (TypeError, ValueError):
        return None
    return len(encoded.encode("utf-8", errors="replace"))


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

class PoWCheck(PolicyCheck):
    """NIP-13 proof of work over the event id.

    The event id *is* the SHA-256 of the canonical event, so its leading zero
    bits are the work actually done. A ``nonce`` tag may commit to a target,
    but a committed target below ``min_bits`` is rejected (never honoured) and
    the actual work must still reach the committed target.
    """

    name = "pow"
    required = True

    def __init__(self, min_bits: int = 20, *, required: bool = True) -> None:
        if not 0 <= min_bits <= 256:
            raise ValueError("min_bits must be between 0 and 256")
        self.min_bits = int(min_bits)
        self.required = required

    def evaluate(self, ctx: PolicyContext) -> CheckResult:
        actual = event_id_bits(ctx.event)
        if actual is None:
            return CheckResult.reject(self.name, "invalid event id for proof-of-work")
        target = committed_pow_target(ctx.event)
        if target is not None and target < self.min_bits:
            return CheckResult.reject(
                self.name,
                f"committed difficulty {target} below minimum {self.min_bits}",
            )
        required = self.min_bits if target is None else max(self.min_bits, target)
        if actual < required:
            return CheckResult.reject(
                self.name, f"insufficient proof-of-work: {actual} bits < {required} required"
            )
        return CheckResult.ok(self.name, f"{actual} bits")


class CashuPostageCheck(PolicyCheck):
    """Verify a Cashu postage token attached to the event via a tag.

    Delegates to an existing ``CashuPostageEngine``-shaped object exposing
    ``verify_note(token, min_sats) -> bool``. With no engine the check is
    honestly ``unavailable``: nothing is verified and nothing is claimed.
    """

    name = "cashu"
    required = False

    def __init__(
        self,
        postage: Any = None,
        *,
        min_sats: int = 2,
        tag_names: Iterable[str] = ("cashu", "postage"),
        required: bool = False,
    ) -> None:
        if min_sats < 0:
            raise ValueError("min_sats must be non-negative")
        self.postage = postage
        self.min_sats = int(min_sats)
        self.tag_names = tuple(tag_names)
        self.required = required

    def evaluate(self, ctx: PolicyContext) -> CheckResult:
        if self.postage is None:
            return CheckResult.unavailable(
                self.name, "unavailable: no Cashu postage engine configured"
            )
        token = first_tag_value(ctx.event, self.tag_names)
        if token is None:
            return CheckResult.reject(self.name, "missing Cashu postage token tag")
        verify = getattr(self.postage, "verify_note", None)
        if not callable(verify):
            return CheckResult.unavailable(
                self.name, "unavailable: postage engine has no verify_note()"
            )
        try:
            valid = bool(verify(token, self.min_sats))
        except Exception as exc:  # a broken sidecar must not crash the relay
            return CheckResult.unavailable(
                self.name, f"unavailable: Cashu verification failed ({type(exc).__name__})"
            )
        if not valid:
            return CheckResult.reject(self.name, "invalid or underfunded Cashu postage token")
        return CheckResult.ok(self.name, f"{self.min_sats} sats verified")


class ReputationCheck(PolicyCheck):
    """Require a minimum sender reputation score (0..1000 by convention).

    ``provider`` may be a callable ``did -> score`` or an object with
    ``score_for(did)``; a mapping result is read through its ``score`` key. A
    missing record is ``unavailable`` (not a silent zero), so a required check
    fails closed while an optional one records the gap.
    """

    name = "reputation"
    required = False

    def __init__(self, provider: Any = None, *, min_score: float = 300, required: bool = False) -> None:
        self.provider = provider
        self.min_score = float(min_score)
        self.required = required

    def _score(self, did: str | None) -> float | None:
        if self.provider is None or did is None:
            return None
        fn = getattr(self.provider, "score_for", self.provider)
        if not callable(fn):
            return None
        value = fn(did)
        if isinstance(value, Mapping):
            value = value.get("score")
        if value is None or isinstance(value, bool):
            return None
        try:
            return float(value)
        except (TypeError, ValueError):
            return None

    def evaluate(self, ctx: PolicyContext) -> CheckResult:
        if self.provider is None:
            return CheckResult.unavailable(self.name, "unavailable: no reputation provider configured")
        score = self._score(ctx.did)
        if score is None:
            return CheckResult.unavailable(self.name, "unavailable: no reputation record for sender")
        if score < self.min_score:
            return CheckResult.reject(
                self.name, f"reputation too low: {score:g} < {self.min_score:g}"
            )
        return CheckResult.ok(self.name, f"score {score:g}")


class RelayQuota:
    """Bounded per-DID event and byte accounting for relay storage quotas.

    The DID table is an LRU: beyond ``max_tracked_dids`` the least recently
    used DID is evicted, so a flood of fresh DIDs cannot grow memory without
    bound. Accounting is for events accepted in this process (the relay calls
    :meth:`record` on store and :meth:`release` on replacement/delete).
    """

    def __init__(
        self,
        max_events_per_did: int = 1000,
        max_bytes_per_did: int = 8 * 1024 * 1024,
        *,
        max_tracked_dids: int = 4096,
    ) -> None:
        if max_events_per_did <= 0 or max_bytes_per_did <= 0:
            raise ValueError("quota limits must be positive")
        if max_tracked_dids <= 0:
            raise ValueError("max_tracked_dids must be positive")
        self.max_events_per_did = int(max_events_per_did)
        self.max_bytes_per_did = int(max_bytes_per_did)
        self.max_tracked_dids = int(max_tracked_dids)
        # did -> [events, bytes]
        self._usage: OrderedDict[str, list[int]] = OrderedDict()

    def usage(self, did: str) -> tuple[int, int]:
        if not isinstance(did, str):
            return (0, 0)
        entry = self._usage.get(did)
        return (entry[0], entry[1]) if entry else (0, 0)

    def __len__(self) -> int:
        return len(self._usage)

    def check(self, did: str | None, size: int) -> tuple[bool, str]:
        if not isinstance(did, str) or not did:
            return False, "missing sender DID"
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            return False, "invalid event size"
        events, used = self.usage(did)
        if events + 1 > self.max_events_per_did:
            return False, (
                f"quota exceeded: {events + 1} events > {self.max_events_per_did} per DID"
            )
        if used + size > self.max_bytes_per_did:
            return False, (
                f"quota exceeded: {used + size} bytes > {self.max_bytes_per_did} per DID"
            )
        return True, ""

    def record(self, did: str, size: int) -> None:
        if not isinstance(did, str) or not did:
            return
        entry = self._usage.setdefault(did, [0, 0])
        entry[0] += 1
        entry[1] += max(0, int(size))
        self._usage.move_to_end(did)
        while len(self._usage) > self.max_tracked_dids:
            self._usage.popitem(last=False)

    def release(self, did: str, size: int) -> None:
        if not isinstance(did, str) or not did:
            return
        entry = self._usage.get(did)
        if entry is None:
            return
        entry[0] = max(0, entry[0] - 1)
        entry[1] = max(0, entry[1] - max(0, size))
        if entry[0] == 0 and entry[1] == 0:
            self._usage.pop(did, None)


class QuotaCheck(PolicyCheck):
    """Reject events that would exceed the per-DID event/byte quota."""

    name = "quota"
    required = True

    def __init__(self, quota: RelayQuota, *, required: bool = True) -> None:
        self.quota = quota
        self.required = required

    def evaluate(self, ctx: PolicyContext) -> CheckResult:
        size = event_size_bytes(ctx.event)
        if size is None:
            return CheckResult.reject(self.name, "invalid event: not JSON-serialisable")
        ok, reason = self.quota.check(ctx.did, size)
        if not ok:
            return CheckResult.reject(self.name, reason)
        return CheckResult.ok(self.name, f"{size} bytes")

    def commit(self, event: Mapping[str, Any]) -> None:
        did = event.get("pubkey")
        size = event_size_bytes(event)
        if isinstance(did, str) and size is not None:
            self.quota.record(did, size)

    def release(self, event: Mapping[str, Any]) -> None:
        did = event.get("pubkey")
        size = event_size_bytes(event)
        if isinstance(did, str) and size is not None:
            self.quota.release(did, size)


# ---------------------------------------------------------------------------
# External spam-signal integration points (injectable HTTP, never bundled)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class HttpRequest:
    """Minimal HTTP request handed to an injectable client."""

    method: str
    url: str
    body: bytes = b""
    headers: tuple[tuple[str, str], ...] = ()
    timeout: float = 2.0


@dataclass(frozen=True)
class HttpResponse:
    """Minimal HTTP response returned by an injectable client."""

    status: int
    body: bytes = b""
    headers: tuple[tuple[str, str], ...] = ()


HttpClient = Callable[[HttpRequest], HttpResponse]


def urllib_http_client(request: HttpRequest) -> HttpResponse:
    """Default stdlib HTTP client; tests inject a mock instead of networking."""
    req = urllib.request.Request(
        request.url,
        data=request.body or None,
        headers=dict(request.headers),
        method=request.method,
    )
    try:
        with urllib.request.urlopen(req, timeout=request.timeout) as resp:
            return HttpResponse(int(resp.status), resp.read(1_048_576))
    except urllib.error.HTTPError as exc:
        body = exc.read(1_048_576) if exc.fp is not None else b""
        return HttpResponse(int(exc.code), body)
    except (urllib.error.URLError, OSError) as exc:
        return HttpResponse(0, str(exc).encode("utf-8", errors="replace"))


def _json_body(response: HttpResponse) -> Any | None:
    try:
        return json.loads(response.body.decode("utf-8", errors="replace"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None


class RspamdAdapter:
    """rspamd HTTP scorer adapter (``POST /checkv2``), sidecar only.

    rspamd is not imported, vendored or started here: the adapter speaks its
    documented HTTP/JSON interface through ``http_client``. Response fields
    used are ``score`` (float) and ``action`` (string); a non-200 response,
    unparsable body or transport error yields ``unavailable`` (or a rejection
    when ``fail_closed`` is set).
    """

    name = "rspamd"

    def __init__(
        self,
        url: str,
        *,
        http_client: HttpClient | None = None,
        password: str | None = None,
        timeout: float = 2.0,
        reject_score: float = 15.0,
        fail_closed: bool = False,
    ) -> None:
        self.url = url.rstrip("/") + "/checkv2"
        self.http_client = http_client or urllib_http_client
        self.password = password
        self.timeout = timeout
        self.reject_score = float(reject_score)
        self.fail_closed = fail_closed

    def _unavailable(self, reason: str) -> CheckResult:
        if self.fail_closed:
            return CheckResult.reject(self.name, f"unavailable: {reason} (fail closed)")
        return CheckResult.unavailable(self.name, f"unavailable: {reason}")

    def classify(self, response: HttpResponse) -> CheckResult:
        if response.status != 200:
            return self._unavailable(f"HTTP {response.status}")
        payload = _json_body(response)
        if not isinstance(payload, Mapping):
            return self._unavailable("invalid JSON response")
        raw_score = payload.get("score", 0)
        if isinstance(raw_score, bool):
            return self._unavailable("invalid score")
        try:
            score = float(raw_score)
        except (TypeError, ValueError):
            return self._unavailable("invalid score")
        if not math.isfinite(score):
            return self._unavailable("invalid score")
        action = payload.get("action", "")
        action = action if isinstance(action, str) else ""
        if action in ("reject", "soft reject") or score >= self.reject_score:
            return CheckResult.reject(
                self.name, f"rspamd score {score:g} action {action or 'n/a'}"
            )
        return CheckResult.ok(self.name, f"score {score:g}")

    def scan(
        self,
        message: str | bytes,
        *,
        sender: str = "",
        recipients: Iterable[str] = (),
        ip: str | None = None,
    ) -> CheckResult:
        raw = message.encode("utf-8", errors="replace") if isinstance(message, str) else bytes(message)
        query = {"from": sender, "rcpt": ",".join(recipients)}
        if ip:
            query["ip"] = ip
        url = f"{self.url}?{urllib.parse.urlencode({k: v for k, v in query.items() if v})}"
        headers = [("Content-Type", "application/octet-stream")]
        if self.password:
            headers.append(("Password", self.password))
        request = HttpRequest("POST", url, raw, tuple(headers), self.timeout)
        try:
            response = self.http_client(request)
        except Exception as exc:
            return self._unavailable(f"transport error ({type(exc).__name__})")
        return self.classify(response)


class RspamdCheck(PolicyCheck):
    """Policy check that scores an event's content with :class:`RspamdAdapter`."""

    name = "rspamd"
    required = False

    def __init__(self, adapter: RspamdAdapter, *, required: bool = False) -> None:
        self.adapter = adapter
        self.required = required

    def evaluate(self, ctx: PolicyContext) -> CheckResult:
        content = ctx.event.get("content")
        text = content if isinstance(content, str) else ""
        sender = first_tag_value(ctx.event, ("from",)) or ""
        recipient = first_tag_value(ctx.event, ("p", "to")) or ""
        return self.adapter.scan(
            text,
            sender=sender,
            recipients=(recipient,) if recipient else (),
            ip=ctx.ip,
        )


class CrowdSecAdapter:
    """CrowdSec Local API decision lookup (``GET /v1/decisions?ip=``), sidecar only.

    CrowdSec is an external process: this adapter only reads its decisions
    endpoint over HTTP with an injected client. Decisions are an *input
    signal*; the relay's own blocklist/policy remains the authority.
    """

    name = "crowdsec"

    def __init__(
        self,
        url: str = "http://127.0.0.1:8080",
        *,
        http_client: HttpClient | None = None,
        api_key: str | None = None,
        timeout: float = 2.0,
        fail_closed: bool = False,
    ) -> None:
        self.url = url.rstrip("/")
        self.http_client = http_client or urllib_http_client
        self.api_key = api_key
        self.timeout = timeout
        self.fail_closed = fail_closed

    def _unavailable(self, reason: str) -> CheckResult:
        if self.fail_closed:
            return CheckResult.reject(self.name, f"unavailable: {reason} (fail closed)")
        return CheckResult.unavailable(self.name, f"unavailable: {reason}")

    def decisions(self, ip: str) -> tuple[CheckResult, list[dict[str, Any]]]:
        headers = [("Accept", "application/json")]
        if self.api_key:
            headers.append(("X-Api-Key", self.api_key))
        url = f"{self.url}/v1/decisions?{urllib.parse.urlencode({'ip': ip})}"
        try:
            response = self.http_client(
                HttpRequest("GET", url, b"", tuple(headers), self.timeout)
            )
        except Exception as exc:
            return self._unavailable(f"transport error ({type(exc).__name__})"), []
        if response.status != 200:
            return self._unavailable(f"HTTP {response.status}"), []
        payload = _json_body(response)
        if payload is None:
            return self._unavailable("invalid JSON response"), []
        if isinstance(payload, Mapping):
            payload = [payload]
        if not isinstance(payload, list):
            return self._unavailable("unexpected decision payload"), []
        decisions = [
            item for item in payload if isinstance(item, Mapping) and item.get("type")
        ]
        if decisions:
            return CheckResult.reject(
                self.name, f"CrowdSec decision for {ip}"
            ), decisions
        if payload:
            return self._unavailable("unexpected decision payload"), []
        return CheckResult.ok(self.name, "no active decision"), []

    def is_blocked(self, ip: str) -> bool:
        result, _ = self.decisions(ip)
        return result.status == REJECT


class CrowdSecCheck(PolicyCheck):
    """Policy check that answers 421 when CrowdSec has a decision for the IP."""

    name = "crowdsec"
    required = False
    status_code = 421

    def __init__(self, adapter: CrowdSecAdapter, *, required: bool = False) -> None:
        self.adapter = adapter
        self.required = required

    def evaluate(self, ctx: PolicyContext) -> CheckResult:
        if ctx.ip is None:
            return CheckResult.unavailable(self.name, "unavailable: no client address")
        result, _ = self.adapter.decisions(ctx.ip)
        if result.status == REJECT:
            return CheckResult.reject(
                self.name, result.reason, status_code=self.status_code
            )
        return result


# ---------------------------------------------------------------------------
# Policy composition
# ---------------------------------------------------------------------------

class RelayPolicy:
    """Ordered, pluggable pre-store policy.

    ``evaluate`` runs checks in order and stops at the first rejection (or at
    a required check that is unavailable). Any exception inside a check is
    converted to ``unavailable`` so malformed input can never crash the relay.
    ``commit`` / ``release`` forward storage accounting to checks that care.
    """

    def __init__(self, checks: Iterable[PolicyCheck] = ()) -> None:
        self.checks = tuple(checks)

    def __len__(self) -> int:
        return len(self.checks)

    def evaluate(
        self,
        event: Mapping[str, Any],
        *,
        ip: str | None = None,
        did: str | None = None,
    ) -> PolicyDecision:
        ctx = PolicyContext(event=event, ip=ip, did=did)
        results: list[CheckResult] = []
        for check in self.checks:
            name = getattr(check, "name", type(check).__name__)
            try:
                result = check.evaluate(ctx)
            except Exception as exc:  # defensive: a check must never crash the relay
                result = CheckResult.unavailable(
                    name, f"check error: {type(exc).__name__}"
                )
            if not isinstance(result, CheckResult):
                result = CheckResult.unavailable(name, "check returned no verdict")
            results.append(result)
            if result.status == REJECT:
                return PolicyDecision(
                    False,
                    result.reason,
                    result.status_code,
                    result.retry_after,
                    tuple(results),
                )
            if result.status == UNAVAILABLE and getattr(check, "required", False):
                return PolicyDecision(
                    False,
                    result.reason,
                    result.status_code,
                    result.retry_after,
                    tuple(results),
                )
        return PolicyDecision(True, "", None, 0.0, tuple(results))

    def __call__(self, event: Mapping[str, Any]) -> tuple[bool, str]:
        """Relay hook compatibility: ``policy(event) -> (allowed, reason)``."""
        decision = self.evaluate(event)
        return decision.as_tuple()

    def commit(self, event: Mapping[str, Any]) -> None:
        for check in self.checks:
            check.commit(event)

    def release(self, event: Mapping[str, Any]) -> None:
        for check in self.checks:
            check.release(event)
