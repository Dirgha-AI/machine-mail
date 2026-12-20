"""Abundance daemon HTTP backend adapter (auth, readiness, tUSD8 escrow, AP2).

This module is a stdlib-only client for the Abundance daemon HTTP API:

  GET  /api/health                      public liveness probe
  GET  /api/bank/state                  authenticated treasury snapshot
  POST /api/bank/escrows                tUSD8 70/20/10 escrow (policy-gated lock)
  POST /api/bank/escrows/:id/advance    escrow state transition

It deliberately does **not** describe the daemon escrow as a Lightning HODL
invoice. The daemon's `/api/bank/escrows` surface is a tUSD8 escrow; Lightning
HODL invoices are a separate, library-only path in Abundance (or a direct LND
REST adapter). The legacy `AbundanceHodlClient` class name is kept for API
compatibility in `abundance_escrow.py`, but it talks to the tUSD8 escrow API.

Authentication headers:
  - `x-api-key: <key>` (service-to-service API key; skips CSRF in the daemon)
  - `Authorization: Bearer <token>` (session token; state-changing requests
    also need the double-submit CSRF token)
  - `X-CSRF-Token: <token>` and `Cookie: XSRF-TOKEN=<token>` on POST/PUT/PATCH/DELETE

Credentials resolve from explicit constructor arguments, then environment:
`ABUNDANCE_URL`, `ABUNDANCE_API_KEY`, `ABUNDANCE_BEARER_TOKEN`,
`ABUNDANCE_CSRF_TOKEN`.

AP2 mandates implement the `ap2/0.2` shape used by Abundance's EIP-712 mandate
(payee ceiling, expiry, one-time nonce, escrow/chain binding). Signing and
verification are pluggable; the bundled fixture signer is HMAC-SHA256 for
tests/mocks only and is **not** wire-compatible EIP-712 verification. Production
callers must inject a real verifier or let the daemon verify the mandate.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Protocol

AP2_MANDATE_VERSION = "ap2/0.2"
AP2_MANDATE_DOMAIN_NAME = "Abundance AP2 Mandate"
AP2_MANDATE_DOMAIN_VERSION = "1"

DEFAULT_DAEMON_URL = "http://127.0.0.1:3000"
# Mirrors the daemon default in `src/routes/bank.ts`.
DEFAULT_WORKER_ADDRESS = "0x4B20993Bc481177ec7E8f571ceCaE8A9e22C02db"
ABUNDANCE_ESCROW_ACTIONS = ("execute", "verify", "settle", "dispute", "refund")

_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_NONCE_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")

_REASON_CODES = (
    "AUTH_REQUIRED",
    "CSRF_TOKEN_INVALID",
    "FORBIDDEN",
    "INSUFFICIENT_BALANCE",
    "KILL_SWITCH_ACTIVE",
    "PAYEE_NOT_ALLOWED",
    "CAP_EXCEEDED",
    "APPROVAL_REQUIRED",
    "POLICY_DENIED",
    "RATE_LIMITED",
    "NOT_FOUND",
    "BAD_REQUEST",
    "DAEMON_ERROR",
    "DAEMON_UNAVAILABLE",
    "TIMEOUT",
    "INVALID_RESPONSE",
    "IDEMPOTENCY_KEY_REQUIRED",
    "IDEMPOTENCY_CONFLICT",
    "AMOUNT_INVALID",
    "MANDATE_INVALID",
)


def _try_json(raw: str) -> dict[str, Any] | None:
    if not raw or not raw.strip():
        return None
    try:
        value = json.loads(raw)
    except json.JSONDecodeError:
        return None
    return value if isinstance(value, dict) else None


def _extract_error_text(parsed: dict[str, Any] | None, body: str = "") -> str:
    if isinstance(parsed, dict):
        for key in ("reason", "error", "message", "detail", "code"):
            value = parsed.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
        tx = parsed.get("transaction")
        if isinstance(tx, dict):
            for key in ("reason", "description", "error"):
                value = tx.get(key)
                if isinstance(value, str) and value.strip():
                    return value.strip()
    text = (body or "").strip()
    if text:
        try:
            decoded = json.loads(text)
        except json.JSONDecodeError:
            return text[:400]
        if isinstance(decoded, dict):
            return _extract_error_text(decoded, "")
        return text[:400]
    return ""


def classify_abundance_error(
    status: int, body: str = "", parsed: dict[str, Any] | None = None
) -> tuple[str, str]:
    """Map an Abundance HTTP error to `(reason_code, reason)` fail-closed.

    Every refusal names a machine-readable code and a human reason so callers
    can surface *why* a payment was refused without guessing or retrying a
    debit.
    """
    data = parsed if parsed is not None else _try_json(body)
    reason = _extract_error_text(data, body)
    text = f"{reason} {body or ''}".lower()

    if status == 401 or "authentication required" in text or "invalid or revoked api key" in text or "unauthorized" in text:
        code = "AUTH_REQUIRED"
    elif "csrf" in text:
        code = "CSRF_TOKEN_INVALID"
    elif (
        "insufficient api key scope" in text
        or "insufficient role permission" in text
        or "credential is not authorized" in text
        or "token not authorized" in text
        or "not authorized for" in text
    ):
        code = "FORBIDDEN"
    elif "insufficient" in text and ("balance" in text or "fund" in text or "solvency" in text):
        code = "INSUFFICIENT_BALANCE"
    elif "solvency" in text or "balance" in text and ("insufficient" in text or "available" in text and "tusd8" in text):
        code = "INSUFFICIENT_BALANCE"
    elif "kill switch" in text:
        code = "KILL_SWITCH_ACTIVE"
    elif "allowlist" in text or "payee settlement" in text or (
        "payee" in text and ("not" in text or "denied" in text or "trust" in text or "refuse" in text)
    ):
        code = "PAYEE_NOT_ALLOWED"
    elif "cap" in text or "limit" in text or "exceed" in text or "budget" in text:
        code = "CAP_EXCEEDED"
    elif "approval" in text or "quorum" in text or "approver" in text:
        code = "APPROVAL_REQUIRED"
    elif "policy" in text or "denied" in text or "blocked" in text or "rejected" in text or status == 403:
        code = "POLICY_DENIED"
    elif status == 429:
        code = "RATE_LIMITED"
    elif status == 404:
        code = "NOT_FOUND"
    elif status >= 500:
        code = "DAEMON_ERROR"
    elif 400 <= status < 500:
        code = "BAD_REQUEST"
    else:
        code = "UNKNOWN"
    return code, reason or f"HTTP {status}"


class AbundanceError(RuntimeError):
    """Base class for Abundance adapter failures."""

    reason_code = "ABUNDANCE_ERROR"
    retryable = False

    def __init__(
        self,
        message: str,
        *,
        reason_code: str | None = None,
        reason: str | None = None,
        retryable: bool | None = None,
    ) -> None:
        self.reason_code = reason_code or type(self).reason_code
        self.reason = reason or message
        if retryable is not None:
            self.retryable = retryable
        super().__init__(message)


class AbundanceHttpError(AbundanceError):
    """Non-2xx response from the Abundance daemon; the HTTP body is preserved."""

    def __init__(
        self,
        method: str,
        path: str,
        status: int,
        body: str = "",
        url: str = "",
        *,
        reason_code: str | None = None,
        reason: str | None = None,
        parsed: dict[str, Any] | None = None,
    ) -> None:
        self.method = method
        self.path = path
        self.status = status
        self.body = body
        self.url = url
        self.parsed = parsed if parsed is not None else _try_json(body)
        mapped_code, mapped_reason = classify_abundance_error(status, body, self.parsed)
        self.reason_code = reason_code or mapped_code
        self.reason = reason or mapped_reason
        self.retryable = status == 429 or status >= 500
        detail = f"Abundance daemon {method} {path} failed: HTTP {status}"
        if self.reason_code:
            detail += f" [{self.reason_code}]"
        if self.reason and self.reason not in (body or ""):
            detail += f" {self.reason}"
        if body.strip():
            detail += f": {body.strip()}"
        RuntimeError.__init__(self, detail)


class AbundanceConnectionError(AbundanceError):
    """Transport-level failure talking to the Abundance daemon."""

    reason_code = "DAEMON_UNAVAILABLE"
    retryable = True

    def __init__(self, message: str, *, reason_code: str | None = None, retryable: bool | None = None) -> None:
        super().__init__(message, reason_code=reason_code, reason=message, retryable=retryable)


class AbundanceTimeoutError(AbundanceConnectionError):
    """The request timed out; settlement state is ambiguous, so never debit locally."""

    reason_code = "TIMEOUT"

    def __init__(self, message: str) -> None:
        super().__init__(message, reason_code="TIMEOUT", retryable=True)


class AbundanceUnavailableError(AbundanceError):
    """The daemon did not pass its readiness probe."""

    reason_code = "DAEMON_UNAVAILABLE"


class AbundanceEscrowRejected(AbundanceError):
    """The daemon answered 2xx but declined to create the escrow (`created: false`)."""

    reason_code = "ESCROW_REJECTED"

    def __init__(
        self,
        reason: str,
        response: dict[str, Any] | None = None,
        *,
        reason_code: str | None = None,
    ) -> None:
        self.reason = reason
        self.response = response or {}
        self.reason_code = reason_code or "ESCROW_REJECTED"
        AbundanceError.__init__(
            self,
            f"Abundance escrow rejected [{self.reason_code}]: {reason}",
            reason_code=self.reason_code,
            reason=reason,
        )


class AbundanceIdempotencyConflict(AbundanceError):
    """The same idempotency key was reused for a different action."""

    reason_code = "IDEMPOTENCY_CONFLICT"


# ---------------------------------------------------------------------------
# AP2 mandate (ap2/0.2 shape) — issue / verify interface + fixture/mock
# ---------------------------------------------------------------------------


class Ap2MandateRefusedError(ValueError):
    """A mandate failed shape, signature, coverage or replay checks."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"AP2 mandate refused ({code}): {detail}")


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _mandate_dict(mandate: Mapping[str, Any] | "Ap2Mandate" | None) -> dict[str, Any]:
    if mandate is None:
        raise Ap2MandateRefusedError("mandate-required", "a mandate is required")
    if isinstance(mandate, Ap2Mandate):
        return mandate.to_dict()
    if isinstance(mandate, Mapping):
        return dict(mandate)
    raise Ap2MandateRefusedError("malformed", "mandate must be a JSON object")


@dataclass(frozen=True)
class Ap2Mandate:
    """Abundance-specific `ap2/0.2` mandate shape (not FIDO SD-JWT wire format)."""

    version: str
    mandateId: str
    entityId: str
    issuer: str
    agentId: str
    subject: str
    payee: str
    asset: str
    chainId: int
    maxAmountMicro: int
    escrow: str
    purpose: str
    issuedAt: int
    expiresAt: int
    nonce: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "mandateId": self.mandateId,
            "entityId": self.entityId,
            "issuer": self.issuer,
            "agentId": self.agentId,
            "subject": self.subject,
            "payee": self.payee,
            "asset": self.asset,
            "chainId": self.chainId,
            "maxAmountMicro": self.maxAmountMicro,
            "escrow": self.escrow,
            "purpose": self.purpose,
            "issuedAt": self.issuedAt,
            "expiresAt": self.expiresAt,
            "nonce": self.nonce,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "Ap2Mandate":
        data = _mandate_dict(value)
        assert_mandate_shape(data)
        return cls(**{key: data[key] for key in cls.__dataclass_fields__})  # type: ignore[arg-type]


def assert_mandate_shape(mandate: Mapping[str, Any] | Ap2Mandate) -> None:
    """Structural checks mirroring Abundance `assertMandateShape` (fail-closed)."""

    data = _mandate_dict(mandate)

    def fail(detail: str) -> None:
        raise Ap2MandateRefusedError("malformed", detail)

    if data.get("version") != AP2_MANDATE_VERSION:
        fail(f"version {data.get('version')!r} is not {AP2_MANDATE_VERSION}")
    for field in ("mandateId", "entityId", "agentId", "asset"):
        value = data.get(field)
        if not isinstance(value, str) or not value.strip():
            fail(f"{field} is empty")
    if not isinstance(data.get("purpose"), str) or not data["purpose"].strip():
        fail("purpose is empty — a mandate without a stated purpose is not authorization evidence")
    for field in ("issuer", "subject", "payee", "escrow"):
        value = data.get(field)
        if not isinstance(value, str) or not _ADDRESS_RE.match(value):
            fail(f"{field} {value!r} is not an address")
    nonce = data.get("nonce")
    if not isinstance(nonce, str) or not _NONCE_RE.match(nonce):
        fail("nonce must be 32 bytes of hex")
    if not _is_int(data.get("chainId")) or data["chainId"] <= 0:
        fail("chainId must be a positive integer")
    if not _is_int(data.get("maxAmountMicro")) or data["maxAmountMicro"] <= 0:
        fail("maxAmountMicro must be a positive integer")
    if not _is_int(data.get("issuedAt")) or not _is_int(data.get("expiresAt")):
        fail("issuedAt and expiresAt are unix seconds")
    if data["expiresAt"] <= data["issuedAt"]:
        fail("expiresAt is not after issuedAt")


def mandate_fingerprint(mandate: Mapping[str, Any] | Ap2Mandate) -> str:
    """Key-sorted SHA-256 over the mandate JSON (same shape as Abundance)."""

    data = _mandate_dict(mandate)
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return f"sha256:{hashlib.sha256(canonical.encode('utf-8')).hexdigest()}"


def assert_mandate_covers(
    mandate: Mapping[str, Any] | Ap2Mandate,
    payment: Mapping[str, Any],
    now_seconds: float | int | None = None,
    *,
    clock_skew_seconds: int = 60,
) -> None:
    """Refuse a payment the mandate does not cover, with a specific code."""

    data = _mandate_dict(mandate)
    assert_mandate_shape(data)
    now = time.time() if now_seconds is None else now_seconds
    skew = clock_skew_seconds

    amount = payment.get("amountMicro")
    if amount is not None and (not _is_int(amount) or amount <= 0):
        raise Ap2MandateRefusedError(
            "amount-invalid",
            f"{amount!r} is not a positive integer amount; no ceiling can authorise it",
        )
    if data["issuedAt"] > now + skew:
        raise Ap2MandateRefusedError("not-yet-valid", f"issuedAt {data['issuedAt']} is in the future")
    if data["expiresAt"] <= now:
        raise Ap2MandateRefusedError("expired", f"expired at {data['expiresAt']}, now {now}")
    if "entityId" in payment and data["entityId"] != payment["entityId"]:
        raise Ap2MandateRefusedError(
            "entity-mismatch", f"{data['entityId']} does not grant {payment['entityId']}"
        )
    if "issuer" in payment and str(data["issuer"]).lower() != str(payment["issuer"]).lower():
        raise Ap2MandateRefusedError(
            "issuer-mismatch", f"{data['issuer']} is not the principal wallet {payment['issuer']}"
        )
    if "agentId" in payment and data["agentId"] != payment["agentId"]:
        raise Ap2MandateRefusedError(
            "agent-mismatch", f"{data['agentId']} does not authorise {payment['agentId']}"
        )
    if "payee" in payment and str(data["payee"]).lower() != str(payment["payee"]).lower():
        raise Ap2MandateRefusedError(
            "payee-mismatch", f"{payment['payee']} is not the mandated payee {data['payee']}"
        )
    if amount is not None and amount > data["maxAmountMicro"]:
        raise Ap2MandateRefusedError(
            "amount-exceeds-mandate",
            f"{amount} exceeds the mandated ceiling {data['maxAmountMicro']}",
        )
    if "asset" in payment and data["asset"] != payment["asset"]:
        raise Ap2MandateRefusedError(
            "asset-mismatch", f"{payment['asset']} is not the mandated asset {data['asset']}"
        )
    if "chainId" in payment and data["chainId"] != payment["chainId"]:
        raise Ap2MandateRefusedError(
            "chain-mismatch", f"chain {payment['chainId']} is not the mandated {data['chainId']}"
        )
    if "escrow" in payment and str(data["escrow"]).lower() != str(payment["escrow"]).lower():
        raise Ap2MandateRefusedError(
            "escrow-mismatch", f"{payment['escrow']} is not the mandated escrow {data['escrow']}"
        )


class Ap2MandateSigner(Protocol):
    """Signature seam; production injects EIP-712 verification, tests a fixture."""

    def sign(self, mandate: Mapping[str, Any]) -> str: ...

    def verify(self, mandate: Mapping[str, Any], signature: str) -> bool: ...


class FixtureAp2MandateSigner:
    """Deterministic HMAC-SHA256 fixture signer for tests and mock daemons only.

    This is **not** EIP-712 and must never be used as production authorization.
    """

    PREFIX = "fixture-hmac-sha256:"

    def __init__(self, key: bytes = b"mimp-ap2-fixture-key-not-for-production") -> None:
        self._key = key

    def sign(self, mandate: Mapping[str, Any]) -> str:
        fp = mandate_fingerprint(mandate)
        digest = hmac.new(self._key, fp.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{self.PREFIX}{digest}"

    def verify(self, mandate: Mapping[str, Any], signature: str) -> bool:
        if not isinstance(signature, str) or not signature.startswith(self.PREFIX):
            return False
        return hmac.compare_digest(self.sign(mandate), signature)


class Ap2MandateProvider(Protocol):
    """Issue/verify interface used by `AbundanceBackend`."""

    def issue(self, **kwargs: Any) -> dict[str, Any]: ...

    def verify(
        self,
        mandate: Mapping[str, Any] | Ap2Mandate,
        *,
        signature: str | None = None,
        payment: Mapping[str, Any] | None = None,
        now_seconds: float | int | None = None,
        consume_nonce: bool = False,
        require_signature: bool = False,
    ) -> dict[str, Any]: ...


class FixtureAp2MandateProvider:
    """In-memory AP2 mandate issuer/verifier fixture (mock daemon parity)."""

    def __init__(
        self,
        signer: Ap2MandateSigner | None = None,
        *,
        clock: Callable[[], float] = time.time,
        consumed_nonces: set[str] | None = None,
        require_signature: bool = True,
    ) -> None:
        self.signer = signer if signer is not None else FixtureAp2MandateSigner()
        self.clock = clock
        self.consumed_nonces: set[str] = consumed_nonces if consumed_nonces is not None else set()
        self.require_signature = require_signature

    def issue(
        self,
        *,
        entity_id: str,
        issuer: str,
        agent_id: str,
        subject: str,
        payee: str,
        asset: str = "tUSD8",
        chain_id: int = 31337,
        max_amount_micro: int = 1_000_000,
        escrow: str = DEFAULT_WORKER_ADDRESS,
        purpose: str = "authorised agent spend",
        ttl_seconds: int = 300,
        issued_at: int | None = None,
        expires_at: int | None = None,
        mandate_id: str | None = None,
        nonce: str | None = None,
        sign: bool = True,
    ) -> dict[str, Any]:
        now = int(self.clock())
        issued = now if issued_at is None else int(issued_at)
        expires = issued + int(ttl_seconds) if expires_at is None else int(expires_at)
        mandate = {
            "version": AP2_MANDATE_VERSION,
            "mandateId": mandate_id or f"mnd_{secrets.token_hex(8)}",
            "entityId": entity_id,
            "issuer": issuer,
            "agentId": agent_id,
            "subject": subject,
            "payee": payee,
            "asset": asset,
            "chainId": int(chain_id),
            "maxAmountMicro": int(max_amount_micro),
            "escrow": escrow,
            "purpose": purpose,
            "issuedAt": issued,
            "expiresAt": expires,
            "nonce": nonce or "0x" + secrets.token_hex(32),
        }
        assert_mandate_shape(mandate)
        signature = self.signer.sign(mandate) if sign else None
        return {
            "mandate": mandate,
            "signature": signature,
            "fingerprint": mandate_fingerprint(mandate),
        }

    def consume_nonce(self, mandate: Mapping[str, Any] | Ap2Mandate) -> None:
        data = _mandate_dict(mandate)
        nonce = str(data.get("nonce", ""))
        if nonce in self.consumed_nonces:
            raise Ap2MandateRefusedError("nonce-reused", f"nonce {nonce[:12]}… already consumed")
        self.consumed_nonces.add(nonce)

    def verify(
        self,
        mandate: Mapping[str, Any] | Ap2Mandate,
        *,
        signature: str | None = None,
        payment: Mapping[str, Any] | None = None,
        now_seconds: float | int | None = None,
        consume_nonce: bool = False,
        require_signature: bool = False,
    ) -> dict[str, Any]:
        try:
            data = _mandate_dict(mandate)
            assert_mandate_shape(data)
            assert_mandate_covers(data, payment or {}, now_seconds)
            if signature is not None or require_signature or self.require_signature:
                if not signature or not self.signer.verify(data, signature):
                    raise Ap2MandateRefusedError("signature", "mandate signature is missing or invalid")
            if consume_nonce:
                self.consume_nonce(data)
            return {
                "ok": True,
                "code": None,
                "detail": None,
                "mandateId": data.get("mandateId"),
                "fingerprint": mandate_fingerprint(data),
            }
        except Ap2MandateRefusedError as exc:
            return {
                "ok": False,
                "code": exc.code,
                "detail": exc.detail,
                "mandateId": mandate.get("mandateId") if isinstance(mandate, Mapping) else getattr(mandate, "mandateId", None),
                "fingerprint": None,
            }


def verify_ap2_mandate(
    mandate: Mapping[str, Any] | Ap2Mandate,
    *,
    signature: str | None = None,
    payment: Mapping[str, Any] | None = None,
    now_seconds: float | int | None = None,
    provider: Ap2MandateProvider | None = None,
    consume_nonce: bool = False,
    require_signature: bool = False,
) -> dict[str, Any]:
    """Verify an AP2 mandate; returns a structured result (never raises)."""

    active = provider if provider is not None else FixtureAp2MandateProvider()
    return active.verify(
        mandate,
        signature=signature,
        payment=payment,
        now_seconds=now_seconds,
        consume_nonce=consume_nonce,
        require_signature=require_signature,
    )


# ---------------------------------------------------------------------------
# HTTP backend
# ---------------------------------------------------------------------------


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


class AbundanceBackend:
    """HTTP backend for the Abundance daemon.

    Adds auth/CSRF headers, a readiness probe, retry-safe idempotent authorize,
    fail-closed error mapping, and AP2 mandate issue/verify. No custody and no
    local debit: an `allowed` answer means the daemon locked an escrow; a
    `denied`/`unknown` answer never touches local balances.
    """

    def __init__(
        self,
        daemon_url: str | None = None,
        *,
        api_key: str | None = None,
        bearer_token: str | None = None,
        csrf_token: str | None = None,
        timeout: float = 4.0,
        verify_tls: bool = True,
        retries: int = 0,
        entity_id: str | None = None,
        payer_agent_id: str | None = None,
        mandate_provider: Ap2MandateProvider | None = None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        env_map = os.environ if env is None else env
        resolved = (
            daemon_url
            or env_map.get("ABUNDANCE_URL")
            or env_map.get("BUCKY_DAEMON_URL")
            or DEFAULT_DAEMON_URL
        )
        self.daemon_url = resolved.rstrip("/")
        self.api_key = api_key if api_key is not None else env_map.get("ABUNDANCE_API_KEY", "")
        self.bearer_token = (
            bearer_token if bearer_token is not None else env_map.get("ABUNDANCE_BEARER_TOKEN", "")
        )
        self.csrf_token = (
            csrf_token if csrf_token is not None else env_map.get("ABUNDANCE_CSRF_TOKEN", "")
        )
        self.timeout = timeout
        if env_map.get("POSTBOX_ALLOW_INSECURE_TLS") == "1":
            verify_tls = False
        self.verify_tls = verify_tls
        self.retries = max(0, int(retries))
        self.entity_id = entity_id if entity_id is not None else env_map.get("ABUNDANCE_ENTITY_ID", "")
        self.payer_agent_id = (
            payer_agent_id
            if payer_agent_id is not None
            else env_map.get("ABUNDANCE_PAYER_AGENT_ID", "")
        )
        self.mandate_provider: Ap2MandateProvider = (
            mandate_provider if mandate_provider is not None else FixtureAp2MandateProvider()
        )
        self._idempotency_lock = threading.Lock()
        self._idempotency_cache: dict[str, dict[str, Any]] = {}
        self._idempotency_fingerprints: dict[str, str] = {}

    # ---- transport --------------------------------------------------------
    def _ssl_context(self) -> ssl.SSLContext | None:
        if not self.daemon_url.startswith("https://"):
            return None
        return ssl.create_default_context() if self.verify_tls else ssl._create_unverified_context()

    def _headers(
        self,
        method: str,
        *,
        extra: Mapping[str, str] | None = None,
        idempotency_key: str | None = None,
        mandate_header: str | None = None,
    ) -> dict[str, str]:
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if self.api_key:
            headers["x-api-key"] = self.api_key
        if self.bearer_token:
            headers["Authorization"] = f"Bearer {self.bearer_token}"
        if method.upper() not in ("GET", "HEAD", "OPTIONS") and self.csrf_token:
            headers["X-CSRF-Token"] = self.csrf_token
            headers["Cookie"] = f"XSRF-TOKEN={self.csrf_token}"
        if idempotency_key:
            headers["Idempotency-Key"] = str(idempotency_key)
        if mandate_header:
            headers["X-AP2-Mandate"] = mandate_header
        if extra:
            headers.update({str(k): str(v) for k, v in extra.items()})
        return headers

    def _request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        *,
        idempotency_key: str | None = None,
        mandate_header: str | None = None,
        extra_headers: Mapping[str, str] | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        url = f"{self.daemon_url}{path}"
        req = urllib.request.Request(
            url,
            data=data,
            headers=self._headers(
                method,
                extra=extra_headers,
                idempotency_key=idempotency_key,
                mandate_header=mandate_header,
            ),
            method=method,
        )
        effective_timeout = self.timeout if timeout is None else timeout
        try:
            with urllib.request.urlopen(
                req, timeout=effective_timeout, context=self._ssl_context()
            ) as resp:
                raw = resp.read().decode("utf-8")
                new_csrf = resp.headers.get("X-CSRF-Token") if resp.headers else None
                if new_csrf and not self.csrf_token:
                    self.csrf_token = new_csrf
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", "replace")
            parsed = _try_json(body)
            raise AbundanceHttpError(method, path, exc.code, body, url=url, parsed=parsed) from exc
        except (socket.timeout, TimeoutError) as exc:
            raise AbundanceTimeoutError(
                f"Abundance daemon {method} {url} timed out after {effective_timeout}s"
            ) from exc
        except urllib.error.URLError as exc:
            reason = exc.reason
            if isinstance(reason, (socket.timeout, TimeoutError)):
                raise AbundanceTimeoutError(
                    f"Abundance daemon {method} {url} timed out after {effective_timeout}s"
                ) from exc
            raise AbundanceConnectionError(
                f"Abundance daemon {method} {url} failed: {reason}"
            ) from exc
        except ssl.SSLError as exc:
            raise AbundanceConnectionError(
                f"Abundance daemon {method} {url} TLS failure: {exc}"
            ) from exc
        if not raw.strip():
            return {}
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise AbundanceError(
                f"Abundance daemon {method} {path} returned a non-JSON body: {raw[:200]!r}",
                reason_code="INVALID_RESPONSE",
            ) from exc
        if not isinstance(parsed, dict):
            return {"data": parsed}
        return parsed

    # ---- health / readiness ----------------------------------------------
    def health(self, *, timeout: float | None = None) -> dict[str, Any]:
        """`GET /api/health` (public liveness probe)."""
        return self._request("GET", "/api/health", timeout=timeout)

    def readiness(self, *, timeout: float | None = None) -> dict[str, Any]:
        """Probe readiness and return a structured result instead of raising."""
        started = time.monotonic()
        try:
            health = self.health(timeout=timeout)
        except AbundanceError as exc:
            return {
                "ready": False,
                "healthy": False,
                "status": "unavailable",
                "reason_code": exc.reason_code,
                "error": str(exc),
                "status_code": getattr(exc, "status", None),
                "latency_ms": round((time.monotonic() - started) * 1000, 2),
            }
        status = str(health.get("status", "")).strip().lower()
        ready = status in ("healthy", "ok", "ready") or health.get("ok") is True
        return {
            "ready": ready,
            "healthy": ready,
            "status": status or "unknown",
            "reason_code": None,
            "node_id": health.get("nodeId"),
            "status_code": 200,
            "detail": health.get("error") if not ready else None,
            "latency_ms": round((time.monotonic() - started) * 1000, 2),
            "raw": health,
        }

    def require_ready(self, *, timeout: float | None = None) -> dict[str, Any]:
        result = self.readiness(timeout=timeout)
        if not result.get("ready"):
            raise AbundanceUnavailableError(
                f"Abundance daemon is not ready: {result.get('reason_code') or result.get('status')} "
                f"{result.get('error') or result.get('detail') or ''}".strip()
            )
        return result

    # ---- tUSD8 escrow API ------------------------------------------------
    @staticmethod
    def _mandate_header(mandate: Mapping[str, Any] | None, signature: str | None) -> str | None:
        if mandate is None:
            return None
        data = dict(mandate)
        if "mandate" in data and isinstance(data["mandate"], Mapping):
            envelope = {"mandate": dict(data["mandate"]), "signature": signature or data.get("signature", "")}
        else:
            envelope = {"mandate": data, "signature": signature or ""}
        return json.dumps(envelope, separators=(",", ":"), sort_keys=True)

    def create_tusd8_escrow(
        self,
        description: str,
        amount_tusd8: float,
        entity_id: str,
        payer_agent_id: str,
        worker_name: str = "Abundance H100 Worker",
        worker_address: str = DEFAULT_WORKER_ADDRESS,
        settlement_mode: str | None = None,
        on_chain_tx_hash: str | None = None,
        session_key_id: str | None = None,
        *,
        idempotency_key: str | None = None,
        mandate: Mapping[str, Any] | None = None,
        mandate_signature: str | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        """`POST /api/bank/escrows`: lock funds in the tUSD8 70/20/10 escrow."""
        if not isinstance(description, str) or not description.strip():
            raise ValueError("description is required")
        amount = float(amount_tusd8)
        if not (amount > 0):
            raise ValueError("amount_tusd8 must be positive")
        payload: dict[str, Any] = {
            "entityId": entity_id,
            "payerAgentId": payer_agent_id,
            "workerName": worker_name,
            "workerAddress": worker_address,
            "description": description,
            "amountTusd8": amount,
        }
        if settlement_mode:
            payload["settlementMode"] = settlement_mode
        if on_chain_tx_hash:
            payload["txHash"] = on_chain_tx_hash
        if session_key_id:
            payload["sessionKeyId"] = session_key_id
        body = self._request(
            "POST",
            "/api/bank/escrows",
            payload,
            idempotency_key=idempotency_key,
            mandate_header=self._mandate_header(mandate, mandate_signature),
            timeout=timeout,
        )
        if body.get("created") is False:
            reason = str(body.get("reason") or body.get("error") or "escrow rejected")
            code, _ = classify_abundance_error(403, json.dumps(body), body)
            raise AbundanceEscrowRejected(reason, body, reason_code=code)
        return body

    def get_state(self, *, entity_id: str | None = None, timeout: float | None = None) -> dict[str, Any]:
        path = "/api/bank/state"
        if entity_id:
            path += f"?entityId={urllib.parse.quote(entity_id)}"
        return self._request("GET", path, timeout=timeout)

    def get_escrow(self, escrow_id: str, *, timeout: float | None = None) -> dict[str, Any]:
        snapshot = self.get_state(timeout=timeout)
        for escrow in snapshot.get("escrows") or []:
            if escrow.get("id") == escrow_id:
                return escrow
        raise KeyError(f"Escrow {escrow_id} not found in /api/bank/state")

    def advance_tusd8_escrow(
        self,
        escrow_id: str,
        action: str,
        on_chain_tx_hash: str | None = None,
        *,
        idempotency_key: str | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        """`POST /api/bank/escrows/:id/advance` with a validated action."""
        if action not in ABUNDANCE_ESCROW_ACTIONS:
            raise ValueError(
                f"Unknown escrow action {action!r}; expected one of {ABUNDANCE_ESCROW_ACTIONS}"
            )
        payload: dict[str, Any] = {"action": action}
        if on_chain_tx_hash:
            payload["txHash"] = on_chain_tx_hash
        body = self._request(
            "POST",
            f"/api/bank/escrows/{escrow_id}/advance",
            payload,
            idempotency_key=idempotency_key,
            timeout=timeout,
        )
        return body.get("escrow", body)

    # ---- retry-safe authorize --------------------------------------------
    @staticmethod
    def _normalize_authorize_request(request: Mapping[str, Any]) -> dict[str, Any]:
        data = dict(request)
        estimated = data.get("estimatedSpend") if isinstance(data.get("estimatedSpend"), Mapping) else {}
        amount_micro = data.get("amountMicro", data.get("amount_micro"))
        if amount_micro is None:
            amount_micro = data.get("amountMinor", data.get("amount_minor"))
        if amount_micro is None and estimated:
            amount_micro = estimated.get("amountMinor")
        amount_tusd8 = data.get("amountTusd8", data.get("amount_tusd8"))
        if amount_tusd8 is None and amount_micro is not None:
            try:
                amount_tusd8 = int(amount_micro) / 1_000_000
            except (TypeError, ValueError):
                amount_tusd8 = None
        elif amount_tusd8 is not None and amount_micro is None:
            try:
                amount_micro = int(round(float(amount_tusd8) * 1_000_000))
            except (TypeError, ValueError):
                amount_micro = None
        mandate = data.get("mandate")
        mandate_signature = data.get("mandateSignature", data.get("mandate_signature"))
        if isinstance(mandate, Mapping) and "mandate" in mandate and isinstance(mandate.get("mandate"), Mapping):
            mandate_signature = mandate_signature or mandate.get("signature")
            mandate = mandate["mandate"]
        return {
            "raw": data,
            "actionId": str(data.get("actionId") or data.get("action_id") or data.get("bidId") or data.get("bid_id") or ""),
            "actionDigest": str(data.get("actionDigest") or data.get("action_digest") or ""),
            "idempotencyKey": str(data.get("idempotencyKey") or data.get("idempotency_key") or ""),
            "amountMicro": amount_micro,
            "amountTusd8": amount_tusd8,
            "entityId": str(data.get("entityId") or data.get("entity_id") or ""),
            "payerAgentId": str(
                data.get("payerAgentId") or data.get("payer_agent_id") or data.get("sender") or ""
            ),
            "workerName": str(
                data.get("workerName") or data.get("worker_name") or data.get("recipient") or data.get("payeeName") or "Abundance H100 Worker"
            ),
            "workerAddress": str(
                data.get("workerAddress") or data.get("worker_address") or data.get("payee") or DEFAULT_WORKER_ADDRESS
            ),
            "description": str(data.get("description") or data.get("purpose") or ""),
            "settlementMode": data.get("settlementMode") or data.get("settlement_mode"),
            "mandate": mandate if isinstance(mandate, Mapping) else None,
            "mandateSignature": mandate_signature,
        }

    def authorize_spend(
        self,
        request: Mapping[str, Any],
        *,
        retries: int | None = None,
        timeout: float | None = None,
        now_seconds: float | int | None = None,
    ) -> dict[str, Any]:
        """Policy-gated, idempotent spend authorization backed by tUSD8 escrow.

        Returns a JSON-only decision bound to the action digest. Denials and
        timeouts always carry a machine-readable `reasonCode`, a human `reason`,
        `escrowId: None` and `debit: False` — no local balance is ever touched.
        Replaying the same idempotency key with the same request returns the
        original decision; reusing it for a different request is refused.
        """
        norm = self._normalize_authorize_request(request)
        raw = norm["raw"]
        action_id = norm["actionId"]
        action_digest = norm["actionDigest"]
        if not action_digest:
            digest_input = {k: v for k, v in raw.items() if k not in ("idempotencyKey", "idempotency_key")}
            action_digest = "sha256:" + hashlib.sha256(_canonical_json(digest_input).encode("utf-8")).hexdigest()
        base: dict[str, Any] = {
            "schema": "abundance.authorization/1",
            "nonCustodial": True,
            "actionId": action_id,
            "actionDigest": action_digest,
        }
        key = norm["idempotencyKey"]
        if not key:
            return {
                **base,
                "status": "denied",
                "reasonCode": "IDEMPOTENCY_KEY_REQUIRED",
                "reason": "an idempotencyKey is required for retry-safe authorize",
                "debit": False,
                "escrowId": None,
                "idempotencyKey": None,
            }
        fp_payload = {k: v for k, v in norm.items() if k != "idempotencyKey"}
        fp_payload["raw"] = {
            k: v for k, v in raw.items() if k not in ("idempotencyKey", "idempotency_key")
        }
        fingerprint = hashlib.sha256(_canonical_json(fp_payload).encode("utf-8")).hexdigest()

        with self._idempotency_lock:
            cached = self._idempotency_cache.get(key)
            if cached is not None:
                if self._idempotency_fingerprints.get(key) == fingerprint:
                    return {**cached, "idempotent": True}
                return {
                    **base,
                    "status": "denied",
                    "reasonCode": "IDEMPOTENCY_CONFLICT",
                    "reason": f"idempotency key {key!r} was already used for a different action",
                    "debit": False,
                    "escrowId": None,
                    "idempotencyKey": key,
                }

        amount_micro = norm["amountMicro"]
        amount_tusd8 = norm["amountTusd8"]
        if amount_tusd8 is None or not (float(amount_tusd8) > 0):
            return {
                **base,
                "status": "denied",
                "reasonCode": "AMOUNT_INVALID",
                "reason": f"amount {amount_tusd8!r} is not a positive amount",
                "debit": False,
                "escrowId": None,
                "idempotencyKey": key,
            }
        entity_id = norm["entityId"] or self.entity_id
        payer_agent_id = norm["payerAgentId"] or self.payer_agent_id
        if not entity_id or not payer_agent_id:
            return {
                **base,
                "status": "denied",
                "reasonCode": "BAD_REQUEST",
                "reason": "entityId and payerAgentId are required",
                "debit": False,
                "escrowId": None,
                "idempotencyKey": key,
            }

        mandate = norm["mandate"]
        mandate_signature = norm["mandateSignature"]
        if mandate is not None:
            consumed = getattr(self.mandate_provider, "consumed_nonces", None)
            nonce = mandate.get("nonce") if isinstance(mandate, Mapping) else None
            if consumed is not None and nonce and nonce in consumed:
                return {
                    **base,
                    "status": "denied",
                    "reasonCode": "MANDATE_NONCE_REUSED",
                    "mandateRefusalCode": "nonce-reused",
                    "reason": "AP2 mandate nonce has already been consumed",
                    "mandateId": mandate.get("mandateId") if isinstance(mandate, Mapping) else None,
                    "debit": False,
                    "escrowId": None,
                    "idempotencyKey": key,
                }
            payment: dict[str, Any] = {
                "entityId": entity_id,
                "payee": norm["workerAddress"],
                "amountMicro": int(amount_micro) if isinstance(amount_micro, int) else int(round(float(amount_tusd8) * 1_000_000)),
                "asset": raw.get("asset") or "tUSD8",
            }
            for field in ("issuer", "agentId", "chainId", "escrow"):
                if field in raw:
                    payment[field] = raw[field]
            result = self.mandate_provider.verify(
                mandate,
                signature=mandate_signature,
                payment=payment,
                now_seconds=now_seconds,
                consume_nonce=False,
            )
            if not result.get("ok"):
                code = str(result.get("code") or "malformed").upper().replace("-", "_")
                return {
                    **base,
                    "status": "denied",
                    "reasonCode": f"MANDATE_{code}",
                    "mandateRefusalCode": result.get("code"),
                    "reason": result.get("detail") or "AP2 mandate refused",
                    "mandateId": result.get("mandateId"),
                    "debit": False,
                    "escrowId": None,
                    "idempotencyKey": key,
                }

        description = norm["description"] or f"{action_id or key}: authorised spend"
        attempts = 1 + max(0, self.retries if retries is None else int(retries))
        body: dict[str, Any] | None = None
        for attempt in range(attempts):
            try:
                body = self.create_tusd8_escrow(
                    description=description,
                    amount_tusd8=float(amount_tusd8),
                    entity_id=entity_id,
                    payer_agent_id=payer_agent_id,
                    worker_name=norm["workerName"],
                    worker_address=norm["workerAddress"],
                    settlement_mode=norm["settlementMode"],
                    idempotency_key=key,
                    mandate=mandate,
                    mandate_signature=mandate_signature,
                    timeout=timeout,
                )
                break
            except AbundanceHttpError as exc:
                status = getattr(exc, "status", 0)
                if status >= 500 or status == 429:
                    decision = {
                        **base,
                        "status": "unknown",
                        "reasonCode": exc.reason_code,
                        "reason": exc.reason,
                        "retryable": True,
                        "debit": False,
                        "escrowId": None,
                        "idempotencyKey": key,
                    }
                    return decision
                decision = {
                    **base,
                    "status": "approval_required" if exc.reason_code == "APPROVAL_REQUIRED" else "denied",
                    "reasonCode": exc.reason_code,
                    "reason": exc.reason,
                    "retryable": exc.retryable,
                    "debit": False,
                    "escrowId": None,
                    "idempotencyKey": key,
                    "httpStatus": status,
                }
                if status in (400, 401, 403, 404):
                    with self._idempotency_lock:
                        self._idempotency_cache[key] = decision
                        self._idempotency_fingerprints[key] = fingerprint
                return decision
            except AbundanceEscrowRejected as exc:
                decision = {
                    **base,
                    "status": "approval_required" if exc.reason_code == "APPROVAL_REQUIRED" else "denied",
                    "reasonCode": exc.reason_code,
                    "reason": exc.reason,
                    "debit": False,
                    "escrowId": None,
                    "idempotencyKey": key,
                }
                with self._idempotency_lock:
                    self._idempotency_cache[key] = decision
                    self._idempotency_fingerprints[key] = fingerprint
                return decision
            except AbundanceConnectionError as exc:
                if attempt + 1 < attempts:
                    continue
                return {
                    **base,
                    "status": "unknown",
                    "reasonCode": exc.reason_code,
                    "reason": exc.reason,
                    "retryable": True,
                    "debit": False,
                    "escrowId": None,
                    "idempotencyKey": key,
                }
            except AbundanceError as exc:
                return {
                    **base,
                    "status": "unknown",
                    "reasonCode": exc.reason_code,
                    "reason": exc.reason,
                    "debit": False,
                    "escrowId": None,
                    "idempotencyKey": key,
                }

        if not isinstance(body, dict):
            return {
                **base,
                "status": "unknown",
                "reasonCode": "INVALID_RESPONSE",
                "reason": "daemon returned no JSON object",
                "debit": False,
                "escrowId": None,
                "idempotencyKey": key,
            }
        escrow = body.get("escrow") if isinstance(body.get("escrow"), dict) else {}
        escrow_id = escrow.get("id") or body.get("id")
        transaction = body.get("transaction") if isinstance(body.get("transaction"), dict) else {}
        if not escrow_id:
            return {
                **base,
                "status": "unknown",
                "reasonCode": "INVALID_RESPONSE",
                "reason": "daemon response missing escrow.id",
                "debit": False,
                "escrowId": None,
                "idempotencyKey": key,
            }
        decision = {
            **base,
            "status": "allowed",
            "reasonCode": None,
            "reason": None,
            "mandateId": (mandate or {}).get("mandateId") if isinstance(mandate, Mapping) else None,
            "policyVersionHash": transaction.get("policyVersionHash") or body.get("policyVersionHash"),
            "determiningPolicies": transaction.get("determiningPolicies") or body.get("determiningPolicies"),
            "escrowId": str(escrow_id),
            "escrowStatus": escrow.get("status"),
            "transactionId": transaction.get("id"),
            "debit": False,
            "idempotencyKey": key,
        }
        with self._idempotency_lock:
            self._idempotency_cache[key] = decision
            self._idempotency_fingerprints[key] = fingerprint
        if mandate is not None and hasattr(self.mandate_provider, "consume_nonce"):
            try:
                self.mandate_provider.consume_nonce(mandate)  # type: ignore[attr-defined]
            except Ap2MandateRefusedError:
                pass
        return decision

    # ---- AP2 mandate helpers ---------------------------------------------
    def issue_mandate(self, **kwargs: Any) -> dict[str, Any]:
        return self.mandate_provider.issue(**kwargs)

    def verify_mandate(
        self,
        mandate: Mapping[str, Any] | Ap2Mandate,
        *,
        signature: str | None = None,
        payment: Mapping[str, Any] | None = None,
        now_seconds: float | int | None = None,
        consume_nonce: bool = False,
        require_signature: bool = False,
    ) -> dict[str, Any]:
        return self.mandate_provider.verify(
            mandate,
            signature=signature,
            payment=payment,
            now_seconds=now_seconds,
            consume_nonce=consume_nonce,
            require_signature=require_signature,
        )
