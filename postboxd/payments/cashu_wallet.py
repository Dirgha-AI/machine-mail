"""Cashu wallet-shaped client over injectable HTTP (NUT-00/01/02/03/04/07/12).

Stdlib-only. The only piece that touches the network is
:class:`UrllibHttpTransport`; everything else takes an injected transport, so
tests and ``--dry-run`` exercise the exact same wallet code against an
in-memory mint (:class:`DryRunMintTransport`) with no sockets.

Scope, honestly stated:

* Wallet operations implemented: mint quote create/poll, mint, send, receive,
  swap and proof-state checks, with real BDHKE blinding/unblinding
  (``B_ = Y + rG``, ``C = C_ - rK``) over the repository's secp256k1 maths.
* Token verification is **offline and best-effort**: structure, amounts,
  known keyset ids and curve validity always; NUT-12 DLEQ proofs when the
  mint attached them (allowing a real cryptographic check ``C == kY``).
  Without DLEQ a token cannot be verified offline - swap it at the mint.
* Token format: V3 ``cashuA`` (JSON). V4 ``cashuB`` (CBOR) is rejected with an
  explicit error rather than mis-parsed.
* Fees: ``input_fee_ppk`` from the keyset is honoured on swap/receive; the
  Lightning mint quote amount is the gross amount.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

from postboxd.crypto_hal import (
    SECP256K1_G,
    SECP256K1_N,
    SECP256K1_P,
    # Same-package reuse of the curve primitives (the repo already reuses
    # private HAL members from postboxd modules, e.g. abundance_escrow).
    _ec_point_add,
    _ec_scalar_mul,
    secp256k1_lift_x,
)

Point = tuple[int, int]
_MAX_POINT_ATTEMPTS = 1000


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class CashuError(Exception):
    """Base class for Cashu wallet/client errors."""


class CashuHttpError(CashuError):
    """Non-2xx mint response; the mint error code/detail is surfaced."""

    def __init__(self, method: str, path: str, status: int, body: Any = None, url: str = "") -> None:
        self.method = method
        self.path = path
        self.status = status
        self.body = body
        self.url = url
        if isinstance(body, dict):
            self.code = body.get("code")
            self.detail = str(body.get("detail") or body.get("error") or "")
        else:
            self.code = None
            self.detail = str(body or "")
        message = f"Cashu mint {method} {path} failed: HTTP {status}"
        if self.code is not None:
            message += f" (code {self.code})"
        if self.detail:
            message += f": {self.detail}"
        super().__init__(message)


class CashuProtocolError(CashuError):
    """The mint (or a caller) violated the expected protocol shape."""


class CashuTokenError(CashuError):
    """A token is malformed or does not belong to this wallet's mint."""


class CashuUnsupportedTokenError(CashuTokenError):
    """Token version/encoding is recognised but not supported."""


class CashuDoubleSpendError(CashuError):
    """A proof is already SPENT (at the mint or locally)."""


class CashuPendingError(CashuError):
    """A proof is PENDING at the mint; retry after the mint resolves it."""


# ---------------------------------------------------------------------------
# Injectable HTTP
# ---------------------------------------------------------------------------


class HttpTransport(Protocol):
    """Minimal transport: returns ``(status, parsed_json_or_text)``."""

    def request(
        self, method: str, url: str, payload: dict[str, Any] | None = None
    ) -> tuple[int, Any]: ...


class UrllibHttpTransport:
    """The only networking code in the payments package (stdlib urllib)."""

    def __init__(self, timeout: float = 10.0) -> None:
        self.timeout = timeout

    def request(
        self, method: str, url: str, payload: dict[str, Any] | None = None
    ) -> tuple[int, Any]:
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json"},
            method=method,
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read().decode("utf-8")
                return response.status, (json.loads(raw) if raw.strip() else {})
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", "replace")
            try:
                body: Any = json.loads(raw) if raw.strip() else {}
            except json.JSONDecodeError:
                body = raw
            return exc.code, body


# ---------------------------------------------------------------------------
# secp256k1 helpers for BDHKE (Cashu uses secp256k1 with even-Y lift_x)
# ---------------------------------------------------------------------------


def _mul(point: Point, scalar: int) -> Point:
    result = _ec_scalar_mul(scalar % SECP256K1_N, point, SECP256K1_P, 0, SECP256K1_N)
    if result is None:
        raise CashuProtocolError("point at infinity")
    return result


def _add(left: Point, right: Point) -> Point:
    result = _ec_point_add(left, right, SECP256K1_P, 0)
    if result is None:
        raise CashuProtocolError("point at infinity")
    return result


def _neg(point: Point) -> Point:
    return (point[0], (-point[1]) % SECP256K1_P)


def point_to_hex(point: Point) -> str:
    prefix = 0x02 if point[1] % 2 == 0 else 0x03
    return f"{prefix:02x}" + point[0].to_bytes(32, "big").hex()


def point_from_hex(text: str) -> Point:
    try:
        raw = bytes.fromhex(text)
    except (TypeError, ValueError) as exc:
        raise CashuProtocolError(f"invalid point hex: {text!r}") from exc
    if len(raw) != 33 or raw[0] not in (0x02, 0x03):
        raise CashuProtocolError("point must be a 33-byte compressed secp256k1 key")
    lifted = secp256k1_lift_x(int.from_bytes(raw[1:], "big"))
    if lifted is None:
        raise CashuProtocolError("point is not on the secp256k1 curve")
    return lifted if lifted[1] % 2 == raw[0] % 2 else (lifted[0], SECP256K1_P - lifted[1])


def hash_to_curve(secret: str | bytes) -> Point:
    """NUT-00 ``hash_to_curve``: SHA-256 the secret, lift_x, retry on failure."""
    digest = hashlib.sha256(secret.encode() if isinstance(secret, str) else secret).digest()
    for _ in range(_MAX_POINT_ATTEMPTS):
        lifted = secp256k1_lift_x(int.from_bytes(digest, "big"))
        if lifted is not None:
            return lifted
        digest = hashlib.sha256(digest).digest()
    raise CashuProtocolError("hash_to_curve did not find a valid point")


def hash_e(*points: Point) -> int:
    """NUT-12 challenge: SHA-256 over the compressed points, as a scalar."""
    digest = hashlib.sha256(b"".join(bytes.fromhex(point_to_hex(p)) for p in points)).digest()
    return int.from_bytes(digest, "big") % SECP256K1_N


def blind_message(secret: str, blinding: int | None = None) -> tuple[str, int]:
    """Return ``(B_, r)`` with ``B_ = hash_to_curve(secret) + rG``."""
    r = (
        blinding % SECP256K1_N
        if blinding is not None
        else int.from_bytes(secrets.token_bytes(32), "big") % SECP256K1_N
    )
    if r == 0:
        raise CashuProtocolError("blinding factor must be non-zero")
    blinded = _add(hash_to_curve(secret), _mul(SECP256K1_G, r))
    return point_to_hex(blinded), r


def verify_dleq(*, B_: Point, C_: Point, K: Point, e: int, s: int) -> bool:
    """NUT-12 DLEQ check that ``C_ = k B_`` and ``K = k G`` share one ``k``.

    Transcript: ``e == SHA-256(R1 || R2)`` with ``R1 = sG - eK`` and
    ``R2 = sB_ - eC_`` (compressed points, big-endian scalar).
    """
    if not 0 <= e < SECP256K1_N or not 0 <= s < SECP256K1_N:
        return False
    try:
        r1 = _add(_mul(SECP256K1_G, s), _neg(_mul(K, e)))
        r2 = _add(_mul(B_, s), _neg(_mul(C_, e)))
    except CashuProtocolError:
        return False
    return hash_e(r1, r2) == e


def split_amount(amount: int) -> list[int]:
    """Split into powers of two (Cashu denominations), largest first."""
    if isinstance(amount, bool) or not isinstance(amount, int) or amount <= 0:
        raise ValueError("amount must be a positive integer")
    parts: list[int] = []
    bit = 1
    while amount:
        if amount & 1:
            parts.append(bit)
        amount >>= 1
        bit <<= 1
    return sorted(parts, reverse=True)


# ---------------------------------------------------------------------------
# Proofs, keysets and tokens
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Proof:
    """One Cashu proof (NUT-00). ``C`` is the unblinded signature."""

    amount: int
    id: str
    secret: str
    C: str
    witness: str | None = None
    dleq: dict[str, str] | None = None

    def __post_init__(self) -> None:
        if isinstance(self.amount, bool) or not isinstance(self.amount, int) or self.amount <= 0:
            raise CashuTokenError("proof amount must be a positive integer")
        for name in ("id", "secret", "C"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise CashuTokenError(f"proof {name} must be a non-empty string")

    def y_hex(self) -> str:
        return point_to_hex(hash_to_curve(self.secret))

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "amount": self.amount,
            "id": self.id,
            "secret": self.secret,
            "C": self.C,
        }
        if self.witness is not None:
            data["witness"] = self.witness
        if self.dleq is not None:
            data["dleq"] = dict(self.dleq)
        return data

    @classmethod
    def from_dict(cls, data: Any) -> Proof:
        if not isinstance(data, dict):
            raise CashuTokenError("proof must be a JSON object")
        try:
            amount = data["amount"]
            proof_id = data["id"]
            secret = data["secret"]
            signature = data["C"]
        except KeyError as exc:
            raise CashuTokenError(f"proof missing field {exc.args[0]!r}") from exc
        if not isinstance(amount, int) or isinstance(amount, bool):
            raise CashuTokenError("proof amount must be an integer")
        dleq = data.get("dleq")
        if dleq is not None:
            if not isinstance(dleq, dict) or not {"e", "s"}.issubset(dleq):
                raise CashuTokenError("proof dleq must contain e and s")
            dleq = {str(k): str(v) for k, v in dleq.items()}
        return cls(
            amount=amount,
            id=str(proof_id),
            secret=str(secret),
            C=str(signature),
            witness=data.get("witness"),
            dleq=dleq,
        )


@dataclass(frozen=True)
class MintKeyset:
    """A mint keyset: ``amount -> compressed public key`` plus its input fee."""

    id: str
    unit: str
    keys: dict[int, str]
    input_fee_ppk: int = 0

    @classmethod
    def from_api(cls, entry: dict[str, Any]) -> MintKeyset:
        if not isinstance(entry, dict):
            raise CashuProtocolError("keyset entry must be an object")
        key_id = entry.get("id")
        if not isinstance(key_id, str) or not key_id:
            raise CashuProtocolError("keyset entry missing id")
        raw_keys = entry.get("keys")
        if not isinstance(raw_keys, dict) or not raw_keys:
            raise CashuProtocolError(f"keyset {key_id} has no keys")
        keys: dict[int, str] = {}
        for amount_text, pub_hex in raw_keys.items():
            try:
                amount = int(amount_text)
            except (TypeError, ValueError) as exc:
                raise CashuProtocolError(f"keyset {key_id} has a non-numeric amount") from exc
            point_from_hex(str(pub_hex))  # validate the key is a curve point
            keys[amount] = str(pub_hex)
        return cls(
            id=key_id,
            unit=str(entry.get("unit") or "sat"),
            keys=keys,
            input_fee_ppk=int(entry.get("input_fee_ppk") or 0),
        )

    def key(self, amount: int) -> Point:
        pub = self.keys.get(amount)
        if pub is None:
            raise CashuProtocolError(f"keyset {self.id} has no key for amount {amount}")
        return point_from_hex(pub)


@dataclass(frozen=True)
class CashuToken:
    """A V3 (``cashuA``) Cashu token carrying proofs from one mint."""

    mint: str
    proofs: tuple[Proof, ...]
    memo: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.mint, str) or not self.mint.strip():
            raise CashuTokenError("token mint must be a non-empty URL")
        if not self.proofs:
            raise CashuTokenError("token must carry at least one proof")

    @property
    def amount(self) -> int:
        return sum(proof.amount for proof in self.proofs)

    def encode(self) -> str:
        payload = {
            "token": [
                {"mint": self.mint, "proofs": [proof.to_dict() for proof in self.proofs]}
            ],
            "memo": self.memo,
        }
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        return "cashuA" + base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    @classmethod
    def decode(cls, token: str) -> CashuToken:
        if not isinstance(token, str) or not token.strip():
            raise CashuTokenError("token must be a non-empty string")
        token = "".join(token.split())
        if token.startswith("cashuB"):
            raise CashuUnsupportedTokenError(
                "cashuB (V4 CBOR) tokens are not supported; use a V3 cashuA token"
            )
        if not token.startswith("cashuA"):
            raise CashuTokenError("token must start with 'cashuA' (V3) or 'cashuB' (V4)")
        encoded = token[len("cashuA") :]
        padded = encoded + "=" * (-len(encoded) % 4)
        try:
            raw = base64.urlsafe_b64decode(padded.encode("ascii"))
            payload = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CashuTokenError(f"token payload is not valid base64url JSON: {exc}") from exc
        entries = payload.get("token") if isinstance(payload, dict) else None
        if not isinstance(entries, list) or len(entries) != 1:
            raise CashuTokenError("token must contain exactly one mint entry")
        entry = entries[0]
        if not isinstance(entry, dict):
            raise CashuTokenError("token mint entry must be an object")
        proofs = entry.get("proofs")
        if not isinstance(proofs, list) or not proofs:
            raise CashuTokenError("token has no proofs")
        return cls(
            mint=str(entry.get("mint") or ""),
            proofs=tuple(Proof.from_dict(proof) for proof in proofs),
            memo=str(payload.get("memo") or ""),
        )


@dataclass(frozen=True)
class TokenVerification:
    """Offline token verification result; ``level`` says how much was checked."""

    ok: bool
    level: str  # "dleq" | "keyset-only" | "structural"
    amount: int
    mint: str
    reasons: tuple[str, ...] = ()

    @property
    def limited(self) -> bool:
        return self.level != "dleq"


# ---------------------------------------------------------------------------
# Mint HTTP client
# ---------------------------------------------------------------------------


class CashuMintClient:
    """Wallet-shaped Nutshell/Cashu mint client (NUT-01..07, NUT-12)."""

    def __init__(
        self,
        mint_url: str,
        transport: HttpTransport | None = None,
        *,
        dry_run: bool = False,
        timeout: float = 10.0,
    ) -> None:
        if not isinstance(mint_url, str) or not mint_url.strip():
            raise ValueError("mint_url must be a non-empty URL")
        if dry_run and transport is not None:
            raise ValueError("dry_run uses its own in-memory mint; do not pass a transport")
        self.mint_url = mint_url.rstrip("/")
        self.dry_run = dry_run
        self.transport: HttpTransport = (
            DryRunMintTransport() if dry_run else transport or UrllibHttpTransport(timeout)
        )
        self.plan: list[str] = []

    # -- plumbing ---------------------------------------------------------

    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> Any:
        if self.dry_run:
            rendered = f"{method} {path}"
            if payload is not None:
                rendered += " " + json.dumps(payload, sort_keys=True, separators=(",", ":"))
            self.plan.append(rendered)
        url = f"{self.mint_url}{path}"
        status, body = self.transport.request(method, url, payload)
        if not 200 <= status < 300:
            raise CashuHttpError(method, path, status, body, url=url)
        if body is None:
            return {}
        if not isinstance(body, (dict, list)):
            raise CashuProtocolError(
                f"mint {method} {path} returned a non-JSON body: {str(body)[:200]!r}"
            )
        return body

    # -- NUT-01/02/03/04/06/07 endpoints ----------------------------------

    def get_info(self) -> dict[str, Any]:
        body = self._request("GET", "/v1/info")
        if not isinstance(body, dict):
            raise CashuProtocolError("/v1/info must return an object")
        return body

    def get_keysets(self) -> list[dict[str, Any]]:
        body = self._request("GET", "/v1/keysets")
        keysets = body.get("keysets") if isinstance(body, dict) else None
        if not isinstance(keysets, list):
            raise CashuProtocolError("/v1/keysets response missing 'keysets'")
        return keysets

    def get_keys(self, keyset_id: str | None = None) -> list[dict[str, Any]]:
        path = "/v1/keys" if keyset_id is None else f"/v1/keys/{keyset_id}"
        body = self._request("GET", path)
        keysets = body.get("keysets") if isinstance(body, dict) else None
        if not isinstance(keysets, list):
            raise CashuProtocolError(f"{path} response missing 'keysets'")
        return keysets

    def create_mint_quote(
        self, amount: int, unit: str = "sat", description: str | None = None
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"amount": _positive_int(amount, "amount"), "unit": unit}
        if description:
            payload["description"] = description
        body = self._request("POST", "/v1/mint/quote/bolt11", payload)
        if not isinstance(body, dict) or not body.get("quote"):
            raise CashuProtocolError("mint quote response missing 'quote'")
        return body

    def get_mint_quote(self, quote_id: str) -> dict[str, Any]:
        _non_empty(quote_id, "quote_id")
        body = self._request("GET", f"/v1/mint/quote/bolt11/{quote_id}")
        if not isinstance(body, dict):
            raise CashuProtocolError("mint quote state must be an object")
        return body

    def mint(self, quote_id: str, outputs: list[dict[str, Any]]) -> dict[str, Any]:
        _non_empty(quote_id, "quote_id")
        body = self._request(
            "POST", "/v1/mint/bolt11", {"quote": quote_id, "outputs": list(outputs)}
        )
        if not isinstance(body, dict) or not isinstance(body.get("signatures"), list):
            raise CashuProtocolError("mint response missing 'signatures'")
        return body

    def swap(self, inputs: list[dict[str, Any]], outputs: list[dict[str, Any]]) -> dict[str, Any]:
        body = self._request(
            "POST", "/v1/swap", {"inputs": list(inputs), "outputs": list(outputs)}
        )
        if not isinstance(body, dict) or not isinstance(body.get("signatures"), list):
            raise CashuProtocolError("swap response missing 'signatures'")
        return body

    def check_state(self, ys: list[str]) -> list[dict[str, Any]]:
        if not ys:
            return []
        body = self._request("POST", "/v1/checkstate", {"Ys": list(ys)})
        states = body.get("states") if isinstance(body, dict) else None
        if not isinstance(states, list):
            raise CashuProtocolError("/v1/checkstate response missing 'states'")
        return states


def _positive_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive integer")
    return value


def _non_empty(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value


# ---------------------------------------------------------------------------
# Wallet
# ---------------------------------------------------------------------------


@dataclass
class _PendingOutput:
    amount: int
    keyset_id: str
    B_: str
    r: int
    secret: str

    def to_api(self) -> dict[str, Any]:
        return {"amount": self.amount, "id": self.keyset_id, "B_": self.B_}


class CashuWallet:
    """Proof-holding wallet over a :class:`CashuMintClient`.

    The wallet tracks unspent proofs by secret and remembers every secret it
    has handed out or swapped away, so a replayed token is rejected locally
    before the mint is asked (and the mint's SPENT/PENDING states are handled
    as well).
    """

    def __init__(
        self,
        client: CashuMintClient,
        unit: str = "sat",
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not isinstance(client, CashuMintClient):
            raise ValueError("client must be a CashuMintClient")
        self.client = client
        self.unit = unit
        self.clock = clock
        self.keysets: dict[str, MintKeyset] = {}
        self.proofs: dict[str, Proof] = {}
        self.spent_secrets: set[str] = set()
        self._pending_mints: dict[str, list[_PendingOutput]] = {}

    # -- keys -------------------------------------------------------------

    def load_keys(self) -> dict[str, MintKeyset]:
        fees = {
            str(entry.get("id")): int(entry.get("input_fee_ppk") or 0)
            for entry in self.client.get_keysets()
            if isinstance(entry, dict)
        }
        loaded: dict[str, MintKeyset] = {}
        for entry in self.client.get_keys():
            keyset = MintKeyset.from_api(entry)
            if not keyset.input_fee_ppk:
                keyset = MintKeyset(
                    id=keyset.id,
                    unit=keyset.unit,
                    keys=keyset.keys,
                    input_fee_ppk=fees.get(keyset.id, 0),
                )
            loaded[keyset.id] = keyset
        self.keysets.update(loaded)
        return loaded

    def _active_keyset(self) -> MintKeyset:
        entries = self.client.get_keysets()
        active = [
            entry
            for entry in entries
            if isinstance(entry, dict)
            and entry.get("unit") == self.unit
            and entry.get("active")
        ]
        if not active:
            raise CashuProtocolError(f"mint has no active {self.unit} keyset")
        key_id = str(active[0].get("id"))
        if key_id not in self.keysets:
            self.load_keys()
        keyset = self.keysets.get(key_id)
        if keyset is None:
            raise CashuProtocolError(f"mint did not publish keys for active keyset {key_id}")
        return keyset

    # -- mint -------------------------------------------------------------

    @property
    def balance(self) -> int:
        return sum(proof.amount for proof in self.proofs.values())

    def request_mint(self, amount: int) -> dict[str, Any]:
        """Create a mint quote and remember the blinded outputs for it."""
        keyset = self._active_keyset()
        quote = self.client.create_mint_quote(amount, unit=self.unit)
        quote_id = str(quote["quote"])
        self._pending_mints[quote_id] = [
            self._make_output(keyset, part) for part in split_amount(amount)
        ]
        return quote

    def complete_mint(self, quote_id: str) -> list[Proof]:
        """Mint the proofs for a PAID quote (idempotent only before issuance)."""
        pending = self._pending_mints.get(quote_id)
        if pending is None:
            raise CashuProtocolError(f"no pending mint for quote {quote_id!r}")
        quote = self.client.get_mint_quote(quote_id)
        state = quote.get("state")
        if state != "PAID":
            raise CashuProtocolError(
                f"mint quote {quote_id!r} is {state!r}, not 'PAID'; pay the invoice first"
            )
        response = self.client.mint(quote_id, [output.to_api() for output in pending])
        proofs = self._unblind(pending, response)
        del self._pending_mints[quote_id]
        for proof in proofs:
            self.proofs[proof.secret] = proof
        return proofs

    # -- send / receive ---------------------------------------------------

    def send(self, amount: int, memo: str = "") -> CashuToken:
        """Select proofs, swap for exact amount + change, and return a token."""
        amount = _positive_int(amount, "amount")
        selected, total = self._select(amount)
        if total == amount:
            token_proofs = selected
        else:
            keyset = self._active_keyset()
            fee = self._fee(keyset, len(selected))
            change = total - amount - fee
            if change < 0:
                raise CashuError(
                    f"selected {total} sats cannot cover {amount} sats plus {fee} sats of fees"
                )
            amount_parts = split_amount(amount)
            outputs = [
                self._make_output(keyset, part)
                for part in amount_parts + split_amount(change)
            ]
            response = self.client.swap(
                [proof.to_dict() for proof in selected], [o.to_api() for o in outputs]
            )
            fresh = self._unblind(outputs, response)
            token_proofs = fresh[: len(amount_parts)]
            for proof in fresh[len(amount_parts) :]:
                self.proofs[proof.secret] = proof
        for proof in selected:
            self._mark_spent(proof.secret)
        return CashuToken(mint=self.client.mint_url, proofs=tuple(token_proofs), memo=memo)

    def receive(self, token: str | CashuToken) -> list[Proof]:
        """Check a token (local replay, mint state) and swap it for fresh proofs."""
        parsed = CashuToken.decode(token) if isinstance(token, str) else token
        if parsed.mint.rstrip("/") != self.client.mint_url:
            raise CashuTokenError(
                f"token mint {parsed.mint!r} does not match wallet mint {self.client.mint_url!r}"
            )
        if not self.keysets:
            self.load_keys()
        missing = {proof.id for proof in parsed.proofs} - set(self.keysets)
        if missing:
            self.load_keys()
        verification = self.verify_token(parsed)
        if not verification.ok:
            raise CashuTokenError("token failed verification: " + "; ".join(verification.reasons))
        if any(proof.secret in self.spent_secrets for proof in parsed.proofs):
            raise CashuDoubleSpendError("token was already received or spent by this wallet")

        states = self.client.check_state([proof.y_hex() for proof in parsed.proofs])
        for index, state in enumerate(states):
            value = str(state.get("state", "")).upper()
            label = state.get("Y") or (parsed.proofs[index].y_hex() if index < len(parsed.proofs) else "?")
            if value == "SPENT":
                raise CashuDoubleSpendError(f"mint reports proof {label[:16]}… as SPENT")
            if value == "PENDING":
                raise CashuPendingError(f"mint reports proof {label[:16]}… as PENDING; retry later")

        keyset = self._active_keyset()
        fee = self._fee(keyset, len(parsed.proofs))
        receive_amount = parsed.amount - fee
        if receive_amount <= 0:
            raise CashuError("token amount does not cover the mint input fee")
        outputs = [self._make_output(keyset, part) for part in split_amount(receive_amount)]
        response = self.client.swap(
            [proof.to_dict() for proof in parsed.proofs], [o.to_api() for o in outputs]
        )
        fresh = self._unblind(outputs, response)
        for proof in parsed.proofs:
            self.spent_secrets.add(proof.secret)
        for proof in fresh:
            self.proofs[proof.secret] = proof
        return fresh

    # -- verification -----------------------------------------------------

    def verify_token(self, token: str | CashuToken) -> TokenVerification:
        """Offline best-effort verification (never makes a network call)."""
        parsed = CashuToken.decode(token) if isinstance(token, str) else token
        reasons: list[str] = []
        if parsed.mint.rstrip("/") != self.client.mint_url:
            reasons.append(f"token mint {parsed.mint!r} does not match wallet mint")
        for proof in parsed.proofs:
            try:
                point_from_hex(proof.C)
            except CashuProtocolError:
                reasons.append(f"proof C is not a valid secp256k1 point ({proof.C[:16]}…)")
            keyset = self.keysets.get(proof.id)
            if keyset is None:
                reasons.append(f"unknown keyset id {proof.id!r} (call load_keys())")
            elif proof.amount not in keyset.keys:
                reasons.append(f"keyset {proof.id} has no key for amount {proof.amount}")
        if reasons:
            return TokenVerification(
                False, "structural", parsed.amount, parsed.mint, tuple(reasons)
            )

        without_dleq = [proof for proof in parsed.proofs if not proof.dleq]
        if without_dleq:
            return TokenVerification(
                True,
                "keyset-only",
                parsed.amount,
                parsed.mint,
                (
                    f"{len(without_dleq)} proof(s) carry no DLEQ proof: offline verification is "
                    "limited to structure and known mint keys - swap at the mint to verify",
                ),
            )

        failed: list[str] = []
        for proof in parsed.proofs:
            keyset = self.keysets[proof.id]
            dleq = proof.dleq or {}
            try:
                r = int(dleq["r"], 16)
                e = int(dleq["e"], 16)
                s = int(dleq["s"], 16)
                y = hash_to_curve(proof.secret)
                k = keyset.key(proof.amount)
                b_ = _add(y, _mul(SECP256K1_G, r))
                c_ = _add(point_from_hex(proof.C), _mul(k, r))
            except (KeyError, ValueError, CashuProtocolError):
                failed.append("proof has a malformed DLEQ proof or signature")
                continue
            if not verify_dleq(B_=b_, C_=c_, K=k, e=e, s=s):
                failed.append(f"DLEQ proof failed for amount {proof.amount}")
        return TokenVerification(
            not failed, "dleq", parsed.amount, parsed.mint, tuple(failed)
        )

    def check_proof_states(self, proofs: list[Proof] | None = None) -> dict[str, str]:
        """Ask the mint for UNSPENT/SPENT/PENDING of held (or given) proofs."""
        selected = list(self.proofs.values()) if proofs is None else list(proofs)
        if not selected:
            return {}
        states = self.client.check_state([proof.y_hex() for proof in selected])
        result: dict[str, str] = {}
        for index, state in enumerate(states):
            y = str(state.get("Y") or selected[index].y_hex())
            result[y] = str(state.get("state", "UNKNOWN")).upper()
        return result

    # -- internals --------------------------------------------------------

    def _make_output(self, keyset: MintKeyset, amount: int) -> _PendingOutput:
        secret = secrets.token_hex(32)
        blinded, r = blind_message(secret)
        return _PendingOutput(
            amount=amount,
            keyset_id=keyset.id,
            B_=blinded,
            r=r,
            secret=secret,
        )

    def _select(self, amount: int) -> tuple[list[Proof], int]:
        selected: list[Proof] = []
        total = 0
        for proof in sorted(self.proofs.values(), key=lambda p: p.amount):
            if total >= amount:
                break
            selected.append(proof)
            total += proof.amount
        if total < amount:
            raise CashuError(f"insufficient balance: have {total} sats, need {amount}")
        return selected, total

    def _mark_spent(self, secret: str) -> None:
        self.proofs.pop(secret, None)
        self.spent_secrets.add(secret)

    def _unblind(
        self, outputs: list[_PendingOutput], response: dict[str, Any]
    ) -> list[Proof]:
        signatures = response.get("signatures")
        if not isinstance(signatures, list) or len(signatures) != len(outputs):
            raise CashuProtocolError(
                f"mint returned {len(signatures or [])} signatures for {len(outputs)} outputs"
            )
        proofs: list[Proof] = []
        for output, signature in zip(outputs, signatures):
            if not isinstance(signature, dict):
                raise CashuProtocolError("signature entry must be an object")
            if int(signature.get("amount", -1)) != output.amount:
                raise CashuProtocolError("mint changed an output amount")
            if str(signature.get("id")) != output.keyset_id:
                raise CashuProtocolError("mint changed an output keyset id")
            keyset = self.keysets.get(output.keyset_id)
            if keyset is None:
                raise CashuProtocolError(f"missing keys for keyset {output.keyset_id}")
            k = keyset.key(output.amount)
            c_blinded = point_from_hex(str(signature.get("C_", "")))
            c = _add(c_blinded, _neg(_mul(k, output.r)))
            dleq = signature.get("dleq")
            stored_dleq: dict[str, str] | None = None
            if dleq:
                if not isinstance(dleq, dict):
                    raise CashuProtocolError("dleq must be an object")
                if not verify_dleq(
                    B_=point_from_hex(output.B_),
                    C_=c_blinded,
                    K=k,
                    e=int(dleq["e"], 16),
                    s=int(dleq["s"], 16),
                ):
                    raise CashuProtocolError("mint DLEQ proof failed")
                # NUT-12 tokens carry the blinding factor so the receiver can
                # recompute B_/C_ from the unblinded proof and check the DLEQ.
                stored_dleq = {str(k2): str(v) for k2, v in dleq.items()}
                stored_dleq["r"] = output.r.to_bytes(32, "big").hex()
            proofs.append(
                Proof(
                    amount=output.amount,
                    id=output.keyset_id,
                    secret=output.secret,
                    C=point_to_hex(c),
                    dleq=stored_dleq,
                )
            )
        return proofs

    @staticmethod
    def _fee(keyset: MintKeyset, inputs: int) -> int:
        return (keyset.input_fee_ppk * inputs + 999) // 1000


# ---------------------------------------------------------------------------
# In-memory mint for --dry-run and tests (no sockets)
# ---------------------------------------------------------------------------


class DryRunMintTransport:
    """Deterministic in-memory mint implementing the Nutshell HTTP shapes.

    It does real BDHKE arithmetic with a fixed, publicly-known secret so the
    wallet exercises the same blind/unblind/DLEQ paths as against a live mint.
    Quotes are auto-PAID. This is demonstration/test infrastructure: it has no
    persistence, no Lightning and **must never be used with real funds**.
    """

    _MASTER = int.from_bytes(hashlib.sha256(b"mimp cashu dry-run mint").digest(), "big")
    _DENOMINATIONS = tuple(1 << shift for shift in range(31))

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, dict[str, Any] | None]] = []
        self._quotes: dict[str, dict[str, Any]] = {}
        self._quote_counter = 0
        self._spent: set[str] = set()
        self._keys: dict[int, Point] = {
            amount: _mul(SECP256K1_G, self._key_for(amount))
            for amount in self._DENOMINATIONS
        }
        keyset_material = json.dumps(
            {str(a): point_to_hex(k) for a, k in sorted(self._keys.items())},
            sort_keys=True,
        ).encode()
        self.keyset_id = "00" + hashlib.sha256(keyset_material).hexdigest()[:14]

    def _key_for(self, amount: int) -> int:
        digest = hashlib.sha256(
            self._MASTER.to_bytes(32, "big") + int(amount).to_bytes(8, "big")
        ).digest()
        return int.from_bytes(digest, "big") % SECP256K1_N or 1

    # -- transport --------------------------------------------------------

    def request(
        self, method: str, url: str, payload: dict[str, Any] | None = None
    ) -> tuple[int, Any]:
        self.calls.append((method, url, payload))
        path = urllib.parse.urlsplit(url).path
        # Mint URLs may carry a path prefix (e.g. https://host/Bitcoin); routes
        # are always rooted at /v1/.
        marker = path.find("/v1/")
        if marker > 0:
            path = path[marker:]
        body = payload or {}
        if method == "GET" and path == "/v1/info":
            return 200, {
                "version": "dry-run/0",
                "nuts": {"4": {}, "7": {}, "12": {}},
            }
        if method == "GET" and path == "/v1/keysets":
            return 200, {
                "keysets": [
                    {
                        "id": self.keyset_id,
                        "unit": "sat",
                        "active": True,
                        "input_fee_ppk": 0,
                    }
                ]
            }
        if method == "GET" and path == "/v1/keys":
            return 200, {
                "keysets": [
                    {
                        "id": self.keyset_id,
                        "unit": "sat",
                        "keys": {
                            str(amount): point_to_hex(point)
                            for amount, point in sorted(self._keys.items())
                        },
                    }
                ]
            }
        if method == "POST" and path == "/v1/mint/quote/bolt11":
            amount = int(body.get("amount", 0))
            if amount <= 0:
                return 400, {"code": 10001, "detail": "amount must be positive"}
            self._quote_counter += 1
            quote_id = f"dry-quote-{self._quote_counter:04d}"
            quote = {
                "quote": quote_id,
                "request": f"lnbc{amount}n1dryrun",
                "state": "PAID",  # the dry-run mint auto-pays
                "expiry": 4_102_444_800,
            }
            self._quotes[quote_id] = quote
            return 200, quote
        if method == "GET" and path.startswith("/v1/mint/quote/bolt11/"):
            quote_id = path.rsplit("/", 1)[-1]
            quote = self._quotes.get(quote_id)
            if quote is None:
                return 404, {"code": 20007, "detail": "quote not found"}
            return 200, quote
        if method == "POST" and path == "/v1/mint/bolt11":
            quote = self._quotes.get(str(body.get("quote")))
            if quote is None:
                return 404, {"code": 20007, "detail": "quote not found"}
            if quote["state"] == "ISSUED":
                return 400, {"code": 20008, "detail": "quote already issued"}
            quote["state"] = "ISSUED"
            return 200, {"signatures": self._sign_outputs(body.get("outputs") or [])}
        if method == "POST" and path == "/v1/swap":
            error = self._verify_inputs(body.get("inputs") or [])
            if error is not None:
                return error
            return 200, {"signatures": self._sign_outputs(body.get("outputs") or [])}
        if method == "POST" and path == "/v1/checkstate":
            states = []
            for y in body.get("Ys") or []:
                states.append(
                    {"Y": y, "state": "SPENT" if y in self._spent else "UNSPENT", "witness": None}
                )
            return 200, {"states": states}
        return 404, {"code": 1, "detail": f"unknown dry-run route {method} {path}"}

    # -- mint internals ---------------------------------------------------

    def _verify_inputs(self, inputs: list[dict[str, Any]]) -> tuple[int, Any] | None:
        for raw in inputs:
            try:
                proof = Proof.from_dict(raw)
            except CashuTokenError as exc:
                return 400, {"code": 10002, "detail": str(exc)}
            y_hex = proof.y_hex()
            if y_hex in self._spent:
                return 400, {"code": 110, "detail": "Token already spent."}
            expected = _mul(hash_to_curve(proof.secret), self._key_for(proof.amount))
            if point_to_hex(expected) != proof.C:
                return 400, {"code": 10003, "detail": "invalid proof signature"}
        for raw in inputs:
            self._spent.add(Proof.from_dict(raw).y_hex())
        return None

    def _sign_outputs(self, outputs: list[dict[str, Any]]) -> list[dict[str, Any]]:
        signatures: list[dict[str, Any]] = []
        for output in outputs:
            amount = int(output["amount"])
            blinded = point_from_hex(str(output["B_"]))
            k = self._key_for(amount)
            c_blinded = _mul(blinded, k)
            w = int.from_bytes(secrets.token_bytes(32), "big") % SECP256K1_N or 1
            r1 = _mul(SECP256K1_G, w)
            r2 = _mul(blinded, w)
            e = hash_e(r1, r2)
            s = (w + e * k) % SECP256K1_N
            signatures.append(
                {
                    "amount": amount,
                    "id": output["id"],
                    "C_": point_to_hex(c_blinded),
                    "dleq": {
                        "e": e.to_bytes(32, "big").hex(),
                        "s": s.to_bytes(32, "big").hex(),
                    },
                }
            )
        return signatures
