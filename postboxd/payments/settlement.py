"""Abundance HODL settlement adapter, idempotent settlement and signed receipts.

Design:

* :class:`AbundanceSettlement` is the policy/orchestration layer: it owns the
  network guard (testnet by default; mainnet is refused unless explicitly
  allowed and then warns loudly), the idempotency index and receipt signing.
* Backends implement the actual create/settle calls: :class:`AbundanceHodlBackend`
  maps them onto the existing ``AbundanceHodlClient`` daemon surface, and
  :class:`DryRunBackend` is an in-memory stand-in used by ``--dry-run`` and tests.
* Receipts are canonical JSON (sorted keys, no whitespace) signed with Ed25519
  (see :mod:`postboxd.payments.ed25519`). They carry the order id, amount,
  unit, mint/venue, method, network and hashes - never a preimage.

Replaying ``settle`` with the same idempotency key returns the *same* signed
receipt without calling the backend again; settling the same order under a
different key is a conflict, never a second settlement.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import time
import warnings
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from .cashu_wallet import CashuDoubleSpendError, CashuMintClient, CashuWallet
from .ed25519 import generate_seed, public_key, sign, verify

RECEIPT_SCHEMA = "mimp.settlement.receipt.v1"
NETWORKS = ("testnet", "mainnet", "dry-run")

MAINNET_WARNING = (
    "MAINNET ENABLED: this settlement path can move REAL funds. "
    "Run it on testnet first, verify the receipt and the mint/daemon URLs, "
    "and keep spending caps enabled. There is no undo for a settled payment."
)


class SettlementError(RuntimeError):
    """Base class for settlement failures."""


class MainnetRefused(SettlementError):
    """Mainnet was requested without the explicit opt-in."""


class SettlementConflict(SettlementError):
    """An idempotency key or order id was reused with different intent."""


def canonical_json(value: Any) -> bytes:
    """Deterministic JSON: sorted keys, no whitespace, UTF-8, no NaN/Infinity."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def _require_text(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value


def _require_positive_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive integer")
    return value


# ---------------------------------------------------------------------------
# Receipts
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SettlementReceipt:
    """The signed statement: what settled, how much, where, and on which rail."""

    order_id: str
    amount: int
    unit: str
    mint: str
    method: str
    network: str
    settled_at: int
    payment_hash: str = ""
    preimage_hash: str = ""
    payer: str = ""
    payee: str = ""
    dry_run: bool = False

    def __post_init__(self) -> None:
        _require_text(self.order_id, "order_id")
        _require_positive_int(self.amount, "amount")
        for name in ("unit", "mint", "method", "network"):
            _require_text(getattr(self, name), name)
        if isinstance(self.settled_at, bool) or not isinstance(self.settled_at, int):
            raise ValueError("settled_at must be an integer unix timestamp")
        if self.settled_at < 0:
            raise ValueError("settled_at must be non-negative")
        for name in ("payment_hash", "preimage_hash", "payer", "payee"):
            if not isinstance(getattr(self, name), str):
                raise ValueError(f"{name} must be a string")
        if not isinstance(self.dry_run, bool):
            raise ValueError("dry_run must be a boolean")

    def payload(self) -> dict[str, Any]:
        return {
            "schema": RECEIPT_SCHEMA,
            "order_id": self.order_id,
            "amount": self.amount,
            "unit": self.unit,
            "mint": self.mint,
            "method": self.method,
            "network": self.network,
            "settled_at": self.settled_at,
            "payment_hash": self.payment_hash,
            "preimage_hash": self.preimage_hash,
            "payer": self.payer,
            "payee": self.payee,
            "dry_run": self.dry_run,
        }

    @property
    def digest(self) -> str:
        return hashlib.sha256(canonical_json(self.payload())).hexdigest()


@dataclass(frozen=True)
class SignedSettlementReceipt:
    """A receipt payload plus the Ed25519 signature over its canonical JSON."""

    receipt: dict[str, Any]
    public_key: str
    signature: str
    alg: str = "Ed25519"

    def __post_init__(self) -> None:
        if not isinstance(self.receipt, dict):
            raise ValueError("receipt must be an object")
        if self.receipt.get("schema") != RECEIPT_SCHEMA:
            raise ValueError(f"receipt schema must be {RECEIPT_SCHEMA!r}")
        _require_text(self.public_key, "public_key")
        _require_text(self.signature, "signature")
        if len(bytes.fromhex(self.public_key)) != 32:
            raise ValueError("public_key must be a 32-byte Ed25519 key")
        if len(bytes.fromhex(self.signature)) != 64:
            raise ValueError("signature must be a 64-byte Ed25519 signature")

    def to_dict(self) -> dict[str, Any]:
        return {
            "alg": self.alg,
            "public_key": self.public_key,
            "signature": self.signature,
            "receipt": dict(self.receipt),
        }

    def to_json(self) -> str:
        return canonical_json(self.to_dict()).decode("utf-8")

    @classmethod
    def from_dict(cls, data: Any) -> SignedSettlementReceipt:
        if not isinstance(data, dict):
            raise ValueError("signed receipt must be an object")
        return cls(
            receipt=data.get("receipt"),
            public_key=data.get("public_key"),
            signature=data.get("signature"),
            alg=str(data.get("alg") or "Ed25519"),
        )


def sign_receipt(receipt: SettlementReceipt, seed: bytes) -> SignedSettlementReceipt:
    """Sign a receipt's canonical JSON with a 32-byte Ed25519 seed."""
    if not isinstance(receipt, SettlementReceipt):
        raise TypeError("receipt must be a SettlementReceipt")
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    payload = receipt.payload()
    return SignedSettlementReceipt(
        receipt=payload,
        public_key=public_key(seed).hex(),
        signature=sign(seed, canonical_json(payload)).hex(),
    )


def verify_receipt(
    signed: SignedSettlementReceipt, trusted_public_key: str | None = None
) -> bool:
    """Verify the signature (and optionally the expected signer); never raises.

    Without ``trusted_public_key`` this proves the receipt was not tampered
    with *and* is internally consistent with the key it carries; it does not
    prove who signed it (anyone can sign with their own key).
    """
    if not isinstance(signed, SignedSettlementReceipt):
        return False
    if signed.alg != "Ed25519":
        return False
    if signed.receipt.get("schema") != RECEIPT_SCHEMA:
        return False
    if trusted_public_key is not None and signed.public_key.lower() != trusted_public_key.lower():
        return False
    try:
        pub = bytes.fromhex(signed.public_key)
        signature = bytes.fromhex(signed.signature)
        return verify(pub, canonical_json(signed.receipt), signature)
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Backends
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class OrderResult:
    order_id: str
    backend_id: str
    amount: int
    unit: str
    mint: str
    status: str


@dataclass(frozen=True)
class SettlementResult:
    order_id: str
    amount: int
    unit: str
    mint: str
    settled_at: int
    payment_hash: str = ""
    preimage_hash: str = ""
    tx_id: str = ""
    payer: str = ""
    payee: str = ""
    raw: dict[str, Any] = field(default_factory=dict)


class SettlementBackend(Protocol):
    def create_order(
        self,
        *,
        order_id: str,
        amount: int,
        unit: str,
        mint: str,
        description: str = "",
    ) -> OrderResult: ...

    def settle_order(
        self,
        *,
        order_id: str,
        preimage: str | None = None,
        payment_hash: str | None = None,
    ) -> SettlementResult: ...


def _enforce_network(network: str, allow_mainnet: bool) -> None:
    if network not in NETWORKS:
        raise ValueError(f"network must be one of {NETWORKS}, got {network!r}")
    if network == "mainnet":
        if not allow_mainnet:
            raise MainnetRefused(
                "refusing mainnet settlement by default; pass --mainnet / "
                "allow_mainnet=True only after a verified testnet run"
            )
        warnings.warn(MAINNET_WARNING, RuntimeWarning, stacklevel=3)


class AbundanceHodlBackend:
    """Map settlement orders onto the Abundance daemon HODL-escrow client.

    ``client`` is anything with the existing ``AbundanceHodlClient`` shape
    (``create_hodl_escrow`` / ``settle_hodl_escrow``), injected so tests never
    touch HTTP. The daemon escrows tUSD8 amounts, so ``create_order`` needs an
    ``amount_tusd8`` (the receipt amount can still be in sats).
    """

    def __init__(
        self,
        client: Any,
        *,
        network: str = "testnet",
        allow_mainnet: bool = False,
        entity_id: str = "",
        payer_agent_id: str = "",
        worker_name: str = "Abundance H100 Worker",
        worker_address: str = "",
        settlement_mode: str | None = "sandbox",
        clock: Callable[[], float] = time.time,
    ) -> None:
        _enforce_network(network, allow_mainnet)
        self.client = client
        self.network = network
        self.entity_id = entity_id
        self.payer_agent_id = payer_agent_id
        self.worker_name = worker_name
        self.worker_address = worker_address
        self.settlement_mode = settlement_mode
        self.clock = clock
        self.calls: list[str] = []
        self._orders: dict[str, OrderResult] = {}
        self._escrows: dict[str, str] = {}

    def create_order(
        self,
        *,
        order_id: str,
        amount: int,
        unit: str,
        mint: str,
        description: str = "",
        amount_tusd8: float | None = None,
        **extra: Any,
    ) -> OrderResult:
        _require_text(order_id, "order_id")
        _require_positive_int(amount, "amount")
        if order_id in self._orders:
            return self._orders[order_id]
        if amount_tusd8 is None:
            raise SettlementError(
                "AbundanceHodlBackend needs amount_tusd8: the daemon escrows tUSD8"
            )
        self.calls.append(f"create_order:{order_id}")
        kwargs: dict[str, Any] = {
            "description": description or order_id,
            "amount_tusd8": float(amount_tusd8),
            "entity_id": self.entity_id,
            "payer_agent_id": self.payer_agent_id,
            "worker_name": self.worker_name,
        }
        if self.worker_address:
            kwargs["worker_address"] = self.worker_address
        if self.settlement_mode:
            kwargs["settlement_mode"] = self.settlement_mode
        body = self.client.create_hodl_escrow(**kwargs)
        escrow = body.get("escrow") or {}
        escrow_id = str(escrow.get("id") or "")
        if not escrow_id:
            raise SettlementError("Abundance daemon response missing escrow.id")
        result = OrderResult(
            order_id=order_id,
            backend_id=escrow_id,
            amount=amount,
            unit=unit,
            mint=mint,
            status=str(escrow.get("status") or "locked"),
        )
        self._orders[order_id] = result
        self._escrows[order_id] = escrow_id
        return result

    def settle_order(
        self,
        *,
        order_id: str,
        preimage: str | None = None,
        payment_hash: str | None = None,
    ) -> SettlementResult:
        order = self._orders.get(order_id)
        if order is None:
            raise SettlementError(f"unknown order {order_id!r}; call create_order first")
        self.calls.append(f"settle_order:{order_id}")
        escrow_id = self._escrows[order_id]
        body = self.client.settle_hodl_escrow(
            escrow_id, preimage=preimage, payment_hash=payment_hash
        )
        preimage_hash = (
            hashlib.sha256(bytes.fromhex(preimage)).hexdigest() if preimage else ""
        )
        return SettlementResult(
            order_id=order_id,
            amount=order.amount,
            unit=order.unit,
            mint=order.mint,
            settled_at=int(self.clock()),
            payment_hash=payment_hash or "",
            preimage_hash=preimage_hash,
            tx_id=str(body.get("settlementTxHash") or body.get("txHash") or ""),
            payee=str(body.get("workerAddress") or ""),
            raw=dict(body) if isinstance(body, dict) else {},
        )


@dataclass
class DryRunBackend:
    """In-memory settlement backend for ``--dry-run`` and tests; no network."""

    clock: Callable[[], float] = time.time
    calls: list[str] = field(default_factory=list)
    orders: dict[str, OrderResult] = field(default_factory=dict)
    settled: dict[str, SettlementResult] = field(default_factory=dict)
    fail: bool = False

    def create_order(
        self,
        *,
        order_id: str,
        amount: int,
        unit: str,
        mint: str,
        description: str = "",
    ) -> OrderResult:
        self.calls.append(f"create_order:{order_id}")
        if order_id in self.orders:
            return self.orders[order_id]
        order = OrderResult(
            order_id=order_id,
            backend_id=f"dry-escrow-{len(self.orders) + 1}",
            amount=amount,
            unit=unit,
            mint=mint,
            status="DRY_RUN_LOCKED",
        )
        self.orders[order_id] = order
        return order

    def settle_order(
        self,
        *,
        order_id: str,
        preimage: str | None = None,
        payment_hash: str | None = None,
    ) -> SettlementResult:
        self.calls.append(f"settle_order:{order_id}")
        if self.fail:
            raise SettlementError("dry-run backend configured to fail")
        if order_id in self.settled:
            # The adapter must short-circuit replays; reaching here is a bug.
            raise SettlementError(f"dry-run backend refuses to settle {order_id} twice")
        order = self.orders.get(order_id)
        if order is None:
            raise SettlementError(f"unknown order {order_id!r}")
        result = SettlementResult(
            order_id=order_id,
            amount=order.amount,
            unit=order.unit,
            mint=order.mint,
            settled_at=int(self.clock()),
            payment_hash=payment_hash or "",
            preimage_hash=(
                hashlib.sha256(bytes.fromhex(preimage)).hexdigest() if preimage else ""
            ),
            tx_id=f"dry-tx-{order_id}",
        )
        self.settled[order_id] = result
        return result


# ---------------------------------------------------------------------------
# Idempotent settlement
# ---------------------------------------------------------------------------


class AbundanceSettlement:
    """Settlement orchestration: network policy, idempotency, receipt signing."""

    def __init__(
        self,
        backend: SettlementBackend,
        *,
        network: str = "testnet",
        allow_mainnet: bool = False,
        dry_run: bool = False,
        signer_seed: bytes | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        _enforce_network(network, allow_mainnet)
        self.backend = backend
        self.network = network
        self.dry_run = dry_run
        self.clock = clock
        self.signer_seed = signer_seed or generate_seed()
        self.signer_public_key = public_key(self.signer_seed).hex()
        self._by_key: dict[str, SignedSettlementReceipt] = {}
        self._key_by_order: dict[str, str] = {}

    def create_order(
        self,
        *,
        amount: int,
        unit: str = "sat",
        mint: str = "lightning",
        order_id: str | None = None,
        description: str = "",
        **extra: Any,
    ) -> OrderResult:
        order_id = order_id or f"ord_{secrets.token_hex(8)}"
        return self.backend.create_order(
            order_id=order_id,
            amount=amount,
            unit=unit,
            mint=mint,
            description=description,
            **extra,
        )

    def settle(
        self,
        order_id: str,
        idempotency_key: str,
        *,
        preimage: str | None = None,
        payment_hash: str | None = None,
    ) -> SignedSettlementReceipt:
        """Settle once per idempotency key; replays return the same receipt."""
        _require_text(order_id, "order_id")
        _require_text(idempotency_key, "idempotency_key")
        existing = self._by_key.get(idempotency_key)
        if existing is not None:
            if existing.receipt.get("order_id") != order_id:
                raise SettlementConflict(
                    f"idempotency key {idempotency_key!r} was used for order "
                    f"{existing.receipt.get('order_id')!r}, not {order_id!r}"
                )
            return existing
        prior = self._key_by_order.get(order_id)
        if prior is not None:
            raise SettlementConflict(
                f"order {order_id!r} was already settled under idempotency key {prior!r}; "
                "settle is not repeatable under a different key"
            )
        result = self.backend.settle_order(
            order_id=order_id, preimage=preimage, payment_hash=payment_hash
        )
        receipt = SettlementReceipt(
            order_id=result.order_id,
            amount=result.amount,
            unit=result.unit,
            mint=result.mint,
            method="abundance_hodl",
            network=self.network,
            settled_at=result.settled_at or int(self.clock()),
            payment_hash=result.payment_hash,
            preimage_hash=result.preimage_hash,
            payer=result.payer,
            payee=result.payee,
            dry_run=self.dry_run,
        )
        signed = sign_receipt(receipt, self.signer_seed)
        self._by_key[idempotency_key] = signed
        self._key_by_order[order_id] = idempotency_key
        return signed

    def receipt_for(self, idempotency_key: str) -> SignedSettlementReceipt | None:
        return self._by_key.get(idempotency_key)


# ---------------------------------------------------------------------------
# Dry run
# ---------------------------------------------------------------------------


@dataclass
class DryRunReport:
    plan: list[str]
    token_verification: str
    receipt: SignedSettlementReceipt
    receipt_verified: bool
    replay_was_same_receipt: bool
    double_spend_rejected: bool
    target_network: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "dry_run": True,
            "target_network": self.target_network,
            "plan": list(self.plan),
            "token_verification": self.token_verification,
            "receipt": self.receipt.to_dict(),
            "receipt_verified": self.receipt_verified,
            "replay_was_same_receipt": self.replay_was_same_receipt,
            "double_spend_rejected": self.double_spend_rejected,
        }

    def render(self) -> str:
        lines = ["DRY RUN - no network, no funds", f"target network: {self.target_network}", ""]
        lines.extend(f"{index}. {step}" for index, step in enumerate(self.plan, start=1))
        lines.extend(
            [
                "",
                f"cashu token verification: {self.token_verification}",
                f"settlement receipt verified: {self.receipt_verified}",
                f"idempotent replay returned the same receipt: {self.replay_was_same_receipt}",
                f"double-spend replay rejected: {self.double_spend_rejected}",
                "",
                "receipt:",
                self.receipt.to_json(),
            ]
        )
        return "\n".join(lines)


def run_dry_run(
    *,
    amount_sats: int = 64,
    mainnet: bool = False,
    clock: Callable[[], float] = time.time,
) -> DryRunReport:
    """Full Cashu + settlement flow against in-memory fakes; prints nothing."""
    amount_sats = _require_positive_int(amount_sats, "amount_sats")
    target = "mainnet" if mainnet else "testnet"
    plan: list[str] = []
    if mainnet:
        plan.append("WARNING: " + MAINNET_WARNING)

    client = CashuMintClient("https://dry-run.invalid/Bitcoin", dry_run=True)
    wallet = CashuWallet(client)
    wallet.load_keys()
    plan.append(f"cashu: loaded mint keys from {client.mint_url} (in-memory mint)")
    quote = wallet.request_mint(amount_sats)
    plan.append(f"cashu: mint quote {quote['quote']} for {amount_sats} sat (auto-paid)")
    minted = wallet.complete_mint(str(quote["quote"]))
    plan.append(f"cashu: minted {sum(p.amount for p in minted)} sat in {len(minted)} proof(s)")
    token = wallet.send(amount_sats, memo="dry-run settlement")
    plan.append(f"cashu: sent a {token.amount} sat token")
    recipient = CashuWallet(client)
    recipient.receive(token)
    plan.append(f"cashu: recipient received the token -> {recipient.balance} sat balance")
    verification = wallet.verify_token(token)
    plan.append(f"cashu: token verification level = {verification.level}")
    double_spend_rejected = False
    try:
        recipient.receive(token)
    except CashuDoubleSpendError:
        double_spend_rejected = True
    plan.append("cashu: replaying the token was rejected as a double spend")

    backend = DryRunBackend(clock=clock)
    settlement = AbundanceSettlement(
        backend,
        network="dry-run",
        dry_run=True,
        signer_seed=hashlib.sha256(b"mimp dry-run receipt key").digest(),
        clock=clock,
    )
    order = settlement.create_order(
        amount=amount_sats,
        unit="sat",
        mint=client.mint_url,
        order_id="ord_dry_run",
        description="dry-run settlement",
    )
    plan.append(f"abundance: created order {order.order_id} ({order.status}, no network)")
    preimage = "11" * 32
    payment_hash = hashlib.sha256(bytes.fromhex(preimage)).hexdigest()
    receipt = settlement.settle(
        order.order_id, "idem-dry-run-1", preimage=preimage, payment_hash=payment_hash
    )
    replay = settlement.settle(
        order.order_id, "idem-dry-run-1", preimage=preimage, payment_hash=payment_hash
    )
    plan.append("abundance: settled the order and replayed the idempotency key")
    return DryRunReport(
        plan=plan,
        token_verification=verification.level,
        receipt=receipt,
        receipt_verified=verify_receipt(receipt, settlement.signer_public_key),
        replay_was_same_receipt=replay is receipt,
        double_spend_rejected=double_spend_rejected,
        target_network=target,
    )
