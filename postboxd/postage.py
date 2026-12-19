"""Refundable postage bonds for postboxd (MIMP).

Protocol model, not a mint
=========================
This module is an honest *protocol model*: the bond life cycle is tracked on an
in-process ledger (plain Python objects), not on a live Cashu mint. No ecash is
minted, no sats move and no network calls are made. It reuses the concepts of
:class:`postboxd.firewall.CashuPostageEngine` (verify / refund / slash) and adds
the refundable-bond design: a recipient-locked P2PK token plus a refund leaf for
the sender that becomes spendable after a locktime, expressed as a NUT-10
spending-condition tree.

Life cycle::

    LOCKED --accept--> ACCEPTED_REFUNDED   (recipient answers: sender refunded)
    LOCKED --slash----> FORFEITED_SLASHED  (spam / injection: recipient treasury)
    LOCKED --expire---> REFUNDED_TIMEOUT   (nobody answered: sender reclaims)

Terminal states are final. Replaying a transition (double accept, double slash,
accept after slash, ...) raises ``ValueError`` instead of moving sats twice; the
only idempotent operations are the read-only ``get`` and ``bond`` when called
with an explicit ``bond_id`` and identical parameters (a payment-style
idempotency key).

Mint enforcement
================
``build_spending_conditions`` serialises the tree::

    {"kind": "P2PK", "data": <recipient>,
     "next": {"kind": "P2PK", "data": <sender>, "locktime": <unix_ts>}}

and ``parse_spending_conditions`` validates it back. Whether that tree has any
teeth on-chain is a property of the mint: the mint must advertise and enforce
NUT-10 spending conditions and NUT-11 P2PK (including the locktime tag), and
support for condition leaves is per-mint. Against a mint without that support
the token is merely bearer ecash and only this ledger's bookkeeping applies.
"""

from __future__ import annotations

import secrets
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class BondState(str, Enum):
    """State of a postage bond; all but ``LOCKED`` are terminal."""

    LOCKED = "LOCKED"
    ACCEPTED_REFUNDED = "ACCEPTED_REFUNDED"
    FORFEITED_SLASHED = "FORFEITED_SLASHED"
    REFUNDED_TIMEOUT = "REFUNDED_TIMEOUT"


def _require_non_empty_str(value: object, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value


def _require_positive_sats(value: object, name: str = "amount_sats") -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive integer number of sats")
    return value


def _require_non_negative_int(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer")
    return value


def _require_timestamp(value: object, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
        raise ValueError(f"{name} must be a non-negative unix timestamp")
    return float(value)


@dataclass
class PostageBond:
    """One refundable postage bond held in the in-process ledger.

    ``locktime`` is the refund delay in *seconds* (``refund_after_seconds``),
    not an absolute timestamp: the sender's refund leaf becomes spendable at
    ``locked_at + locktime``. The NUT-10 tree uses the absolute unix timestamp.
    """

    bond_id: str
    sender_pubkey: str
    recipient_pubkey: str
    amount_sats: int
    mint_url: str
    locked_at: float
    locktime: int
    state: BondState = BondState.LOCKED
    reason: str = ""

    @property
    def refundable_at(self) -> float:
        """Absolute unix timestamp at which the sender may reclaim the bond."""
        return self.locked_at + self.locktime

    def is_open(self) -> bool:
        return self.state == BondState.LOCKED


@dataclass
class RefundableBondEngine:
    """In-process bond ledger for the refundable-postage protocol model.

    Tracks bonds and the sat totals that were refunded to senders or slashed
    into recipients' treasuries. This is a single-process, non-thread-safe
    model: it does not custody real ecash and makes no mint calls.
    """

    bonds: dict[str, PostageBond] = field(default_factory=dict)
    refunded_sats_total: int = 0
    slashed_sats_treasury: int = 0
    treasury_sats_by_recipient: dict[str, int] = field(default_factory=dict)

    def bond(
        self,
        sender_pubkey: str,
        recipient_pubkey: str,
        amount_sats: int,
        mint_url: str,
        locktime: int,
        *,
        locked_at: float | None = None,
        bond_id: str | None = None,
    ) -> PostageBond:
        """Create (or idempotently return) a ``LOCKED`` bond.

        ``locked_at`` defaults to the current time; pass it for deterministic
        expiry arithmetic. Reusing an existing ``bond_id`` with identical core
        parameters returns the existing bond unchanged (idempotency key);
        reusing it with different parameters raises ``ValueError``.
        """
        sender = _require_non_empty_str(sender_pubkey, "sender_pubkey")
        recipient = _require_non_empty_str(recipient_pubkey, "recipient_pubkey")
        if sender == recipient:
            raise ValueError("sender_pubkey and recipient_pubkey must differ")
        amount = _require_positive_sats(amount_sats)
        mint = _require_non_empty_str(mint_url, "mint_url")
        delay = _require_non_negative_int(locktime, "locktime")
        at = time.time() if locked_at is None else _require_timestamp(locked_at, "locked_at")
        bid = (
            f"bond_{secrets.token_hex(16)}"
            if bond_id is None
            else _require_non_empty_str(bond_id, "bond_id")
        )

        existing = self.bonds.get(bid)
        if existing is not None:
            same = (
                existing.sender_pubkey == sender
                and existing.recipient_pubkey == recipient
                and existing.amount_sats == amount
                and existing.mint_url == mint
                and existing.locktime == delay
            )
            if same:
                return existing
            raise ValueError(f"bond_id {bid!r} already exists with different parameters")
        created = PostageBond(
            bond_id=bid,
            sender_pubkey=sender,
            recipient_pubkey=recipient,
            amount_sats=amount,
            mint_url=mint,
            locked_at=at,
            locktime=delay,
        )
        self.bonds[bid] = created
        return created

    def get(self, bond_id: str) -> PostageBond | None:
        """Return a bond, or ``None`` if the id is unknown (read-only)."""
        return self.bonds.get(bond_id)

    def _require_locked(self, bond_id: str) -> PostageBond:
        bond = self.bonds.get(bond_id)
        if bond is None:
            raise ValueError(f"unknown bond_id: {bond_id!r}")
        if bond.state != BondState.LOCKED:
            raise ValueError(f"bond {bond_id!r} is already settled ({bond.state.value})")
        return bond

    def accept(self, bond_id: str) -> PostageBond:
        """Recipient answered: refund the bonded sats to the sender."""
        bond = self._require_locked(bond_id)
        bond.state = BondState.ACCEPTED_REFUNDED
        self.refunded_sats_total += bond.amount_sats
        return bond

    def slash(self, bond_id: str, reason: str) -> PostageBond:
        """Spam / prompt injection: forfeit the bond to the recipient treasury."""
        why = _require_non_empty_str(reason, "reason")
        bond = self._require_locked(bond_id)
        bond.state = BondState.FORFEITED_SLASHED
        bond.reason = why
        self.slashed_sats_treasury += bond.amount_sats
        self.treasury_sats_by_recipient[bond.recipient_pubkey] = (
            self.treasury_sats_by_recipient.get(bond.recipient_pubkey, 0) + bond.amount_sats
        )
        return bond

    def expire(self, bond_id: str, now: float) -> PostageBond:
        """Nobody answered and the locktime passed: sender reclaims the bond.

        The boundary is inclusive: ``now == locked_at + locktime`` is allowed.
        """
        bond = self._require_locked(bond_id)
        stamp = _require_timestamp(now, "now")
        if stamp < bond.refundable_at:
            raise ValueError(
                f"bond {bond_id!r} is not refundable before {bond.refundable_at} (now={stamp})"
            )
        bond.state = BondState.REFUNDED_TIMEOUT
        self.refunded_sats_total += bond.amount_sats
        return bond

    def refundable_bonds(self, now: float) -> list[PostageBond]:
        """LOCKED bonds whose refund locktime passed at ``now`` (read-only).

        The boundary is inclusive, matching :meth:`expire`. ``now`` is
        validated even when no bond exists, so a sweep rejects a bad timestamp
        before touching any state.
        """
        stamp = _require_timestamp(now, "now")
        return [
            bond
            for bond in self.bonds.values()
            if bond.is_open() and bond.refundable_at <= stamp
        ]


@dataclass(frozen=True)
class ParsedSpendingConditions:
    """Validated contents of a refundable-bond NUT-10 condition tree."""

    recipient_pubkey: str
    sender_pubkey: str
    locktime: int


_P2PK_KIND = "P2PK"


def build_spending_conditions(
    recipient_pubkey: str, sender_pubkey: str, locktime: int
) -> dict[str, Any]:
    """Serialise the refundable-bond condition tree (NUT-10 style).

    The primary leaf is a P2PK lock to the recipient; ``next`` is the sender's
    refund leaf, spendable only after ``locktime`` (an **absolute unix
    timestamp**, unlike :attr:`PostageBond.locktime`). Real enforcement depends
    on the mint supporting NUT-10 spending conditions and NUT-11 P2PK with the
    locktime tag; condition-leaf support is per-mint, so this tree is only as
    strong as the mint that custodies the token.
    """
    recipient = _require_non_empty_str(recipient_pubkey, "recipient_pubkey")
    sender = _require_non_empty_str(sender_pubkey, "sender_pubkey")
    if recipient == sender:
        raise ValueError("recipient_pubkey and sender_pubkey must differ")
    timestamp = _require_non_negative_int(locktime, "locktime")
    return {
        "kind": _P2PK_KIND,
        "data": recipient,
        "next": {"kind": _P2PK_KIND, "data": sender, "locktime": timestamp},
    }


def parse_spending_conditions(tree: Mapping[str, Any]) -> ParsedSpendingConditions:
    """Validate and parse a refundable-bond condition tree.

    Raises ``ValueError`` for anything that is not a two-leaf
    ``P2PK -> P2PK`` chain with a non-negative integer locktime. Unknown extra
    keys are ignored for forward compatibility with richer NUT-10 secrets.
    """
    if not isinstance(tree, Mapping):
        raise ValueError("spending conditions must be a mapping")
    if tree.get("kind") != _P2PK_KIND:
        raise ValueError(f"spending conditions kind must be {_P2PK_KIND!r}")
    recipient = _require_non_empty_str(tree.get("data"), "data")
    nxt = tree.get("next")
    if not isinstance(nxt, Mapping):
        raise ValueError("spending conditions must have a 'next' mapping")
    if nxt.get("kind") != _P2PK_KIND:
        raise ValueError(f"next condition kind must be {_P2PK_KIND!r}")
    sender = _require_non_empty_str(nxt.get("data"), "next.data")
    timestamp = _require_non_negative_int(nxt.get("locktime"), "next.locktime")
    if recipient == sender:
        raise ValueError("recipient and sender pubkeys must differ")
    return ParsedSpendingConditions(
        recipient_pubkey=recipient,
        sender_pubkey=sender,
        locktime=timestamp,
    )


_NUT10_SIGFLAG = "SIG_INPUTS"


def to_nut10_secret(tree: Mapping[str, Any], nonce: str | None = None) -> list[Any]:
    """Serialise the condition tree as a NUT-10 ``P2PK`` secret (the safe form).

    Includes the ``refund`` tag. Verified against Nutshell 0.20.2
    (``docs/19-CASHU-INTEROP.md``): without a refund tag the mint lets *anyone*
    spend the token once locktime passes, not just the sender.
    """
    parsed = parse_spending_conditions(tree)
    nonce = secrets.token_hex(16) if nonce is None else _require_non_empty_str(nonce, "nonce")
    return [
        _P2PK_KIND,
        {
            "nonce": nonce,
            "data": parsed.recipient_pubkey,
            "tags": [
                ["locktime", str(parsed.locktime)],
                ["sigflag", _NUT10_SIGFLAG],
                ["refund", parsed.sender_pubkey],
            ],
        },
    ]


def from_nut10_secret(secret: Any) -> ParsedSpendingConditions:
    """Parse a NUT-10 ``P2PK`` secret produced by :func:`to_nut10_secret`.

    Requires ``locktime``, ``sigflag`` and ``refund`` tags: a secret without the
    refund tag is spendable by anyone after locktime on Nutshell, so it is
    rejected rather than silently accepted.
    """
    if not isinstance(secret, (list, tuple)) or len(secret) != 2:
        raise ValueError("NUT-10 secret must be [kind, {nonce, data, tags}]")
    kind, payload = secret
    if kind != _P2PK_KIND:
        raise ValueError(f"NUT-10 secret kind must be {_P2PK_KIND!r}")
    if not isinstance(payload, Mapping):
        raise ValueError("NUT-10 secret payload must be a mapping")
    _require_non_empty_str(payload.get("nonce"), "nonce")
    data = _require_non_empty_str(payload.get("data"), "data")
    tags = payload.get("tags")
    if not isinstance(tags, (list, tuple)):
        raise ValueError("NUT-10 secret tags must be a list")
    tag_map: dict[str, str] = {}
    for tag in tags:
        if isinstance(tag, (list, tuple)) and len(tag) == 2:
            tag_map[str(tag[0])] = str(tag[1])
    if tag_map.get("sigflag") != _NUT10_SIGFLAG:
        raise ValueError(f"NUT-10 secret sigflag must be {_NUT10_SIGFLAG!r}")
    refund = _require_non_empty_str(tag_map.get("refund"), "refund tag")
    try:
        locktime = int(tag_map.get("locktime", ""))
    except ValueError as exc:
        raise ValueError("NUT-10 secret locktime tag must be an integer") from exc
    return parse_spending_conditions(
        {"kind": _P2PK_KIND, "data": data, "next": {"kind": _P2PK_KIND, "data": refund, "locktime": locktime}}
    )
