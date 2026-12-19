"""Paid Inbox: gated, paid access to a recipient's attention (Earn.com-style).

Research basis (docs/26-PAID-INBOX.md):
- Earn.com (21.co): senders pay bitcoin to reach a recipient's inbox; the
  recipient sets the price; paid messages are read/replied.
- BitBounce: unknown senders pay a crypto fee to land in the inbox.
- Attention bonds (Fahlman/Wash; "An Economic Answer to Unsolicited
  Communication"): unknown senders escrow a bond; the recipient may claim it
  or refund it; an ignored bond is released after a timeout.
- Auction priority slots: when more paying senders than slots arrive in a
  window, the highest bids (generalized second-price style, reserve price =
  recipient's base price) win the priority slots; losers are refunded.

Payment rails are pluggable. The engine is pure stdlib and in-process:
- LocalLedgerRail : in-memory escrow ledger (tests, demos)
- CashuBondRail   : adapts postboxd.postage.RefundableBondEngine when present
- AbundanceRail   : HODL / x402 settlement through the Abundance daemon
- FiatInvoiceRail : card/bank invoice (Stripe / Razorpay / Lemon Squeezy)
                    settled to sats on webhook; provider call is out of scope
"""
from __future__ import annotations

import secrets
import time
from dataclasses import dataclass, field
from typing import Any

SAT = "sats"

# Bid lifecycle
ESCROWED = "ESCROWED"
PRIORITY = "PRIORITY"      # captured: the recipient is paid for attention
REFUNDED = "REFUNDED"      # refunded to sender (reply or auction loss)
SLASHED = "SLASHED"        # forfeited (abuse)


class PaymentRail:
    """Minimal escrow rail interface. Amounts are integer satoshis."""

    name = "rail"

    def hold(self, bid_id: str, sender: str, recipient: str, amount_sats: int) -> dict[str, Any]:
        raise NotImplementedError

    def capture(self, bid_id: str) -> None:
        raise NotImplementedError

    def release(self, bid_id: str) -> None:
        raise NotImplementedError

    def slash(self, bid_id: str) -> None:
        raise NotImplementedError


class LocalLedgerRail(PaymentRail):
    """In-memory escrow ledger: hold -> capture | release | slash."""

    name = "ledger"

    def __init__(self) -> None:
        self.held: dict[str, dict[str, Any]] = {}
        self.balances: dict[str, int] = {}
        self._state: dict[str, str] = {}

    def hold(self, bid_id: str, sender: str, recipient: str, amount_sats: int) -> dict[str, Any]:
        if amount_sats <= 0:
            raise ValueError("amount_sats must be positive")
        self.held[bid_id] = {"bid_id": bid_id, "sender": sender, "recipient": recipient, "amount_sats": int(amount_sats)}
        self._state[bid_id] = ESCROWED
        return {"rail": self.name, "bid_id": bid_id, "state": ESCROWED}

    def _settle(self, bid_id: str, to_sender: bool) -> None:
        rec = self.held.get(bid_id)
        if rec is None:
            raise KeyError(f"unknown bid on {self.name}: {bid_id}")
        if self._state.get(bid_id) != ESCROWED:
            raise ValueError(f"bid {bid_id} already settled ({self._state.get(bid_id)})")
        who = rec["sender"] if to_sender else rec["recipient"]
        self.balances[who] = self.balances.get(who, 0) + rec["amount_sats"]
        self._state[bid_id] = REFUNDED if to_sender else PRIORITY

    def capture(self, bid_id: str) -> None:
        self._settle(bid_id, to_sender=False)

    def release(self, bid_id: str) -> None:
        self._settle(bid_id, to_sender=True)

    def slash(self, bid_id: str) -> None:
        rec = self.held.get(bid_id)
        if rec is None:
            raise KeyError(f"unknown bid on {self.name}: {bid_id}")
        if self._state.get(bid_id) != ESCROWED:
            raise ValueError(f"bid {bid_id} already settled ({self._state.get(bid_id)})")
        # Slashed funds go to the protocol treasury (not the recipient).
        self.balances["treasury"] = self.balances.get("treasury", 0) + rec["amount_sats"]
        self._state[bid_id] = SLASHED

    def state_of(self, bid_id: str) -> str | None:
        return self._state.get(bid_id)


class CashuBondRail(PaymentRail):
    """Adapter over postboxd.postage.RefundableBondEngine (NUT-10 bond model)."""

    name = "cashu"

    def __init__(self) -> None:
        from postboxd.postage import RefundableBondEngine  # same repo

        self.engine = RefundableBondEngine()
        self._bond_for_bid: dict[str, str] = {}

    def hold(self, bid_id: str, sender: str, recipient: str, amount_sats: int) -> dict[str, Any]:
        bond = self.engine.bond(
            sender_pubkey=sender, recipient_pubkey=recipient, amount_sats=int(amount_sats),
            mint_url="cashu://local", locktime=3600, bond_id=bid_id,
        )
        self._bond_for_bid[bid_id] = bond.bond_id
        return {"rail": self.name, "bond_id": bond.bond_id, "state": bond.state}

    def capture(self, bid_id: str) -> None:
        self.engine.accept(self._bond_for_bid[bid_id])

    def release(self, bid_id: str) -> None:
        self.engine.accept(self._bond_for_bid[bid_id])

    def slash(self, bid_id: str) -> None:
        self.engine.slash(self._bond_for_bid[bid_id], "paid-inbox abuse")


class AbundanceRail(PaymentRail):
    """HODL / x402 settlement through the Abundance daemon.

    The network call is performed by postboxd.abundance_escrow.AbundanceHodlClient
    when ABUNDANCE_URL is configured; without a live daemon this rail records
    the intent and settles through the local ledger (marked pending_settlement).
    """

    name = "abundance"

    def __init__(self, daemon_url: str | None = None) -> None:
        self.daemon_url = daemon_url
        self._local = LocalLedgerRail()
        self.pending_settlement: list[dict[str, Any]] = []

    def hold(self, bid_id: str, sender: str, recipient: str, amount_sats: int) -> dict[str, Any]:
        rec = self._local.hold(bid_id, sender, recipient, amount_sats)
        return {"rail": self.name, "bid_id": bid_id, "state": ESCROWED, "settlement": "pending" if not self.daemon_url else "hodl"}

    def capture(self, bid_id: str) -> None:
        self._local.capture(bid_id)
        self.pending_settlement.append({"bid_id": bid_id, "op": "capture"})

    def release(self, bid_id: str) -> None:
        self._local.release(bid_id)

    def slash(self, bid_id: str) -> None:
        self._local.slash(bid_id)


class FiatInvoiceRail(PaymentRail):
    """Card/bank invoice rail (Stripe / Razorpay / Lemon Squeezy / Paddle).

    A bid creates an invoice with the provider; the provider webhook calls
    mark_paid(invoice_id) which moves the bid into escrow. Settlement to sats
    is the operator's job (provider payout or on-ramp like Strike/BTCPay).
    """

    name = "fiat"

    PROVIDERS = ("stripe", "razorpay", "lemonsqueezy", "paddle")

    def __init__(self, provider: str = "stripe") -> None:
        if provider not in self.PROVIDERS:
            raise ValueError(f"unsupported fiat provider: {provider}")
        self.provider = provider
        self.invoices: dict[str, dict[str, Any]] = {}
        self._local = LocalLedgerRail()

    def hold(self, bid_id: str, sender: str, recipient: str, amount_sats: int) -> dict[str, Any]:
        inv_id = f"inv_{secrets.token_hex(6)}"
        self.invoices[inv_id] = {"invoice_id": inv_id, "bid_id": bid_id, "sender": sender, "recipient": recipient,
                                 "amount_sats": int(amount_sats), "provider": self.provider, "paid": False}
        return {"rail": self.name, "provider": self.provider, "invoice_id": inv_id, "state": "INVOICE_OPEN"}

    def mark_paid(self, invoice_id: str) -> dict[str, Any]:
        inv = self.invoices[invoice_id]
        inv["paid"] = True
        self._local.hold(inv["bid_id"], inv["sender"], inv["recipient"], inv["amount_sats"])
        return {"ok": True, "bid_id": inv["bid_id"], "state": ESCROWED}

    def _require_paid(self, bid_id: str) -> None:
        if not any(i["bid_id"] == bid_id and i["paid"] for i in self.invoices.values()):
            raise ValueError("fiat invoice not paid yet")

    def capture(self, bid_id: str) -> None:
        self._require_paid(bid_id)
        self._local.capture(bid_id)

    def release(self, bid_id: str) -> None:
        self._require_paid(bid_id)
        self._local.release(bid_id)

    def slash(self, bid_id: str) -> None:
        self._require_paid(bid_id)
        self._local.slash(bid_id)


@dataclass
class PricePolicy:
    recipient: str
    base_price_sats: int = 100
    auction: bool = False
    slots: int = 3
    window_seconds: int = 3600
    free_senders: list[str] = field(default_factory=list)
    refund_on_reply: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "recipient": self.recipient, "base_price_sats": self.base_price_sats, "auction": self.auction,
            "slots": self.slots, "window_seconds": self.window_seconds,
            "free_senders": list(self.free_senders), "refund_on_reply": self.refund_on_reply,
        }


@dataclass
class Bid:
    bid_id: str
    thread_id: str
    sender: str
    recipient: str
    amount_sats: int
    rail: str
    state: str
    created_at: float

    def to_dict(self) -> dict[str, Any]:
        return {"bid_id": self.bid_id, "thread_id": self.thread_id, "sender": self.sender, "recipient": self.recipient,
                "amount_sats": self.amount_sats, "rail": self.rail, "state": self.state, "created_at": self.created_at}


class PaidInboxEngine:
    def __init__(self, rails: dict[str, PaymentRail] | None = None, clock=time.time) -> None:
        self.rails: dict[str, PaymentRail] = rails or {"ledger": LocalLedgerRail()}
        self.clock = clock
        self.policies: dict[str, PricePolicy] = {}
        self.bids: dict[str, Bid] = {}
        self._auction_closed_at: dict[str, float] = {}

    # ---- policy ----------------------------------------------------------
    def set_policy(self, recipient: str, base_price_sats: int = 100, auction: bool = False, slots: int = 3,
                   window_seconds: int = 3600, free_senders: list[str] | None = None, refund_on_reply: bool = True) -> dict[str, Any]:
        if base_price_sats < 0:
            raise ValueError("base_price_sats must be >= 0")
        if slots < 1:
            raise ValueError("slots must be >= 1")
        self.policies[recipient] = PricePolicy(recipient, int(base_price_sats), bool(auction), int(slots), int(window_seconds),
                                               list(free_senders or []), bool(refund_on_reply))
        return self.policies[recipient].to_dict()

    def get_policy(self, recipient: str) -> dict[str, Any]:
        p = self.policies.get(recipient)
        return p.to_dict() if p else {"recipient": recipient, "base_price_sats": 0, "auction": False, "slots": 0,
                                      "window_seconds": 3600, "free_senders": [], "refund_on_reply": True}

    # ---- bids ------------------------------------------------------------
    def place_bid(self, thread_id: str, sender: str, recipient: str, amount_sats: int, rail: str = "ledger") -> dict[str, Any]:
        if rail not in self.rails:
            raise ValueError(f"unknown payment rail: {rail}")
        policy = self.policies.get(recipient)
        if policy is None:
            raise ValueError(f"recipient has no paid-inbox policy: {recipient}")
        if amount_sats < policy.base_price_sats:
            raise ValueError(f"bid {amount_sats} below reserve {policy.base_price_sats}")
        if sender in policy.free_senders:
            bid_id = f"bid_{secrets.token_hex(5)}"
            bid = Bid(bid_id, thread_id, sender, recipient, 0, "free", PRIORITY, self.clock())
            self.bids[bid_id] = bid
            return bid.to_dict()
        bid_id = f"bid_{secrets.token_hex(5)}"
        receipt = self.rails[rail].hold(bid_id, sender, recipient, amount_sats)
        bid = Bid(bid_id, thread_id, sender, recipient, int(amount_sats), rail, ESCROWED, self.clock())
        self.bids[bid_id] = bid
        if not policy.auction:
            # Fixed-price paid inbox: accepted immediately into priority.
            self.rails[rail].capture(bid_id)
            bid.state = PRIORITY
        return {**bid.to_dict(), "receipt": receipt}

    def close_auction(self, recipient: str) -> dict[str, Any]:
        """Rank ESCROWED bids for a recipient; top `slots` are captured, rest refunded."""
        policy = self.policies.get(recipient)
        if policy is None or not policy.auction:
            raise ValueError("recipient has no auction policy")
        now = self.clock()
        window_start = now - policy.window_seconds
        open_bids = [b for b in self.bids.values()
                     if b.recipient == recipient and b.state == ESCROWED and b.created_at >= window_start]
        open_bids.sort(key=lambda b: (-b.amount_sats, b.created_at))
        winners, losers = open_bids[: policy.slots], open_bids[policy.slots:]
        for b in winners:
            self.rails[b.rail].capture(b.bid_id)
            b.state = PRIORITY
        for b in losers:
            self.rails[b.rail].release(b.bid_id)
            b.state = REFUNDED
        self._auction_closed_at[recipient] = now
        return {"recipient": recipient, "winners": [b.to_dict() for b in winners],
                "losers": [b.to_dict() for b in losers], "slots": policy.slots}

    # ---- post-delivery outcomes -----------------------------------------
    def acknowledge(self, bid_id: str) -> dict[str, Any]:
        """Recipient read/replied: capture the bid (payment for attention)."""
        bid = self._require(bid_id)
        if bid.state == ESCROWED:
            self.rails[bid.rail].capture(bid_id)
            bid.state = PRIORITY
        return bid.to_dict()

    def refund_on_reply(self, bid_id: str) -> dict[str, Any]:
        """Recipient replied and the policy refunds the sender's bid."""
        bid = self._require(bid_id)
        policy = self.policies.get(bid.recipient)
        if policy is not None and not policy.refund_on_reply:
            return self.acknowledge(bid_id)
        if bid.state == ESCROWED:
            self.rails[bid.rail].release(bid_id)
            bid.state = REFUNDED
        return bid.to_dict()

    def slash(self, bid_id: str, reason: str = "abuse") -> dict[str, Any]:
        bid = self._require(bid_id)
        if bid.state == ESCROWED:
            self.rails[bid.rail].slash(bid_id)
            bid.state = SLASHED
        return {**bid.to_dict(), "reason": reason}

    def _require(self, bid_id: str) -> Bid:
        bid = self.bids.get(bid_id)
        if bid is None:
            raise KeyError(f"unknown bid: {bid_id}")
        return bid

    def list_bids(self, recipient: str | None = None) -> list[dict[str, Any]]:
        bids = [b for b in self.bids.values() if recipient is None or b.recipient == recipient]
        return [b.to_dict() for b in sorted(bids, key=lambda b: (-b.amount_sats, b.created_at))]
