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
- AbundanceRail   : tUSD8 escrow settlement through the Abundance daemon
- FiatInvoiceRail : card/bank invoice (Stripe / Razorpay / Lemon Squeezy)
                    settled to sats on webhook; provider call is out of scope
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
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
        # Normalised rail contract: ESCROWED once the bond is held.
        return {"rail": self.name, "bond_id": bond.bond_id, "state": ESCROWED, "bond_state": bond.state}

    def capture(self, bid_id: str) -> None:
        self.engine.accept(self._bond_for_bid[bid_id])

    def release(self, bid_id: str) -> None:
        self.engine.accept(self._bond_for_bid[bid_id])

    def slash(self, bid_id: str) -> None:
        self.engine.slash(self._bond_for_bid[bid_id], "paid-inbox abuse")


class AbundanceRail(PaymentRail):
    """tUSD8 escrow through the Abundance daemon (postboxd.abundance_backend).

    With a daemon URL (argument or ABUNDANCE_URL) each bid becomes a tUSD8
    70/20/10 escrow via ``POST /api/bank/escrows``; capture settles it
    (``advance settle``), release refunds it (``advance refund``), slash settles
    it to the treasury. The legacy name ``AbundanceHodlClient`` is kept for API
    compatibility, but the daemon escrow is **not** a Lightning HODL invoice.

    Bids are idempotent per ``bid_id``: replaying ``hold`` returns the stored
    escrow id without creating a second escrow, and the escrow id mapping is
    persisted by `InboxStore` in the SQLite snapshot. Without a daemon the rail
    records the intent and settles through a local ledger
    (``pending_settlement``), so demos and tests still work offline.
    """

    name = "abundance"

    def __init__(
        self,
        daemon_url: str | None = None,
        client: Any = None,
        sats_per_tusd8: float = 1000.0,
        *,
        api_key: str | None = None,
        bearer_token: str | None = None,
        csrf_token: str | None = None,
    ) -> None:
        self.daemon_url = daemon_url or os.environ.get("ABUNDANCE_URL") or ""
        self.sats_per_tusd8 = float(sats_per_tusd8)
        if client is None and self.daemon_url:
            from postboxd.abundance_escrow import AbundanceHodlClient  # same repo

            client = AbundanceHodlClient(
                daemon_url=self.daemon_url,
                api_key=api_key,
                bearer_token=bearer_token,
                csrf_token=csrf_token,
            )
        self._client = client
        self._local = LocalLedgerRail()
        self._escrows: dict[str, str] = {}
        self._terminal: dict[str, str] = {}
        self.pending_settlement: list[dict[str, Any]] = []

    def snapshot_state(self) -> dict[str, Any]:
        """JSON-serialisable escrow-id mapping for SQLite snapshot persistence."""
        return {
            "escrows": dict(self._escrows),
            "terminal": dict(self._terminal),
            "pending_settlement": list(self.pending_settlement),
        }

    def restore_state(self, state: dict[str, Any] | None) -> None:
        if not isinstance(state, dict):
            return
        escrows = state.get("escrows") or {}
        if isinstance(escrows, dict):
            self._escrows.update({str(k): str(v) for k, v in escrows.items()})
        terminal = state.get("terminal") or {}
        if isinstance(terminal, dict):
            self._terminal.update({str(k): str(v) for k, v in terminal.items()})
        pending = state.get("pending_settlement") or []
        if isinstance(pending, list):
            self.pending_settlement = list(pending)

    def escrow_id_for(self, bid_id: str) -> str | None:
        return self._escrows.get(bid_id)

    def hold(self, bid_id: str, sender: str, recipient: str, amount_sats: int) -> dict[str, Any]:
        if amount_sats <= 0:
            raise ValueError("amount_sats must be positive")
        if self._client is None:
            self._local.hold(bid_id, sender, recipient, amount_sats)
            return {"rail": self.name, "bid_id": bid_id, "state": ESCROWED, "settlement": "pending"}
        if bid_id in self._escrows:
            return {
                "rail": self.name,
                "bid_id": bid_id,
                "escrow_id": self._escrows[bid_id],
                "state": ESCROWED,
                "settlement": "tusd8_escrow",
                "idempotent": True,
            }
        payload = {
            "description": f"Paid Inbox bid {bid_id}: {sender} -> {recipient}",
            "amount_tusd8": amount_sats / self.sats_per_tusd8,
            "entity_id": os.environ.get("ABUNDANCE_ENTITY_ID", "inbox"),
            "payer_agent_id": sender,
            "idempotency_key": f"paid-inbox-bid:{bid_id}",
        }
        create = getattr(self._client, "create_tusd8_escrow", None)
        if create is not None:
            doc = create(**payload)
        else:  # compatibility with older/custom clients
            payload.pop("idempotency_key", None)
            doc = self._client.create_hodl_escrow(**payload)
        escrow = doc.get("escrow", doc) if isinstance(doc, dict) else {}
        escrow_id = str(escrow.get("id") or doc.get("id") or "")
        if not escrow_id:
            raise RuntimeError("Abundance daemon did not return an escrow id")
        self._escrows[bid_id] = escrow_id
        return {
            "rail": self.name,
            "bid_id": bid_id,
            "escrow_id": escrow_id,
            "state": ESCROWED,
            "settlement": "tusd8_escrow",
        }

    def _advance(self, bid_id: str, action: str, *, op: str | None = None) -> None:
        if bid_id not in self._escrows:
            raise KeyError(f"unknown bid on {self.name}: {bid_id}")
        if op is not None:
            previous = self._terminal.get(bid_id)
            if previous == op:
                return
            if previous is not None:
                raise ValueError(f"bid {bid_id} already settled ({previous})")
        advance = getattr(self._client, "advance_tusd8_escrow", None)
        if advance is not None:
            try:
                advance(
                    self._escrows[bid_id],
                    action,
                    idempotency_key=f"paid-inbox-bid:{bid_id}:{action}",
                )
            except TypeError:
                advance(self._escrows[bid_id], action)
        else:
            self._client.advance_hodl_escrow(self._escrows[bid_id], action)
        if op is not None:
            self._terminal[bid_id] = op

    def capture(self, bid_id: str) -> None:
        if self._client is None:
            self._local.capture(bid_id)
            self.pending_settlement.append({"bid_id": bid_id, "op": "capture"})
            return
        self._advance(bid_id, "settle", op="capture")

    def release(self, bid_id: str) -> None:
        if self._client is None:
            self._local.release(bid_id)
            return
        self._advance(bid_id, "refund", op="release")

    def slash(self, bid_id: str) -> None:
        if self._client is None:
            self._local.slash(bid_id)
            return
        self._advance(bid_id, "settle", op="slash")


class FiatInvoiceRail(PaymentRail):
    """Card/bank invoice rail (Stripe / Razorpay / Lemon Squeezy / Paddle).

    A bid creates an invoice with the provider; the provider webhook calls
    mark_paid(invoice_id) which moves the bid into escrow. Settlement to sats
    is the operator's job (provider payout or on-ramp like Strike/BTCPay).
    """

    name = "fiat"

    PROVIDERS = ("stripe", "razorpay", "lemonsqueezy", "paddle")

    def __init__(self, provider: str = "stripe", ledger: LocalLedgerRail | None = None) -> None:
        if provider not in self.PROVIDERS:
            raise ValueError(f"unsupported fiat provider: {provider}")
        self.provider = provider
        self.invoices: dict[str, dict[str, Any]] = {}
        self._local = ledger if ledger is not None else LocalLedgerRail()

    def hold(self, bid_id: str, sender: str, recipient: str, amount_sats: int) -> dict[str, Any]:
        inv_id = f"inv_{secrets.token_hex(6)}"
        self.invoices[inv_id] = {"invoice_id": inv_id, "bid_id": bid_id, "sender": sender, "recipient": recipient,
                                 "amount_sats": int(amount_sats), "provider": self.provider, "paid": False}
        return {"rail": self.name, "provider": self.provider, "invoice_id": inv_id, "state": "INVOICE_OPEN"}

    def mark_paid(self, invoice_id: str) -> dict[str, Any]:
        inv = self.invoices[invoice_id]
        if inv["paid"]:
            # Idempotent: providers retry webhooks. Never re-hold or reset a
            # bid that may already be captured/settled.
            return {"ok": True, "bid_id": inv["bid_id"], "state": "ALREADY_PAID", "idempotent": True}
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

    # ---- webhook verification --------------------------------------------
    @staticmethod
    def verify_stripe_signature(payload: bytes, header: str, secret: str, tolerance: int = 300, now: float | None = None) -> bool:
        """Stripe-Signature: ``t=<unix>,v1=<hex hmac-sha256 of "t.payload">``."""
        if not header or not secret:
            return False
        parts = dict(p.split("=", 1) for p in header.split(",") if "=" in p)
        try:
            ts = int(parts.get("t", ""))
        except ValueError:
            return False
        v1 = parts.get("v1", "")
        if not v1:
            return False
        now = time.time() if now is None else now
        if abs(now - ts) > tolerance:
            return False
        expected = hmac.new(secret.encode("utf-8"), str(ts).encode("ascii") + b"." + payload, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, v1)

    @staticmethod
    def verify_razorpay_signature(payload: bytes, header: str, secret: str) -> bool:
        """X-Razorpay-Signature: hex HMAC-SHA256 of the raw webhook body."""
        if not header or not secret:
            return False
        expected = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, header)

    @staticmethod
    def verify_lemonsqueezy_signature(payload: bytes, header: str, secret: str) -> bool:
        """X-Signature: hex HMAC-SHA256 of the raw webhook body (Lemon Squeezy)."""
        if not header or not secret:
            return False
        expected = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, header)

    @staticmethod
    def verify_paddle_signature(payload: bytes, header: str, secret: str) -> bool:
        """Paddle-Signature: ``ts=<unix>;h1=<hex hmac-sha256 of "ts:payload">``."""
        if not header or not secret:
            return False
        parts = dict(p.split("=", 1) for p in header.split(";") if "=" in p)
        ts, h1 = parts.get("ts", ""), parts.get("h1", "")
        if not ts or not h1:
            return False
        expected = hmac.new(secret.encode("utf-8"), ts.encode("ascii") + b":" + payload, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, h1)

    def _extract_invoice_id(self, event: dict[str, Any], provider: str | None = None) -> str | None:
        if (provider or self.provider) == "stripe":
            obj = ((event.get("data") or {}).get("object") or {})
            meta = obj.get("metadata") or {}
            return obj.get("client_reference_id") or meta.get("invoice_id") or meta.get("invoiceId")
        prov = provider or self.provider
        if prov == "lemonsqueezy":
            custom = ((event.get("meta") or {}).get("custom_data") or {})
            return custom.get("invoice_id") or custom.get("invoiceId")
        if prov == "paddle":
            custom = ((event.get("data") or {}).get("custom_data") or {})
            return custom.get("invoice_id") or custom.get("invoiceId")
        # razorpay: {"payload":{"payment":{"entity":{"notes":{"invoice_id": ...}}}}}
        entity = (((event.get("payload") or {}).get("payment") or {}).get("entity") or {})
        notes = entity.get("notes") or {}
        return notes.get("invoice_id") or notes.get("invoiceId") or entity.get("receipt")

    def handle_webhook(self, payload: bytes, signature_header: str, secret: str, provider: str | None = None) -> dict[str, Any]:
        """Verify the provider signature, find the invoice and mark it paid."""
        prov = provider or self.provider
        if prov == "stripe":
            ok = self.verify_stripe_signature(payload, signature_header, secret)
        elif prov == "razorpay":
            ok = self.verify_razorpay_signature(payload, signature_header, secret)
        elif prov == "lemonsqueezy":
            ok = self.verify_lemonsqueezy_signature(payload, signature_header, secret)
        elif prov == "paddle":
            ok = self.verify_paddle_signature(payload, signature_header, secret)
        else:
            raise ValueError(f"unsupported webhook provider: {prov}")
        if not ok:
            raise PermissionError("invalid webhook signature")
        try:
            event = json.loads(payload.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ValueError("invalid webhook JSON") from exc
        invoice_id = self._extract_invoice_id(event, prov)
        if not invoice_id or invoice_id not in self.invoices:
            raise KeyError(f"unknown invoice: {invoice_id}")
        return self.mark_paid(invoice_id)


class X402Rail(PaymentRail):
    """x402-style HTTP 402 payment rail (USDC on Base by default).

    `hold` returns a 402 challenge payload; the payer settles it through a
    facilitator and calls `mark_settled(invoice_id, tx_hash)` before the bid can
    be captured. In-process model: no chain call is made here.
    """

    name = "x402"

    def __init__(self, network: str = "base", asset: str = "USDC", sats_per_usdc: int = 1000, ledger: LocalLedgerRail | None = None) -> None:
        self.network = network
        self.asset = asset
        self.sats_per_usdc = sats_per_usdc
        self.invoices: dict[str, dict[str, Any]] = {}
        self._local = ledger if ledger is not None else LocalLedgerRail()

    def hold(self, bid_id: str, sender: str, recipient: str, amount_sats: int) -> dict[str, Any]:
        inv_id = f"x402_{secrets.token_hex(6)}"
        amount = f"{amount_sats / self.sats_per_usdc:.6f}"
        challenge = {
            "x402Version": 1,
            "accepts": [{"scheme": "exact", "network": self.network, "asset": self.asset,
                         "amount": amount, "payTo": recipient, "resource": f"inbox://bid/{bid_id}"}],
        }
        self.invoices[inv_id] = {"invoice_id": inv_id, "bid_id": bid_id, "sender": sender, "recipient": recipient,
                                 "amount_sats": int(amount_sats), "challenge": challenge, "paid": False, "tx_hash": ""}
        return {"rail": self.name, "invoice_id": inv_id, "state": "INVOICE_OPEN", "challenge": challenge}

    def mark_settled(self, invoice_id: str, tx_hash: str = "") -> dict[str, Any]:
        inv = self.invoices[invoice_id]
        if inv["paid"]:
            return {"ok": True, "bid_id": inv["bid_id"], "state": "ALREADY_PAID", "idempotent": True, "tx_hash": inv["tx_hash"]}
        inv["paid"] = True
        inv["tx_hash"] = tx_hash
        self._local.hold(inv["bid_id"], inv["sender"], inv["recipient"], inv["amount_sats"])
        return {"ok": True, "bid_id": inv["bid_id"], "state": ESCROWED, "tx_hash": tx_hash}

    def _require_paid(self, bid_id: str) -> None:
        if not any(i["bid_id"] == bid_id and i["paid"] for i in self.invoices.values()):
            raise ValueError("x402 payment not settled yet")

    def capture(self, bid_id: str) -> None:
        self._require_paid(bid_id)
        self._local.capture(bid_id)

    def release(self, bid_id: str) -> None:
        self._require_paid(bid_id)
        self._local.release(bid_id)

    def slash(self, bid_id: str) -> None:
        self._require_paid(bid_id)
        self._local.slash(bid_id)


def default_rails() -> dict[str, PaymentRail]:
    """The rails an Inbox store starts with: ledger, cashu, abundance, fiat, x402.

    Ledger-settled rails (ledger, fiat, x402) share one LocalLedgerRail so the
    recipient's balance, earnings and withdrawals see every captured payment.
    """
    ledger = LocalLedgerRail()
    return {
        "ledger": ledger,
        "cashu": CashuBondRail(),
        "abundance": AbundanceRail(),
        "fiat": FiatInvoiceRail("stripe", ledger=ledger),
        "x402": X402Rail(ledger=ledger),
    }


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
        self.withdrawals: list[dict[str, Any]] = []
        self._auction_closed_at: dict[str, float] = {}

    # ---- earnings & withdrawal bookkeeping -------------------------------
    def earnings(self, recipient: str) -> dict[str, Any]:
        bids = [b for b in self.bids.values() if b.recipient == recipient]

        def total(state: str) -> int:
            return sum(b.amount_sats for b in bids if b.state == state)

        return {
            "recipient": recipient,
            "captured_sats": total(PRIORITY),
            "escrowed_sats": total(ESCROWED),
            "refunded_sats": total(REFUNDED),
            "slashed_sats": total(SLASHED),
        }

    def withdraw(self, recipient: str, amount_sats: int | None = None) -> dict[str, Any]:
        """Move captured sats out of the recipient's ledger balance with a receipt."""
        lr = self.rails.get("ledger")
        if not isinstance(lr, LocalLedgerRail):
            raise ValueError("no ledger rail configured")
        balance = lr.balances.get(recipient, 0)
        amount = balance if amount_sats is None else int(amount_sats)
        if amount <= 0 or amount > balance:
            raise ValueError(f"insufficient balance: have {balance}, requested {amount}")
        lr.balances[recipient] = balance - amount
        receipt = {
            "receipt_id": f"rcpt_{secrets.token_hex(5)}",
            "recipient": recipient,
            "amount_sats": amount,
            "created_at": self.clock(),
        }
        self.withdrawals.append(receipt)
        return receipt

    def receipts(self, recipient: str | None = None) -> list[dict[str, Any]]:
        return [r for r in self.withdrawals if recipient is None or r["recipient"] == recipient]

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
    def place_bid(
        self,
        thread_id: str,
        sender: str,
        recipient: str,
        amount_sats: int,
        rail: str = "ledger",
        *,
        bid_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        if rail not in self.rails:
            raise ValueError(f"unknown payment rail: {rail}")
        bid_id = bid_id or idempotency_key
        if bid_id is not None:
            existing = self.bids.get(bid_id)
            if existing is not None:
                return {**existing.to_dict(), "idempotent": True}
        policy = self.policies.get(recipient)
        if policy is None:
            raise ValueError(f"recipient has no paid-inbox policy: {recipient}")
        if amount_sats < policy.base_price_sats:
            raise ValueError(f"bid {amount_sats} below reserve {policy.base_price_sats}")
        if sender in policy.free_senders:
            bid_id = bid_id or f"bid_{secrets.token_hex(5)}"
            bid = Bid(bid_id, thread_id, sender, recipient, 0, "free", PRIORITY, self.clock())
            self.bids[bid_id] = bid
            return bid.to_dict()
        bid_id = bid_id or f"bid_{secrets.token_hex(5)}"
        receipt = self.rails[rail].hold(bid_id, sender, recipient, amount_sats)
        bid = Bid(bid_id, thread_id, sender, recipient, int(amount_sats), rail, ESCROWED, self.clock())
        self.bids[bid_id] = bid
        if not policy.auction and receipt.get("state") == ESCROWED:
            # Fixed-price paid inbox: accepted immediately into priority once the
            # rail reports the funds are actually held (fiat waits for its webhook).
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

    def on_rail_settled(self, bid_id: str) -> dict[str, Any]:
        """Called after a delayed rail (fiat/x402) reports the funds are held.

        For fixed-price policies the bid is captured immediately (the recipient
        gets paid); auction policies wait for ``close_auction``.
        """
        bid = self._require(bid_id)
        policy = self.policies.get(bid.recipient)
        if bid.state == ESCROWED and (policy is None or not policy.auction):
            self.rails[bid.rail].capture(bid_id)
            bid.state = PRIORITY
        return bid.to_dict()

    def list_bids(self, recipient: str | None = None) -> list[dict[str, Any]]:
        bids = [b for b in self.bids.values() if recipient is None or b.recipient == recipient]
        return [b.to_dict() for b in sorted(bids, key=lambda b: (-b.amount_sats, b.created_at))]
