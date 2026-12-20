"""Abundance HODL settlement adapter, idempotency and mainnet-guard tests.

Backends are injected fakes: no HTTP, no daemon.
"""

from __future__ import annotations

import hashlib
import json
import unittest

from postboxd.payments.settlement import (
    MAINNET_WARNING,
    AbundanceHodlBackend,
    AbundanceSettlement,
    DryRunBackend,
    MainnetRefused,
    SettlementConflict,
    SettlementError,
    verify_receipt,
)

SEED = hashlib.sha256(b"test receipt key").digest()
PREIMAGE = "11" * 32
PAYMENT_HASH = hashlib.sha256(bytes.fromhex(PREIMAGE)).hexdigest()


class _FakeAbundanceClient:
    def __init__(self) -> None:
        self.created: list[dict] = []
        self.settled: list[tuple] = []
        self.response = {
            "status": "settled",
            "settlementTxHash": "0xsettlement",
            "txHash": "0xescrow",
            "workerAddress": "0xworker",
        }

    def create_hodl_escrow(self, **kwargs):
        self.created.append(kwargs)
        return {
            "created": True,
            "escrow": {"id": f"esc-{len(self.created)}", "status": "locked"},
            "transaction": {"id": "tx-1"},
        }

    def settle_hodl_escrow(self, escrow_id, preimage=None, payment_hash=None):
        self.settled.append((escrow_id, preimage, payment_hash))
        return dict(self.response)


def make_settlement(**overrides) -> tuple[AbundanceSettlement, DryRunBackend]:
    backend = overrides.pop("backend", None) or DryRunBackend(clock=lambda: 1_700_000_000)
    params = dict(
        backend=backend,
        network="testnet",
        signer_seed=SEED,
        clock=lambda: 1_700_000_000,
    )
    params.update(overrides)
    return AbundanceSettlement(**params), backend


class MainnetGuardTest(unittest.TestCase):
    def test_mainnet_is_refused_by_default(self) -> None:
        with self.assertRaises(MainnetRefused):
            AbundanceSettlement(DryRunBackend(), network="mainnet")
        with self.assertRaises(MainnetRefused):
            AbundanceHodlBackend(_FakeAbundanceClient(), network="mainnet")

    def test_mainnet_allowed_only_with_warning(self) -> None:
        with self.assertWarns(RuntimeWarning) as caught:
            settlement, _ = make_settlement(network="mainnet", allow_mainnet=True)
        self.assertIn("MAINNET", str(caught.warning))
        self.assertEqual(settlement.network, "mainnet")
        with self.assertWarns(RuntimeWarning):
            AbundanceHodlBackend(
                _FakeAbundanceClient(), network="mainnet", allow_mainnet=True
            )

    def test_default_network_is_testnet(self) -> None:
        settlement = AbundanceSettlement(DryRunBackend(), signer_seed=SEED)
        self.assertEqual(settlement.network, "testnet")

    def test_unknown_network_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            AbundanceSettlement(DryRunBackend(), network="regtest")

    def test_warning_text_is_explicit(self) -> None:
        self.assertIn("REAL funds", MAINNET_WARNING)
        self.assertIn("testnet first", MAINNET_WARNING)


class AbundanceBackendTest(unittest.TestCase):
    def test_create_and_settle_map_onto_daemon_client(self) -> None:
        client = _FakeAbundanceClient()
        backend = AbundanceHodlBackend(
            client,
            entity_id="ent-1",
            payer_agent_id="agent-1",
            settlement_mode="sandbox",
            clock=lambda: 1_700_000_000,
        )
        order = backend.create_order(
            order_id="ord_1",
            amount=21,
            unit="sat",
            mint="https://mint.test",
            description="postage",
            amount_tusd8=0.5,
        )
        self.assertEqual(order.backend_id, "esc-1")
        self.assertEqual(order.status, "locked")
        self.assertEqual(client.created[0]["entity_id"], "ent-1")
        self.assertEqual(client.created[0]["amount_tusd8"], 0.5)
        self.assertEqual(client.created[0]["settlement_mode"], "sandbox")

        result = backend.settle_order(
            order_id="ord_1", preimage=PREIMAGE, payment_hash=PAYMENT_HASH
        )
        self.assertEqual(client.settled, [("esc-1", PREIMAGE, PAYMENT_HASH)])
        self.assertEqual(result.amount, 21)
        self.assertEqual(result.mint, "https://mint.test")
        self.assertEqual(result.preimage_hash, PAYMENT_HASH)
        self.assertEqual(result.tx_id, "0xsettlement")
        self.assertEqual(result.payee, "0xworker")

    def test_create_requires_amount_tusd8(self) -> None:
        backend = AbundanceHodlBackend(_FakeAbundanceClient())
        with self.assertRaises(SettlementError):
            backend.create_order(order_id="o", amount=1, unit="sat", mint="m")

    def test_settle_requires_created_order(self) -> None:
        backend = AbundanceHodlBackend(_FakeAbundanceClient())
        with self.assertRaises(SettlementError):
            backend.settle_order(order_id="missing")

    def test_create_is_idempotent_per_order_id(self) -> None:
        client = _FakeAbundanceClient()
        backend = AbundanceHodlBackend(client)
        first = backend.create_order(
            order_id="ord_1", amount=1, unit="sat", mint="m", amount_tusd8=0.1
        )
        second = backend.create_order(
            order_id="ord_1", amount=1, unit="sat", mint="m", amount_tusd8=0.1
        )
        self.assertIs(first, second)
        self.assertEqual(len(client.created), 1)


class IdempotentSettlementTest(unittest.TestCase):
    def test_replay_returns_same_receipt_without_backend_call(self) -> None:
        settlement, backend = make_settlement()
        order = settlement.create_order(
            amount=21, unit="sat", mint="https://mint.test", order_id="ord_1"
        )
        first = settlement.settle(
            order.order_id, "idem-1", preimage=PREIMAGE, payment_hash=PAYMENT_HASH
        )
        calls_after_first = list(backend.calls)
        second = settlement.settle(
            order.order_id, "idem-1", preimage=PREIMAGE, payment_hash=PAYMENT_HASH
        )
        self.assertIs(first, second)
        self.assertEqual(backend.calls, calls_after_first)
        self.assertEqual(
            len([call for call in backend.calls if call.startswith("settle_order")]), 1
        )

    def test_same_key_for_a_different_order_conflicts(self) -> None:
        settlement, _ = make_settlement()
        settlement.create_order(amount=1, order_id="ord_1")
        settlement.create_order(amount=1, order_id="ord_2")
        settlement.settle("ord_1", "idem-1")
        with self.assertRaises(SettlementConflict):
            settlement.settle("ord_2", "idem-1")

    def test_same_order_under_a_different_key_conflicts(self) -> None:
        settlement, _ = make_settlement()
        settlement.create_order(amount=1, order_id="ord_1")
        settlement.settle("ord_1", "idem-1")
        with self.assertRaises(SettlementConflict):
            settlement.settle("ord_1", "idem-2")

    def test_failed_settlement_is_not_cached(self) -> None:
        settlement, backend = make_settlement()
        settlement.create_order(amount=1, order_id="ord_1")
        backend.fail = True
        with self.assertRaises(SettlementError):
            settlement.settle("ord_1", "idem-1")
        self.assertIsNone(settlement.receipt_for("idem-1"))
        backend.fail = False
        receipt = settlement.settle("ord_1", "idem-1")
        self.assertTrue(verify_receipt(receipt))

    def test_receipt_carries_amounts_units_mint_and_order(self) -> None:
        settlement, _ = make_settlement()
        order = settlement.create_order(
            amount=42, unit="msat", mint="https://mint.test/Bitcoin", order_id="ord_9"
        )
        signed = settlement.settle(order.order_id, "idem-9", payment_hash=PAYMENT_HASH)
        receipt = signed.receipt
        self.assertEqual(receipt["order_id"], "ord_9")
        self.assertEqual(receipt["amount"], 42)
        self.assertEqual(receipt["unit"], "msat")
        self.assertEqual(receipt["mint"], "https://mint.test/Bitcoin")
        self.assertEqual(receipt["payment_hash"], PAYMENT_HASH)
        self.assertEqual(receipt["network"], "testnet")
        self.assertFalse(receipt["dry_run"])
        self.assertNotIn(PREIMAGE, signed.to_json())
        self.assertTrue(verify_receipt(signed, settlement.signer_public_key))

    def test_receipt_uses_backend_clock(self) -> None:
        settlement, _ = make_settlement(
            backend=DryRunBackend(clock=lambda: 1234), clock=lambda: 9999
        )
        settlement.create_order(amount=1, order_id="ord_1")
        signed = settlement.settle("ord_1", "idem-1")
        self.assertEqual(signed.receipt["settled_at"], 1234)

    def test_receipt_falls_back_to_settlement_clock(self) -> None:
        import dataclasses

        class _ZeroClockBackend(DryRunBackend):
            def settle_order(self, **kwargs):
                result = super().settle_order(**kwargs)
                return dataclasses.replace(result, settled_at=0)

        settlement, _ = make_settlement(
            backend=_ZeroClockBackend(clock=lambda: 1), clock=lambda: 1234
        )
        settlement.create_order(amount=1, order_id="ord_1")
        signed = settlement.settle("ord_1", "idem-1")
        self.assertEqual(signed.receipt["settled_at"], 1234)

    def test_dry_run_flag_is_signed_into_receipt(self) -> None:
        settlement, _ = make_settlement(dry_run=True)
        settlement.create_order(amount=1, order_id="ord_1")
        signed = settlement.settle("ord_1", "idem-1")
        self.assertTrue(signed.receipt["dry_run"])
        self.assertTrue(verify_receipt(signed))
        tampered = json.loads(signed.to_json())
        tampered["receipt"]["dry_run"] = False
        from postboxd.payments.settlement import SignedSettlementReceipt

        self.assertFalse(verify_receipt(SignedSettlementReceipt.from_dict(tampered)))

    def test_idempotency_key_and_order_id_are_required(self) -> None:
        settlement, _ = make_settlement()
        settlement.create_order(amount=1, order_id="ord_1")
        with self.assertRaises(ValueError):
            settlement.settle("", "idem-1")
        with self.assertRaises(ValueError):
            settlement.settle("ord_1", " ")
        with self.assertRaises(ValueError):
            settlement.settle("ord_1", "idem-1", preimage="not-hex", payment_hash="x")


if __name__ == "__main__":
    unittest.main()
