"""End-to-end tests: CashuPostageEngine bond support over RefundableBondEngine.

Every bond transition must be performed by the bond ledger (no duplicated
state in the gate); these tests drive the gate API and check both ledgers.
"""

from __future__ import annotations

import unittest

from postboxd.firewall import CashuPostageEngine
from postboxd.postage import (
    BondState,
    RefundableBondEngine,
    build_spending_conditions,
    parse_spending_conditions,
)

SENDER = "npub1sender000000000000000000000000000000000000000000000000000"
RECIPIENT = "npub1recipient000000000000000000000000000000000000000000000000"
OTHER_RECIPIENT = "npub1other00000000000000000000000000000000000000000000000000"
MINT = "https://mint.example.com/Bitcoin"


class BondPostageIntegrationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.bonds = RefundableBondEngine()
        self.cashu = CashuPostageEngine(live_mint_url=None, bond_engine=self.bonds)

    def make_bond(self, **overrides):
        params = dict(
            sender_pubkey=SENDER,
            recipient_pubkey=RECIPIENT,
            amount_sats=21,
            mint_url=MINT,
            locktime=60,
            locked_at=1000.0,
        )
        params.update(overrides)
        return self.bonds.bond(**params)

    # -- wiring -----------------------------------------------------------

    def test_bond_engine_attached_via_constructor_or_setter(self) -> None:
        self.assertIs(self.cashu.bond_engine, self.bonds)
        replacement = RefundableBondEngine()
        self.cashu.attach_bond_engine(replacement)
        self.assertIs(self.cashu.bond_engine, replacement)
        with self.assertRaises(ValueError):
            self.cashu.attach_bond_engine("not an engine")  # type: ignore[arg-type]

    def test_bond_operations_require_an_attached_engine(self) -> None:
        bare = CashuPostageEngine(live_mint_url=None)
        with self.assertRaises(ValueError):
            bare.accept_bond_proof("bond_x", RECIPIENT)
        with self.assertRaises(ValueError):
            bare.slash_bond("bond_x", "spam")
        with self.assertRaises(ValueError):
            bare.expire_bonds(10**9)

    # -- accept -----------------------------------------------------------

    def test_accept_refunds_bond_to_sender_once(self) -> None:
        bond = self.make_bond(amount_sats=42)
        settled = self.cashu.accept_bond_proof(bond.bond_id, RECIPIENT)
        self.assertIs(settled, bond)
        self.assertIs(bond.state, BondState.ACCEPTED_REFUNDED)
        self.assertEqual(self.cashu.refunded_sats_total, 42)
        self.assertEqual(self.bonds.refunded_sats_total, 42)
        self.assertEqual(self.cashu.slashed_sats_treasury, 0)
        with self.assertRaises(ValueError):
            self.cashu.accept_bond_proof(bond.bond_id, RECIPIENT)
        self.assertEqual(self.cashu.refunded_sats_total, 42)
        self.assertEqual(self.bonds.refunded_sats_total, 42)

    def test_accept_rejects_bond_for_a_different_recipient(self) -> None:
        bond = self.make_bond()
        with self.assertRaises(ValueError):
            self.cashu.accept_bond_proof(bond.bond_id, OTHER_RECIPIENT)
        self.assertIs(bond.state, BondState.LOCKED)
        self.assertEqual(self.cashu.refunded_sats_total, 0)
        self.assertEqual(self.bonds.refunded_sats_total, 0)
        # The rightful recipient can still settle it.
        self.cashu.accept_bond_proof(bond.bond_id, RECIPIENT)
        self.assertIs(bond.state, BondState.ACCEPTED_REFUNDED)

    # -- slash ------------------------------------------------------------

    def test_slash_forfeits_bond_to_treasury_once(self) -> None:
        bond = self.make_bond(amount_sats=7)
        forfeited = self.cashu.slash_bond(bond.bond_id, "prompt injection")
        self.assertIs(forfeited, bond)
        self.assertIs(bond.state, BondState.FORFEITED_SLASHED)
        self.assertEqual(bond.reason, "prompt injection")
        self.assertEqual(self.cashu.slashed_sats_treasury, 7)
        self.assertEqual(self.bonds.slashed_sats_treasury, 7)
        self.assertEqual(self.bonds.treasury_sats_by_recipient[RECIPIENT], 7)
        self.assertEqual(self.cashu.refunded_sats_total, 0)
        with self.assertRaises(ValueError):
            self.cashu.slash_bond(bond.bond_id, "spam again")
        self.assertEqual(self.cashu.slashed_sats_treasury, 7)
        self.assertEqual(self.bonds.slashed_sats_treasury, 7)

    def test_slash_requires_reason_and_leaves_bond_locked(self) -> None:
        bond = self.make_bond()
        with self.assertRaises(ValueError):
            self.cashu.slash_bond(bond.bond_id, "   ")
        self.assertIs(bond.state, BondState.LOCKED)
        self.assertEqual(self.cashu.slashed_sats_treasury, 0)

    def test_settled_bond_rejects_other_transitions(self) -> None:
        accepted = self.make_bond()
        slashed = self.make_bond()
        self.cashu.accept_bond_proof(accepted.bond_id, RECIPIENT)
        self.cashu.slash_bond(slashed.bond_id, "spam")
        with self.assertRaises(ValueError):
            self.cashu.slash_bond(accepted.bond_id, "too late")
        with self.assertRaises(ValueError):
            self.cashu.accept_bond_proof(slashed.bond_id, RECIPIENT)
        self.assertEqual(self.cashu.expire_bonds(10**9), [])  # nothing locked: no-op
        self.assertEqual(self.cashu.refunded_sats_total, 21)
        self.assertEqual(self.cashu.slashed_sats_treasury, 21)

    # -- timeout sweep ----------------------------------------------------

    def test_expire_bonds_sweeps_only_due_bonds(self) -> None:
        due = self.make_bond(amount_sats=10, locktime=60, locked_at=1000.0)
        later = self.make_bond(amount_sats=20, locktime=600, locked_at=1000.0)
        self.assertEqual(self.cashu.expire_bonds(1059.999), [])
        swept = self.cashu.expire_bonds(1060.0)  # inclusive boundary
        self.assertEqual(swept, [due])
        self.assertIs(due.state, BondState.REFUNDED_TIMEOUT)
        self.assertIs(later.state, BondState.LOCKED)
        self.assertEqual(self.cashu.refunded_sats_total, 10)
        self.assertEqual(self.bonds.refunded_sats_total, 10)
        # Second sweep at the same time must not refund the same bond twice.
        self.assertEqual(self.cashu.expire_bonds(1060.0), [])
        self.assertEqual(self.cashu.refunded_sats_total, 10)
        self.assertEqual(self.cashu.expire_bonds(2000), [later])
        self.assertEqual(self.cashu.refunded_sats_total, 30)
        self.assertEqual(self.bonds.refunded_sats_total, 30)

    def test_expire_bonds_rejects_bad_timestamp_even_without_bonds(self) -> None:
        with self.assertRaises(ValueError):
            self.cashu.expire_bonds(-1)
        with self.assertRaises(ValueError):
            self.cashu.expire_bonds(True)  # type: ignore[arg-type]
        self.assertEqual(self.cashu.refunded_sats_total, 0)

    # -- unknown bonds ----------------------------------------------------

    def test_unknown_bond_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.cashu.accept_bond_proof("bond_missing", RECIPIENT)
        with self.assertRaises(ValueError):
            self.cashu.slash_bond("bond_missing", "spam")
        self.assertEqual(self.cashu.expire_bonds(10**9), [])
        self.assertEqual(self.cashu.refunded_sats_total, 0)
        self.assertEqual(self.cashu.slashed_sats_treasury, 0)

    # -- counters across both postage paths -------------------------------

    def test_counters_combine_legacy_notes_and_bonds(self) -> None:
        self.cashu.refund_note(self.cashu.mint_note(2))
        self.cashu.slash_note_for_spam(self.cashu.mint_note(5))
        accepted = self.make_bond(amount_sats=21)
        slashed = self.make_bond(amount_sats=7)
        self.cashu.accept_bond_proof(accepted.bond_id, RECIPIENT)
        self.cashu.slash_bond(slashed.bond_id, "spam")
        self.assertEqual(self.cashu.refunded_sats_total, 2 + 21)
        self.assertEqual(self.cashu.slashed_sats_treasury, 5 + 7)
        self.assertEqual(self.bonds.refunded_sats_total, 21)
        self.assertEqual(self.bonds.slashed_sats_treasury, 7)

    # -- legacy Cashu token path unchanged --------------------------------

    def test_legacy_cashu_token_path_unchanged(self) -> None:
        token = self.cashu.mint_note(5)
        self.assertTrue(self.cashu.verify_note(token, min_sats=2))
        self.assertFalse(self.cashu.verify_note(token, min_sats=6))
        refund = self.cashu.refund_note(token)
        self.assertTrue(refund.startswith("cashuA_refund_"))
        self.assertEqual(self.cashu.unspent_notes[refund], 5)
        self.assertFalse(self.cashu.verify_note(token))
        self.assertEqual(self.cashu.refunded_sats_total, 5)
        self.assertEqual(self.cashu.slashed_sats_treasury, 0)
        self.assertEqual(self.bonds.refunded_sats_total, 0)  # bond ledger untouched
        bad = self.cashu.mint_note(7)
        self.assertEqual(self.cashu.slash_note_for_spam(bad), 7)
        self.assertEqual(self.cashu.slash_note_for_spam(bad), 0)  # already melted
        self.assertEqual(self.cashu.slashed_sats_treasury, 7)

    # -- NUT-10 tree lines up with the ledger -----------------------------

    def test_spending_conditions_match_locked_bond(self) -> None:
        bond = self.make_bond()
        tree = build_spending_conditions(
            bond.recipient_pubkey, bond.sender_pubkey, int(bond.refundable_at)
        )
        parsed = parse_spending_conditions(tree)
        self.assertEqual(parsed.recipient_pubkey, RECIPIENT)
        self.assertEqual(parsed.sender_pubkey, SENDER)
        self.assertEqual(parsed.locktime, 1060)


if __name__ == "__main__":
    unittest.main()
