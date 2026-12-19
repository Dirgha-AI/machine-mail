"""Tests for the refundable postage-bond protocol model (postboxd.postage)."""

from __future__ import annotations

import json
import unittest

from postboxd.postage import (
    BondState,
    RefundableBondEngine,
    build_spending_conditions,
    from_nut10_secret,
    parse_spending_conditions,
    to_nut10_secret,
)

SENDER = "npub1sender000000000000000000000000000000000000000000000000000"
RECIPIENT = "npub1recipient000000000000000000000000000000000000000000000000"
MINT = "https://mint.example.com/Bitcoin"


class BondEngineTest(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = RefundableBondEngine()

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
        return self.engine.bond(**params)

    # -- creation ---------------------------------------------------------

    def test_bond_creation_defaults(self) -> None:
        bond = self.make_bond()
        self.assertIs(bond.state, BondState.LOCKED)
        self.assertEqual(bond.state, "LOCKED")
        self.assertTrue(bond.is_open())
        self.assertIs(self.engine.get(bond.bond_id), bond)
        self.assertTrue(bond.bond_id.startswith("bond_"))
        self.assertEqual(bond.refundable_at, 1060.0)

    def test_bond_ids_are_unique_by_default(self) -> None:
        first = self.make_bond()
        second = self.make_bond()
        self.assertNotEqual(first.bond_id, second.bond_id)
        self.assertEqual(len(self.engine.bonds), 2)

    def test_bond_creation_is_idempotent_for_same_bond_id(self) -> None:
        first = self.make_bond(bond_id="bond_fixed")
        second = self.make_bond(bond_id="bond_fixed")
        self.assertIs(first, second)
        self.assertEqual(len(self.engine.bonds), 1)

    def test_bond_creation_rejects_conflicting_replay(self) -> None:
        self.make_bond(bond_id="bond_fixed")
        with self.assertRaises(ValueError):
            self.make_bond(bond_id="bond_fixed", amount_sats=99)
        self.assertEqual(len(self.engine.bonds), 1)

    def test_bond_rejects_invalid_parameters(self) -> None:
        bad = {
            "empty sender": {"sender_pubkey": ""},
            "empty recipient": {"recipient_pubkey": "  "},
            "self bond": {"recipient_pubkey": SENDER},
            "zero amount": {"amount_sats": 0},
            "negative amount": {"amount_sats": -5},
            "bool amount": {"amount_sats": True},
            "empty mint": {"mint_url": ""},
            "negative locktime": {"locktime": -1},
            "float locktime": {"locktime": 1.5},
            "negative locked_at": {"locked_at": -1},
            "empty bond id": {"bond_id": ""},
        }
        for name, overrides in bad.items():
            with self.subTest(name), self.assertRaises(ValueError):
                self.make_bond(**overrides)
        self.assertEqual(len(self.engine.bonds), 0)

    # -- accept -----------------------------------------------------------

    def test_accept_refunds_sender(self) -> None:
        bond = self.make_bond(amount_sats=42)
        settled = self.engine.accept(bond.bond_id)
        self.assertIs(settled, bond)
        self.assertEqual(bond.state, BondState.ACCEPTED_REFUNDED)
        self.assertFalse(bond.is_open())
        self.assertEqual(self.engine.refunded_sats_total, 42)
        self.assertEqual(self.engine.slashed_sats_treasury, 0)
        self.assertEqual(self.engine.treasury_sats_by_recipient, {})

    def test_double_accept_is_rejected_without_double_refund(self) -> None:
        bond = self.make_bond(amount_sats=42)
        self.engine.accept(bond.bond_id)
        with self.assertRaises(ValueError):
            self.engine.accept(bond.bond_id)
        self.assertEqual(self.engine.refunded_sats_total, 42)
        self.assertEqual(bond.state, BondState.ACCEPTED_REFUNDED)

    # -- slash ------------------------------------------------------------

    def test_slash_forfeits_to_recipient_treasury(self) -> None:
        bond = self.make_bond(amount_sats=7)
        self.engine.slash(bond.bond_id, "prompt injection")
        self.assertEqual(bond.state, BondState.FORFEITED_SLASHED)
        self.assertEqual(bond.reason, "prompt injection")
        self.assertEqual(self.engine.slashed_sats_treasury, 7)
        self.assertEqual(self.engine.treasury_sats_by_recipient[RECIPIENT], 7)
        self.assertEqual(self.engine.refunded_sats_total, 0)

    def test_double_slash_is_rejected_without_double_forfeit(self) -> None:
        bond = self.make_bond(amount_sats=7)
        self.engine.slash(bond.bond_id, "spam")
        with self.assertRaises(ValueError):
            self.engine.slash(bond.bond_id, "spam again")
        self.assertEqual(self.engine.slashed_sats_treasury, 7)
        self.assertEqual(self.engine.treasury_sats_by_recipient[RECIPIENT], 7)
        self.assertEqual(bond.reason, "spam")

    def test_slash_requires_reason_and_leaves_bond_locked(self) -> None:
        bond = self.make_bond()
        with self.assertRaises(ValueError):
            self.engine.slash(bond.bond_id, "   ")
        self.assertEqual(bond.state, BondState.LOCKED)
        self.assertEqual(self.engine.slashed_sats_treasury, 0)

    # -- expire -----------------------------------------------------------

    def test_expire_before_locktime_is_rejected(self) -> None:
        bond = self.make_bond(locktime=60, locked_at=1000.0)
        with self.assertRaises(ValueError):
            self.engine.expire(bond.bond_id, now=1059.999)
        self.assertEqual(bond.state, BondState.LOCKED)
        self.assertEqual(self.engine.refunded_sats_total, 0)

    def test_expire_boundary_is_inclusive(self) -> None:
        bond = self.make_bond(locktime=60, locked_at=1000.0)
        self.engine.expire(bond.bond_id, now=1060.0)
        self.assertEqual(bond.state, BondState.REFUNDED_TIMEOUT)
        self.assertEqual(self.engine.refunded_sats_total, 21)

    def test_expire_after_locktime_refunds_sender(self) -> None:
        bond = self.make_bond(locktime=60, locked_at=1000.0)
        self.engine.expire(bond.bond_id, now=2000)
        self.assertEqual(bond.state, BondState.REFUNDED_TIMEOUT)
        self.assertEqual(self.engine.refunded_sats_total, 21)

    def test_expire_requires_timestamp(self) -> None:
        bond = self.make_bond()
        with self.assertRaises(ValueError):
            self.engine.expire(bond.bond_id, now=-1)
        with self.assertRaises(ValueError):
            self.engine.expire(bond.bond_id, now=True)
        self.assertEqual(bond.state, BondState.LOCKED)

    def test_double_expire_is_rejected(self) -> None:
        bond = self.make_bond()
        self.engine.expire(bond.bond_id, now=10**9)
        with self.assertRaises(ValueError):
            self.engine.expire(bond.bond_id, now=10**9)
        self.assertEqual(self.engine.refunded_sats_total, 21)

    # -- cross transitions ------------------------------------------------

    def test_terminal_states_reject_other_transitions(self) -> None:
        accepted = self.make_bond()
        slashed = self.make_bond()
        expired = self.make_bond()
        self.engine.accept(accepted.bond_id)
        self.engine.slash(slashed.bond_id, "spam")
        self.engine.expire(expired.bond_id, now=10**9)

        attempts = [
            lambda: self.engine.slash(accepted.bond_id, "too late"),
            lambda: self.engine.expire(accepted.bond_id, now=10**9),
            lambda: self.engine.accept(slashed.bond_id),
            lambda: self.engine.expire(slashed.bond_id, now=10**9),
            lambda: self.engine.accept(expired.bond_id),
            lambda: self.engine.slash(expired.bond_id, "too late"),
        ]
        for attempt in attempts:
            with self.assertRaises(ValueError):
                attempt()
        self.assertEqual(self.engine.refunded_sats_total, 42)
        self.assertEqual(self.engine.slashed_sats_treasury, 21)

    def test_unknown_bond_id(self) -> None:
        self.assertIsNone(self.engine.get("bond_missing"))
        with self.assertRaises(ValueError):
            self.engine.accept("bond_missing")
        with self.assertRaises(ValueError):
            self.engine.slash("bond_missing", "spam")
        with self.assertRaises(ValueError):
            self.engine.expire("bond_missing", now=10**9)

    def test_ledger_conserves_sats_across_paths(self) -> None:
        first = self.make_bond(amount_sats=10)
        second = self.make_bond(amount_sats=20)
        third = self.make_bond(amount_sats=30)
        self.engine.accept(first.bond_id)
        self.engine.slash(second.bond_id, "spam")
        self.engine.expire(third.bond_id, now=10**9)
        bonded = 10 + 20 + 30
        self.assertEqual(
            self.engine.refunded_sats_total + self.engine.slashed_sats_treasury,
            bonded,
        )
        self.assertEqual(self.engine.refunded_sats_total, 40)
        self.assertEqual(self.engine.slashed_sats_treasury, 20)
        self.assertEqual(sum(self.engine.treasury_sats_by_recipient.values()), 20)


class SpendingConditionsTest(unittest.TestCase):
    LOCKTIME = 1_700_000_000

    def test_build_spending_conditions_shape(self) -> None:
        tree = build_spending_conditions(RECIPIENT, SENDER, self.LOCKTIME)
        self.assertEqual(
            tree,
            {
                "kind": "P2PK",
                "data": RECIPIENT,
                "next": {"kind": "P2PK", "data": SENDER, "locktime": self.LOCKTIME},
            },
        )

    def test_condition_tree_roundtrip(self) -> None:
        tree = build_spending_conditions(RECIPIENT, SENDER, self.LOCKTIME)
        parsed = parse_spending_conditions(tree)
        self.assertEqual(parsed.recipient_pubkey, RECIPIENT)
        self.assertEqual(parsed.sender_pubkey, SENDER)
        self.assertEqual(parsed.locktime, self.LOCKTIME)
        rebuilt = build_spending_conditions(
            parsed.recipient_pubkey, parsed.sender_pubkey, parsed.locktime
        )
        self.assertEqual(rebuilt, tree)

    def test_condition_tree_json_roundtrip(self) -> None:
        tree = build_spending_conditions(RECIPIENT, SENDER, self.LOCKTIME)
        parsed = parse_spending_conditions(json.loads(json.dumps(tree)))
        self.assertEqual(parsed.locktime, self.LOCKTIME)
        self.assertEqual(parsed.recipient_pubkey, RECIPIENT)
        self.assertEqual(parsed.sender_pubkey, SENDER)

    def test_condition_locktime_matches_bond_expiry(self) -> None:
        engine = RefundableBondEngine()
        bond = engine.bond(SENDER, RECIPIENT, 5, MINT, 60, locked_at=1000.0)
        tree = build_spending_conditions(
            bond.recipient_pubkey, bond.sender_pubkey, int(bond.refundable_at)
        )
        self.assertEqual(tree["next"]["locktime"], 1060)

    def test_build_rejects_invalid_inputs(self) -> None:
        bad = [
            ("", SENDER, 1),
            (RECIPIENT, "", 1),
            (RECIPIENT, RECIPIENT, 1),
            (RECIPIENT, SENDER, -1),
            (RECIPIENT, SENDER, True),
            (RECIPIENT, SENDER, 1.5),
        ]
        for recipient, sender, locktime in bad:
            with self.subTest(recipient=recipient, sender=sender, locktime=locktime):
                with self.assertRaises(ValueError):
                    build_spending_conditions(recipient, sender, locktime)

    def test_parse_rejects_malformed_trees(self) -> None:
        good = build_spending_conditions(RECIPIENT, SENDER, self.LOCKTIME)
        malformed = [
            "not a mapping",
            {},
            {"kind": "P2PK", "data": RECIPIENT},
            {"kind": "SHA256", "data": RECIPIENT, "next": good["next"]},
            {"kind": "P2PK", "data": "", "next": good["next"]},
            {"kind": "P2PK", "data": RECIPIENT, "next": "not a mapping"},
            {"kind": "P2PK", "data": RECIPIENT, "next": {"kind": "P2PK", "data": SENDER}},
            {
                "kind": "P2PK",
                "data": RECIPIENT,
                "next": {"kind": "P2PK", "data": SENDER, "locktime": -1},
            },
            {
                "kind": "P2PK",
                "data": RECIPIENT,
                "next": {"kind": "P2PK", "data": SENDER, "locktime": "1700000000"},
            },
            {
                "kind": "P2PK",
                "data": RECIPIENT,
                "next": {"kind": "P2PK", "data": "", "locktime": self.LOCKTIME},
            },
            {
                "kind": "P2PK",
                "data": RECIPIENT,
                "next": {"kind": "P2PK", "data": RECIPIENT, "locktime": self.LOCKTIME},
            },
        ]
        for tree in malformed:
            with self.subTest(tree=tree), self.assertRaises(ValueError):
                parse_spending_conditions(tree)

    def test_parse_ignores_unknown_forward_compatible_keys(self) -> None:
        tree = build_spending_conditions(RECIPIENT, SENDER, self.LOCKTIME)
        tree["tags"] = [["sigflag", "SIG_ALL"]]
        tree["next"]["extra"] = "ignored"
        parsed = parse_spending_conditions(tree)
        self.assertEqual(parsed.locktime, self.LOCKTIME)


if __name__ == "__main__":
    unittest.main()

class Nut10SecretTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tree = build_spending_conditions(RECIPIENT, SENDER, 1_700_003_600)

    def test_secret_includes_refund_tag(self) -> None:
        kind, payload = to_nut10_secret(self.tree, nonce="00112233445566778899aabbccddeeff")
        self.assertEqual(kind, "P2PK")
        self.assertEqual(payload["data"], RECIPIENT)
        tags = dict((t[0], t[1]) for t in payload["tags"])
        self.assertEqual(tags["locktime"], "1700003600")
        self.assertEqual(tags["sigflag"], "SIG_INPUTS")
        self.assertEqual(tags["refund"], SENDER)

    def test_secret_roundtrip(self) -> None:
        parsed = from_nut10_secret(to_nut10_secret(self.tree))
        expected = parse_spending_conditions(self.tree)
        self.assertEqual(parsed, expected)

    def test_missing_refund_tag_rejected(self) -> None:
        kind, payload = to_nut10_secret(self.tree)
        payload = dict(payload)
        payload["tags"] = [t for t in payload["tags"] if t[0] != "refund"]
        with self.assertRaises(ValueError):
            from_nut10_secret([kind, payload])

    def test_bad_sigflag_rejected(self) -> None:
        kind, payload = to_nut10_secret(self.tree)
        payload = dict(payload)
        payload["tags"] = [["locktime", "1700003600"], ["sigflag", "NONE"], ["refund", SENDER]]
        with self.assertRaises(ValueError):
            from_nut10_secret([kind, payload])

    def test_empty_nonce_rejected(self) -> None:
        with self.assertRaises(ValueError):
            to_nut10_secret(self.tree, nonce="")
