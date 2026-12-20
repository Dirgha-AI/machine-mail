"""Cashu wallet-shaped client tests against the in-memory mint fixture.

No sockets: ``DryRunMintTransport`` is injected as the HTTP transport and does
real BDHKE arithmetic with a fixed test-only secret.
"""

from __future__ import annotations

import dataclasses
import json
import unittest

from postboxd.payments.cashu_wallet import (
    CashuDoubleSpendError,
    CashuError,
    CashuHttpError,
    CashuMintClient,
    CashuPendingError,
    CashuProtocolError,
    CashuToken,
    CashuTokenError,
    CashuUnsupportedTokenError,
    CashuWallet,
    DryRunMintTransport,
    MintKeyset,
    Proof,
    blind_message,
    hash_to_curve,
    point_from_hex,
    point_to_hex,
    split_amount,
)

MINT = "https://mint.test/Bitcoin"


class _PendingCheckstateTransport:
    """Forwards to the fixture mint but reports every proof as PENDING."""

    def __init__(self, inner: DryRunMintTransport) -> None:
        self.inner = inner

    def request(self, method, url, payload=None):
        status, body = self.inner.request(method, url, payload)
        if url.endswith("/v1/checkstate") and isinstance(body, dict):
            body = {"states": [dict(state, state="PENDING") for state in body["states"]]}
        return status, body


class CashuWalletTest(unittest.TestCase):
    def setUp(self) -> None:
        self.transport = DryRunMintTransport()
        self.client = CashuMintClient(MINT, transport=self.transport)
        self.wallet = CashuWallet(self.client)
        self.wallet.load_keys()

    def mint(self, amount: int) -> list[Proof]:
        quote = self.wallet.request_mint(amount)
        return self.wallet.complete_mint(str(quote["quote"]))

    # -- mint operations --------------------------------------------------

    def test_mint_quote_mint_and_balance(self) -> None:
        quote = self.wallet.request_mint(13)
        self.assertEqual(quote["state"], "PAID")
        proofs = self.wallet.complete_mint(str(quote["quote"]))
        self.assertEqual(sorted(p.amount for p in proofs), [1, 4, 8])
        self.assertEqual(self.wallet.balance, 13)

        calls = [(m, u.split("mint.test", 1)[-1], p) for m, u, p in self.transport.calls]
        self.assertIn(
            ("POST", "/Bitcoin/v1/mint/quote/bolt11", {"amount": 13, "unit": "sat"}),
            calls,
        )
        mint_call = next(c for c in calls if c[1].endswith("/v1/mint/bolt11"))
        self.assertEqual(mint_call[2]["quote"], quote["quote"])
        for output in mint_call[2]["outputs"]:
            self.assertEqual(set(output), {"amount", "id", "B_"})
            point_from_hex(output["B_"])

    def test_complete_mint_requires_paid_quote(self) -> None:
        quote = self.wallet.request_mint(8)
        quote_id = str(quote["quote"])
        self.transport._quotes[quote_id]["state"] = "UNPAID"
        with self.assertRaises(CashuProtocolError):
            self.wallet.complete_mint(quote_id)

    def test_complete_mint_rejects_unknown_quote(self) -> None:
        with self.assertRaises(CashuProtocolError):
            self.wallet.complete_mint("no-such-quote")

    def test_mint_rejects_non_positive_amount(self) -> None:
        for amount in (0, -1, True):
            with self.assertRaises(ValueError):
                self.wallet.request_mint(amount)

    # -- send / receive ---------------------------------------------------

    def test_send_and_receive_between_wallets(self) -> None:
        self.mint(13)
        token = self.wallet.send(5, memo="postage")
        self.assertEqual(token.amount, 5)
        self.assertEqual(self.wallet.balance, 8)

        recipient = CashuWallet(CashuMintClient(MINT, transport=self.transport))
        received = recipient.receive(token)
        self.assertEqual(sum(p.amount for p in received), 5)
        self.assertEqual(recipient.balance, 5)

    def test_send_exact_amount_does_not_swap(self) -> None:
        self.mint(8)
        swaps_before = [c for c in self.transport.calls if c[0] == "POST" and c[1].endswith("/v1/swap")]
        token = self.wallet.send(8)
        swaps_after = [c for c in self.transport.calls if c[0] == "POST" and c[1].endswith("/v1/swap")]
        self.assertEqual(swaps_before, swaps_after)
        self.assertEqual(token.amount, 8)
        self.assertEqual(self.wallet.balance, 0)

    def test_send_with_change_swaps_and_keeps_change(self) -> None:
        self.mint(13)
        token = self.wallet.send(6)
        swaps = [c for c in self.transport.calls if c[0] == "POST" and c[1].endswith("/v1/swap")]
        self.assertEqual(len(swaps), 1)
        self.assertEqual(sum(o["amount"] for o in swaps[0][2]["outputs"]), 13)
        self.assertEqual(token.amount, 6)
        self.assertEqual(self.wallet.balance, 7)

    def test_insufficient_balance(self) -> None:
        self.mint(3)
        with self.assertRaises(CashuError):
            self.wallet.send(4)

    # -- tokens -----------------------------------------------------------

    def test_token_v3_roundtrip(self) -> None:
        self.mint(9)
        token = self.wallet.send(9)
        encoded = token.encode()
        self.assertTrue(encoded.startswith("cashuA"))
        decoded = CashuToken.decode(encoded)
        self.assertEqual(decoded.mint, MINT)
        self.assertEqual(decoded.amount, 9)
        self.assertEqual(decoded.proofs, token.proofs)

    def test_token_v4_is_rejected_honestly(self) -> None:
        with self.assertRaises(CashuUnsupportedTokenError) as raised:
            CashuToken.decode("cashuBdGVzdA")
        self.assertIn("cashuB", str(raised.exception))

    def test_token_garbage_is_rejected(self) -> None:
        for bad in ("", "not-a-token", "cashuA!!!", "cashuA" + "e30"):
            with self.assertRaises(CashuTokenError):
                CashuToken.decode(bad)

    def test_token_with_multiple_mints_is_rejected(self) -> None:
        self.mint(2)
        token = self.wallet.send(2)
        payload = json.loads(__import__("base64").urlsafe_b64decode(token.encode()[6:] + "=="))
        payload["token"] = payload["token"] * 2
        encoded = "cashuA" + __import__("base64").urlsafe_b64encode(
            json.dumps(payload).encode()
        ).decode().rstrip("=")
        with self.assertRaises(CashuTokenError):
            CashuToken.decode(encoded)

    # -- token verification ----------------------------------------------

    def test_verify_token_dleq_level(self) -> None:
        self.mint(4)
        token = self.wallet.send(4)
        verification = self.wallet.verify_token(token)
        self.assertTrue(verification.ok)
        self.assertEqual(verification.level, "dleq")
        self.assertFalse(verification.limited)

    def test_verify_token_tampered_dleq_fails(self) -> None:
        self.mint(4)
        token = self.wallet.send(4)
        proof = token.proofs[0]
        dleq = dict(proof.dleq or {})
        dleq["e"] = ("00" * 31) + "01"
        tampered = dataclasses.replace(token, proofs=(dataclasses.replace(proof, dleq=dleq),))
        verification = self.wallet.verify_token(tampered)
        self.assertFalse(verification.ok)
        self.assertEqual(verification.level, "dleq")

    def test_verify_token_without_dleq_is_honestly_limited(self) -> None:
        self.mint(4)
        token = self.wallet.send(4)
        stripped = dataclasses.replace(
            token,
            proofs=tuple(dataclasses.replace(p, dleq=None) for p in token.proofs),
        )
        verification = self.wallet.verify_token(stripped)
        self.assertTrue(verification.ok)
        self.assertEqual(verification.level, "keyset-only")
        self.assertTrue(verification.limited)
        self.assertIn("no DLEQ", verification.reasons[0])

    def test_verify_token_unknown_keyset_is_structural(self) -> None:
        self.mint(4)
        token = self.wallet.send(4)
        bad = dataclasses.replace(
            token, proofs=(dataclasses.replace(token.proofs[0], id="00" + "ab" * 7),)
        )
        verification = self.wallet.verify_token(bad)
        self.assertFalse(verification.ok)
        self.assertEqual(verification.level, "structural")
        self.assertTrue(any("unknown keyset" in reason for reason in verification.reasons))

    def test_verify_token_without_loaded_keys_is_structural(self) -> None:
        self.mint(4)
        token = self.wallet.send(4)
        empty = CashuWallet(CashuMintClient(MINT, transport=self.transport))
        verification = empty.verify_token(token)
        self.assertFalse(verification.ok)
        self.assertEqual(verification.level, "structural")

    def test_verify_token_mint_mismatch_is_structural(self) -> None:
        self.mint(2)
        token = self.wallet.send(2)
        other = CashuWallet(CashuMintClient("https://other.mint", transport=self.transport))
        other.load_keys()
        verification = other.verify_token(token)
        self.assertFalse(verification.ok)
        self.assertTrue(any("does not match" in reason for reason in verification.reasons))

    def test_verify_token_bad_signature_point_is_structural(self) -> None:
        self.mint(2)
        token = self.wallet.send(2)
        bad = dataclasses.replace(
            token, proofs=(dataclasses.replace(token.proofs[0], C="02" + "00" * 32),)
        )
        verification = self.wallet.verify_token(bad)
        self.assertFalse(verification.ok)
        self.assertEqual(verification.level, "structural")

    # -- double-spend handling -------------------------------------------

    def test_local_replay_is_rejected(self) -> None:
        self.mint(8)
        token = self.wallet.send(8)
        recipient = CashuWallet(CashuMintClient(MINT, transport=self.transport))
        recipient.receive(token)
        with self.assertRaises(CashuDoubleSpendError):
            recipient.receive(token)

    def test_mint_spent_state_is_rejected_by_a_fresh_wallet(self) -> None:
        self.mint(8)
        token = self.wallet.send(8)
        first = CashuWallet(CashuMintClient(MINT, transport=self.transport))
        first.receive(token)
        second = CashuWallet(CashuMintClient(MINT, transport=self.transport))
        with self.assertRaises(CashuDoubleSpendError):
            second.receive(token)

    def test_pending_state_is_rejected(self) -> None:
        self.mint(8)
        token = self.wallet.send(8)
        pending_client = CashuMintClient(
            MINT, transport=_PendingCheckstateTransport(self.transport)
        )
        wallet = CashuWallet(pending_client)
        with self.assertRaises(CashuPendingError):
            wallet.receive(token)

    def test_check_proof_states_after_receive(self) -> None:
        self.mint(8)
        token = self.wallet.send(8)
        recipient = CashuWallet(CashuMintClient(MINT, transport=self.transport))
        received = recipient.receive(token)
        states = recipient.check_proof_states(received)
        self.assertEqual(set(states.values()), {"UNSPENT"})
        spent_states = recipient.check_proof_states(list(token.proofs))
        self.assertEqual(set(spent_states.values()), {"SPENT"})

    def test_swap_of_spent_proof_surfaces_mint_error_code(self) -> None:
        proofs = self.mint(2)
        recipient = CashuWallet(CashuMintClient(MINT, transport=self.transport))
        recipient.receive(CashuToken(mint=MINT, proofs=tuple(proofs)))
        blinded, _ = blind_message("fresh-secret")
        with self.assertRaises(CashuHttpError) as raised:
            self.client.swap(
                [p.to_dict() for p in proofs],
                [{"amount": 2, "id": self.transport.keyset_id, "B_": blinded}],
            )
        self.assertEqual(raised.exception.code, 110)
        self.assertIn("already spent", raised.exception.detail.lower())

    # -- primitives -------------------------------------------------------

    def test_split_amount(self) -> None:
        self.assertEqual(split_amount(13), [8, 4, 1])
        self.assertEqual(split_amount(1), [1])
        with self.assertRaises(ValueError):
            split_amount(0)

    def test_fee_rounding(self) -> None:
        keyset = MintKeyset(id="00aa", unit="sat", keys={1: point_to_hex(hash_to_curve("k"))}, input_fee_ppk=100)
        self.assertEqual(CashuWallet._fee(keyset, 1), 1)
        self.assertEqual(CashuWallet._fee(keyset, 10), 1)
        self.assertEqual(CashuWallet._fee(keyset, 11), 2)
        self.assertEqual(CashuWallet._fee(MintKeyset(id="00bb", unit="sat", keys=keyset.keys), 11), 0)

    def test_point_hex_roundtrip(self) -> None:
        point = hash_to_curve("some-secret")
        self.assertEqual(point_from_hex(point_to_hex(point)), point)
        with self.assertRaises(CashuProtocolError):
            point_from_hex("02" + "00" * 32)

    def test_dry_run_client_records_plan(self) -> None:
        client = CashuMintClient("https://dry-run.invalid", dry_run=True)
        client.get_info()
        client.create_mint_quote(4)
        self.assertEqual(client.plan[0], "GET /v1/info")
        self.assertTrue(client.plan[1].startswith("POST /v1/mint/quote/bolt11 "))

    def test_dry_run_client_rejects_injected_transport(self) -> None:
        with self.assertRaises(ValueError):
            CashuMintClient("https://dry-run.invalid", DryRunMintTransport(), dry_run=True)


if __name__ == "__main__":
    unittest.main()
