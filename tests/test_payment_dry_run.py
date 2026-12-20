"""Dry-run mode: full payment/settlement flow with zero network calls."""

from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stdout
from unittest import mock

from postboxd.payments.__main__ import main
from postboxd.payments.settlement import MAINNET_WARNING, run_dry_run, verify_receipt


class DryRunTest(unittest.TestCase):
    def test_dry_run_completes_with_zero_network_calls(self) -> None:
        with mock.patch(
            "urllib.request.urlopen",
            side_effect=AssertionError("dry run opened a socket"),
        ) as urlopen:
            report = run_dry_run(amount_sats=64)
        urlopen.assert_not_called()
        self.assertTrue(report.receipt_verified)
        self.assertTrue(report.replay_was_same_receipt)
        self.assertTrue(report.double_spend_rejected)
        self.assertEqual(report.token_verification, "dleq")
        self.assertEqual(report.target_network, "testnet")
        self.assertEqual(report.receipt.receipt["network"], "dry-run")
        self.assertTrue(report.receipt.receipt["dry_run"])
        self.assertTrue(verify_receipt(report.receipt))
        self.assertGreaterEqual(len(report.plan), 8)

    def test_dry_run_mainnet_prints_warning_but_still_offline(self) -> None:
        with mock.patch(
            "urllib.request.urlopen",
            side_effect=AssertionError("dry run opened a socket"),
        ) as urlopen:
            report = run_dry_run(amount_sats=8, mainnet=True)
        urlopen.assert_not_called()
        self.assertEqual(report.target_network, "mainnet")
        self.assertIn(MAINNET_WARNING, report.plan[0])

    def test_dry_run_rejects_bad_amount(self) -> None:
        with self.assertRaises(ValueError):
            run_dry_run(amount_sats=0)

    def test_cli_json_output_parses(self) -> None:
        buffer = io.StringIO()
        with mock.patch("urllib.request.urlopen", side_effect=AssertionError("socket")), redirect_stdout(buffer):
            self.assertEqual(main(["--json", "--amount-sats", "9"]), 0)
        payload = json.loads(buffer.getvalue())
        self.assertTrue(payload["dry_run"])
        self.assertTrue(payload["receipt_verified"])
        self.assertEqual(payload["receipt"]["receipt"]["amount"], 9)

    def test_cli_mainnet_prints_loud_banner(self) -> None:
        buffer = io.StringIO()
        with mock.patch("urllib.request.urlopen", side_effect=AssertionError("socket")), redirect_stdout(buffer):
            self.assertEqual(main(["--mainnet", "--amount-sats", "4"]), 0)
        output = buffer.getvalue()
        self.assertIn("!" * 78, output)
        self.assertIn(MAINNET_WARNING, output)
        self.assertIn("target network: mainnet", output)
        self.assertIn("DRY RUN - no network, no funds", output)

    def test_cli_text_output_contains_receipt(self) -> None:
        buffer = io.StringIO()
        with mock.patch("urllib.request.urlopen", side_effect=AssertionError("socket")), redirect_stdout(buffer):
            main(["--amount-sats", "2"])
        output = buffer.getvalue()
        self.assertIn("settlement receipt verified: True", output)
        self.assertIn('"schema":"mimp.settlement.receipt.v1"', output)


if __name__ == "__main__":
    unittest.main()
