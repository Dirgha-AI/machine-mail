"""Gate tests for E0-04 (budget harness) and E10-05 (public-doc neutrality).

The doc gate is exercised against the real checkout and against throwaway
markdown so the test proves both directions: the shipped public docs are clean,
and a planted internal term or product name is caught. The budget harness is
run once end to end with ``--json``; it measures this machine in a few seconds
and must report the structural gates (no runtime dependencies, 24 MCP tools,
one inline console with no external resources) as passing.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DOC_GATE = REPO_ROOT / "scripts" / "check_docs_neutral.py"
BUDGET_GATE = REPO_ROOT / "scripts" / "check_budgets.py"


def _run(script: Path, *args: str, timeout: int = 180) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=timeout,
    )


class DocsNeutralTest(unittest.TestCase):
    def test_repository_public_docs_are_clean(self) -> None:
        proc = _run(DOC_GATE, "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[-2000:])
        report = json.loads(proc.stdout)
        self.assertTrue(report["ok"])
        self.assertEqual(report["findings"], [])
        self.assertGreater(report["files"], 20)
        # Allowances stay visible instead of vanishing.
        self.assertIsInstance(report["allowed"], list)

    def test_planted_terms_are_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "draft.md"
            fake.write_text(
                "# Draft\n"
                "The hackathon build shipped.\n"
                "We compared it with AgentMail last week.\n",
                encoding="utf-8",
            )
            proc = _run(DOC_GATE, "--json", "--paths", str(Path(tmp)))
        self.assertEqual(proc.returncode, 1, proc.stdout[-2000:])
        report = json.loads(proc.stdout)
        self.assertFalse(report["ok"])
        terms = {finding["term"] for finding in report["findings"]}
        self.assertIn("hackathon", terms)
        self.assertIn("AgentMail", terms)
        for finding in report["findings"]:
            self.assertRegex(finding["path"], r"draft\.md$")

    def test_allowed_context_does_not_fire(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "notes.md"
            fake.write_text(
                "# Notes\n"
                "Private key rotation is documented per device.\n"
                "The service worker keeps the console offline-capable.\n"
                "Design tokens credit the canonical project: `Mail-0/Zero` (MIT).\n",
                encoding="utf-8",
            )
            proc = _run(DOC_GATE, "--json", "--paths", str(Path(tmp)))
        self.assertEqual(proc.returncode, 0, proc.stdout[-2000:])
        report = json.loads(proc.stdout)
        self.assertEqual(report["findings"], [])
        reasons = {entry["term"] for entry in report["allowed"]}
        self.assertIn("Mail-0", reasons)

    def test_help_exits_zero(self) -> None:
        proc = _run(DOC_GATE, "--help")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("usage", proc.stdout.lower())


class BudgetGateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.proc = _run(BUDGET_GATE, "--json")
        cls.report = json.loads(cls.proc.stdout) if cls.proc.stdout.strip() else {}

    def test_exit_and_ok(self) -> None:
        self.assertEqual(self.proc.returncode, 0, self.proc.stderr[-2000:])
        self.assertIn("metrics", self.report)
        self.assertIn("budgets", self.report)
        self.assertTrue(self.report["ok"])
        self.assertEqual(self.report["failures"], [])

    def test_structural_budgets(self) -> None:
        metrics = self.report["metrics"]
        self.assertEqual(metrics["dependencies"], [])
        self.assertEqual(metrics["mcp_tools"], 24)
        self.assertEqual(metrics["console_external_resources"], 0)
        self.assertEqual(metrics["console_files"], 1)

    def test_dynamic_metrics_reported(self) -> None:
        metrics = self.report["metrics"]
        self.assertIn("startup_ms", metrics)
        self.assertIn("import_ms", metrics)
        self.assertIn("rss_mb", metrics)
        # Either a real SMTP transaction or the documented compose fallback.
        self.assertIn(metrics["latency_metric"],
                      {"smtp_loopback_median_ms", "compose_median_ms"})
        self.assertIsNotNone(metrics[metrics["latency_metric"]])

    def test_soft_mode_never_fails(self) -> None:
        proc = _run(BUDGET_GATE, "--soft", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        report = json.loads(proc.stdout)
        self.assertEqual(report["mode"], "soft")
        self.assertTrue(report["ok"])
        # Soft mode reports breaches as warnings, never silent.
        for row in report["rows"]:
            self.assertNotEqual(row["status"], "FAIL", row)

    def test_help_exits_zero(self) -> None:
        proc = _run(BUDGET_GATE, "--help")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("--soft", proc.stdout)
        self.assertIn("--strict", proc.stdout)


class BudgetEvaluationTest(unittest.TestCase):
    """The gate's verdict must fail on a breach, and only --soft may excuse it."""

    @classmethod
    def setUpClass(cls) -> None:
        import importlib.util

        spec = importlib.util.spec_from_file_location("check_budgets_gate", BUDGET_GATE)
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        cls.module = module
        cls.breach = {
            "dependencies": ["requests>=2"],
            "mcp_tools": 23,
            "console_files": 2,
            "console_external_resources": 1,
            "console_external_details": ["inbox/ui.py: https://cdn.example/x.css"],
            "startup_failed": False,
            "startup_ms": 9000.0,
            "import_ms": 4000.0,
            "rss_mb": 90.0,
            "latency_metric": "smtp_loopback_median_ms",
            "smtp_loopback_median_ms": 900.0,
        }

    def test_default_mode_fails_structural_gates(self) -> None:
        rows, warnings, failures = self.module.evaluate(self.breach, "default")
        self.assertTrue(failures)
        self.assertTrue(any("dependencies" in message for message in failures))
        self.assertTrue(any("MCP tool count" in message for message in failures))
        self.assertTrue(any("external resource" in message for message in failures))
        # Timings only warn outside --strict.
        self.assertTrue(any("startup" in message for message in warnings))
        self.assertEqual(
            {row["status"] for row in rows if row["metric"] == "runtime dependencies"},
            {"FAIL"},
        )

    def test_soft_mode_never_fails(self) -> None:
        rows, warnings, failures = self.module.evaluate(self.breach, "soft")
        self.assertEqual(failures, [])
        self.assertTrue(warnings)
        self.assertNotIn("FAIL", {row["status"] for row in rows})

    def test_strict_mode_fails_timings_too(self) -> None:
        _rows, _warnings, failures = self.module.evaluate(self.breach, "strict")
        text = " ".join(failures)
        self.assertIn("working set", text)
        self.assertIn("SMTP", text)
        self.assertIn("import", text)


if __name__ == "__main__":
    unittest.main()
