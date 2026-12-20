"""Tests for the audit-prep and hardening gates (MM13).

Covers:
- claim-to-evidence map validation (positive + negative cases) and the
  README/code claim pin for the Inbox MCP tool count;
- license gate (zero runtime deps, no copyleft, negative fixture);
- package metadata, deterministic CycloneDX SBOM and epoch handling;
- reproducible wheel build comparison (and normalized sdist payload);
- offline wheel install + console-script smoke in an isolated venv;
- presence of the threat model / RFP / fix log / reproducible-build docs and
  the CI matrix + audit-gate wiring.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = REPO_ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import check_claim_map  # noqa: E402
import check_licenses  # noqa: E402
import check_metadata  # noqa: E402
import make_sbom  # noqa: E402
import package_smoke  # noqa: E402
import repro_build  # noqa: E402


class TestClaimMap(unittest.TestCase):
    def _write_map(self, root: Path, rows: list[tuple[str, ...]]) -> Path:
        map_path = root / "map.tsv"
        header = "\t".join(check_claim_map.COLUMNS)
        body = "\n".join("\t".join(row) for row in rows)
        map_path.write_text(f"{header}\n{body}\n", encoding="utf-8")
        return map_path

    def test_repo_claim_map_passes(self) -> None:
        counts = check_claim_map.check_map()
        self.assertGreaterEqual(sum(counts.values()), 30)
        self.assertGreater(counts["mapped"], 0)
        self.assertGreater(counts["partial"], 0)
        self.assertGreaterEqual(counts["gap"], 1)
        proc = subprocess.run(
            [sys.executable, str(SCRIPTS / "check_claim_map.py")],
            cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("claim map OK", proc.stdout)

    def test_minimal_valid_map_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# readme\n", encoding="utf-8")
            (root / "thing.py").write_text("x = 1\n", encoding="utf-8")
            map_path = self._write_map(root, [
                ("T1", "README.md", "A claim", "code:thing.py", "mapped", ""),
            ])
            counts = check_claim_map.check_map(map_path, root)
            self.assertEqual(counts, {"mapped": 1, "partial": 0, "gap": 0})

    def test_missing_evidence_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# readme\n", encoding="utf-8")
            map_path = self._write_map(root, [
                ("T1", "README.md", "A claim", "test:tests/missing.py", "mapped", ""),
            ])
            with self.assertRaises(check_claim_map.MapError):
                check_claim_map.check_map(map_path, root)

    def test_gap_cannot_carry_evidence_and_needs_note(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# readme\n", encoding="utf-8")
            map_path = self._write_map(root, [
                ("G1", "README.md", "Gap claim", "code:README.md", "gap", "reason"),
            ])
            with self.assertRaises(check_claim_map.MapError):
                check_claim_map.check_map(map_path, root)
            map_path = self._write_map(root, [
                ("G2", "README.md", "Gap claim", "", "gap", ""),
            ])
            with self.assertRaises(check_claim_map.MapError):
                check_claim_map.check_map(map_path, root)

    def test_source_file_must_exist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# readme\n", encoding="utf-8")
            map_path = self._write_map(root, [
                ("S1", "MISSING.md", "A claim", "code:README.md", "mapped", ""),
            ])
            with self.assertRaises(check_claim_map.MapError):
                check_claim_map.check_map(map_path, root)

    def test_readme_mcp_tool_count_matches_code(self) -> None:
        from inbox.mcp import TOOLS

        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        match = re.search(r"\*\*(\d+)-tool MCP", readme)
        self.assertIsNotNone(match, "README must state the MCP tool count")
        self.assertEqual(int(match.group(1)), len(TOOLS))


class TestLicenseGate(unittest.TestCase):
    def test_repo_license_scan_is_clean(self) -> None:
        summary = check_licenses.check()
        self.assertEqual(summary["runtime_dependencies"], 0)
        self.assertEqual(summary["copyleft_runtime"], 0)
        self.assertEqual(
            set(summary["optional_extras"]),  # type: ignore[arg-type]
            {"cryptography", "PGPy", "iroh", "pyserial"},
        )
        proc = subprocess.run(
            [sys.executable, str(SCRIPTS / "check_licenses.py")],
            cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("0 runtime deps", proc.stdout)

    def test_runtime_dependency_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
            pyproject = pyproject.replace(
                "dependencies = []", 'dependencies = ["requests>=2.0"]', 1
            )
            (root / "pyproject.toml").write_text(pyproject, encoding="utf-8")
            for name in ("LICENSE-MIT", "LICENSE-APACHE"):
                shutil.copyfile(REPO_ROOT / name, root / name)
            with self.assertRaises(check_licenses.LicenseError):
                check_licenses.check(root)

    def test_copyleft_marker_detection(self) -> None:
        self.assertTrue(check_licenses._is_copyleft("GPL-3.0-only"))
        self.assertTrue(check_licenses._is_copyleft("AGPL-3.0"))
        self.assertTrue(check_licenses._is_copyleft("LGPL-2.1"))
        self.assertFalse(check_licenses._is_copyleft("MIT"))
        self.assertFalse(check_licenses._is_copyleft("BSD-3-Clause"))


class TestMetadataAndSBOM(unittest.TestCase):
    def test_metadata_check_passes(self) -> None:
        summary = check_metadata.check_project()
        self.assertEqual(summary["name"], "postboxd")
        import tomllib
        expected_version = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
        self.assertEqual(summary["version"], expected_version)
        proc = subprocess.run(
            [sys.executable, str(SCRIPTS / "check_metadata.py")],
            cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("metadata OK", proc.stdout)

    def test_sbom_is_deterministic_and_valid(self) -> None:
        doc = make_sbom.build_sbom(epoch=None)
        self.assertEqual(doc["bomFormat"], "CycloneDX")
        self.assertEqual(doc["specVersion"], "1.5")
        self.assertTrue(doc["serialNumber"].startswith("urn:uuid:"))
        component = doc["metadata"]["component"]
        self.assertEqual(component["name"], "postboxd")
        import tomllib
        expected_version = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
        self.assertEqual(component["version"], expected_version)
        self.assertIn("purl", component)
        self.assertTrue(doc["components"] == [], "runtime deps must stay empty")
        self.assertNotIn("timestamp", doc["metadata"])
        self.assertEqual(make_sbom.render(doc), make_sbom.render(make_sbom.build_sbom(epoch=None)))

        dated = make_sbom.build_sbom(epoch=315532800)
        self.assertEqual(dated["metadata"]["timestamp"], "1980-01-01T00:00:00Z")
        self.assertEqual(dated["serialNumber"], doc["serialNumber"])

    def test_committed_sbom_matches_current_tree(self) -> None:
        committed = REPO_ROOT / "docs" / "sbom.cdx.json"
        self.assertTrue(committed.is_file(), "committed CycloneDX SBOM missing")
        expected = make_sbom.render(make_sbom.build_sbom(epoch=315532800))
        self.assertEqual(committed.read_text(encoding="utf-8"), expected)
        parsed = json.loads(committed.read_text(encoding="utf-8"))
        self.assertEqual(parsed["bomFormat"], "CycloneDX")
        self.assertEqual(parsed["components"], [])

    def test_sbom_cli_writes_deterministic_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "sbom.cdx.json"
            cmd = [sys.executable, str(SCRIPTS / "make_sbom.py"), "--output", str(out)]
            for _ in range(2):
                proc = subprocess.run(
                    cmd, cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=60,
                    env={**os.environ, "SOURCE_DATE_EPOCH": "315532800"},
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
            first = out.read_bytes()
            proc = subprocess.run(
                cmd, cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=60,
                env={**os.environ, "SOURCE_DATE_EPOCH": "315532800"},
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(first, out.read_bytes())
            parsed = json.loads(first.decode("utf-8"))
            self.assertEqual(parsed["specVersion"], "1.5")


class TestReproducibleBuild(unittest.TestCase):
    def test_wheel_reproducible_and_sdist_normalized(self) -> None:
        report = repro_build.run()
        self.assertTrue(report["wheel"]["reproducible"], report)
        self.assertEqual(len(report["wheel"]["sha256"]), 2)
        self.assertEqual(len(set(report["wheel"]["sha256"])), 1)
        if report["sdist"]["sha256"]:
            self.assertTrue(report["sdist"]["normalized_reproducible"], report)
            self.assertEqual(len(set(report["sdist"]["normalized_sha256"])), 1)


class TestPackageSmoke(unittest.TestCase):
    def test_wheel_metadata_and_offline_install_smoke(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mimp-wheel-test-") as tmp:
            wheel = repro_build.build_wheel(REPO_ROOT, Path(tmp), repro_build.DEFAULT_EPOCH)
            meta = check_metadata.check_wheel(wheel)
            self.assertEqual(meta["name"], "postboxd")
            self.assertEqual(meta["version"], check_metadata._source_version(REPO_ROOT))
            result = package_smoke.smoke(wheel)
            self.assertEqual(result["installed_version"], check_metadata._source_version(REPO_ROOT))
            self.assertTrue(result["postbox_help"])
            self.assertTrue(result["inbox_help"])


class TestAuditDocsAndCI(unittest.TestCase):
    def test_required_audit_docs_exist(self) -> None:
        for rel in (
            "SECURITY.md",
            "docs/31-THREAT-MODEL.md",
            "docs/32-AUDIT-RFP.md",
            "docs/33-SELF-AUDIT-FIX-LOG.md",
            "docs/34-REPRODUCIBLE-BUILDS.md",
            "docs/sbom.cdx.json",
            "docs/claim-evidence-map.tsv",
            "docs/27-AUDIT-PREP.md",
        ):
            self.assertTrue((REPO_ROOT / rel).is_file(), rel)

    def test_threat_model_covers_required_surfaces(self) -> None:
        text = (REPO_ROOT / "docs/31-THREAT-MODEL.md").read_text(encoding="utf-8")
        for marker in (
            "TM-K-", "TM-R-", "TM-S-", "TM-N-", "TM-E-", "TM-P-", "TM-B-",
            "Accepted",
        ):
            self.assertIn(marker, text)
        for surface in ("Keys", "Relay", "Storage", "Network services",
                        "Enclaves", "Payments"):
            self.assertIn(surface, text)

    def test_rfp_has_empty_quote_placeholders(self) -> None:
        text = (REPO_ROOT / "docs/32-AUDIT-RFP.md").read_text(encoding="utf-8")
        self.assertIn("no audit has been performed", text)
        self.assertIn("No quote has been requested or received", text)
        for index in ("1", "2", "3"):
            self.assertIn(f"| {index} | _[vendor]_ |", text)
        # No accidental fabricated amounts in the quote log table.
        quote_rows = [line for line in text.splitlines() if "_[vendor]_" in line]
        self.assertEqual(len(quote_rows), 3)
        for line in quote_rows:
            self.assertIn("_[amount]_", line)

    def test_ci_workflow_has_matrix_and_audit_gates(self) -> None:
        text = (REPO_ROOT / ".github/workflows/tests.yml").read_text(encoding="utf-8")
        for token in (
            '"3.11"', '"3.12"', '"3.13"', "windows-latest",
            "scripts/check_claim_map.py",
            "scripts/check_licenses.py",
            "scripts/check_metadata.py",
            "scripts/make_sbom.py",
            "scripts/repro_build.py",
            "scripts/package_smoke.py",
        ):
            self.assertIn(token, text)


if __name__ == "__main__":
    unittest.main()
