"""Capability-probe matrix tests using fake probes plus honest real-host checks."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

from postboxd.enclave import (
    AVAILABLE,
    NOT_APPLICABLE,
    UNAVAILABLE,
    AndroidStrongBoxBackend,
    BackendUnavailable,
    MacSecureEnclaveBackend,
    ProbeResult,
    SoftwareP256Backend,
    WindowsCngBackend,
    format_matrix_text,
    host_platform,
    probe_matrix,
)
from postboxd.enclave_linux_tpm import LinuxTpm2Backend

REPO_ROOT = Path(__file__).resolve().parent.parent


class FakeBackend:
    def __init__(self, result: ProbeResult) -> None:
        self.result = result

    def probe(self) -> ProbeResult:
        return self.result


def _fake(backend: str, target: str, available: bool, hw: bool, reason: str) -> FakeBackend:
    return FakeBackend(ProbeResult(backend, target, available, hw, reason))


class TestProbeMatrix(unittest.TestCase):
    def test_platform_applicability_and_reasons(self) -> None:
        rows = probe_matrix(
            [
                _fake("LinuxThing", "linux", True, True, "device found"),
                _fake("MacThing", "darwin", True, True, "framework found"),
                _fake("SoftThing", "any", True, False, "software"),
            ],
            host="linux",
        )
        self.assertEqual([row["status"] for row in rows], [AVAILABLE, NOT_APPLICABLE, AVAILABLE])
        self.assertTrue(rows[0]["available"])
        self.assertFalse(rows[1]["available"])
        self.assertIn("host is linux", str(rows[1]["reason"]))
        self.assertIn("targets darwin", str(rows[1]["reason"]))
        self.assertFalse(rows[2]["hardware_backed"])

    def test_host_flip_changes_applicability(self) -> None:
        rows = probe_matrix(
            [
                _fake("LinuxThing", "linux", True, True, "device found"),
                _fake("MacThing", "darwin", True, True, "framework found"),
            ],
            host="darwin",
        )
        self.assertEqual(rows[0]["status"], NOT_APPLICABLE)
        self.assertEqual(rows[1]["status"], AVAILABLE)

    def test_unavailable_reason_preserved(self) -> None:
        rows = probe_matrix(
            [_fake("LinuxThing", "linux", False, True, "no TPM device")], host="linux"
        )
        self.assertEqual(rows[0]["status"], UNAVAILABLE)
        self.assertEqual(rows[0]["reason"], "no TPM device")

    def test_row_shape(self) -> None:
        rows = probe_matrix([_fake("AnyThing", "any", True, False, "ok")], host="linux")
        self.assertEqual(
            set(rows[0]),
            {"platform", "backend", "status", "available", "hardware_backed", "reason"},
        )

    def test_text_renderer_contains_every_row(self) -> None:
        rows = probe_matrix(
            [
                _fake("LinuxThing", "linux", False, True, "no device"),
                _fake("SoftThing", "any", True, False, "software"),
            ],
            host="linux",
        )
        text = format_matrix_text(rows)
        self.assertIn("LinuxThing", text)
        self.assertIn("SoftThing", text)
        self.assertIn("platform", text)

    def test_real_matrix_is_honest_on_this_host(self) -> None:
        host = host_platform()
        rows = probe_matrix()
        by_backend = {str(row["backend"]): row for row in rows}
        software = by_backend["SoftwareP256"]
        self.assertEqual(software["status"], AVAILABLE)
        self.assertFalse(software["hardware_backed"])
        for row in rows:
            self.assertTrue(str(row["reason"]))
            if row["platform"] not in ("any", host):
                self.assertEqual(row["status"], NOT_APPLICABLE)


class TestLinuxTpm2Probe(unittest.TestCase):
    def _probe(self, *, exists=None, tss=None, tools=None, handle=None):
        env = {k: v for k, v in os.environ.items() if k != "MIMP_TPM2_KEY_HANDLE"}
        if handle is not None:
            env["MIMP_TPM2_KEY_HANDLE"] = handle
        with mock.patch("postboxd.enclave_linux_tpm.host_platform", return_value="linux"):
            with mock.patch(
                "postboxd.enclave_linux_tpm.os.path.exists",
                side_effect=exists or (lambda path: False),
            ):
                with mock.patch("postboxd.enclave_linux_tpm._optional_tss", return_value=tss):
                    with mock.patch("postboxd.enclave_linux_tpm.shutil.which", return_value=tools):
                        with mock.patch.dict(os.environ, env, clear=True):
                            return LinuxTpm2Backend().probe()

    def test_skips_cleanly_without_tpm(self) -> None:
        result = self._probe()
        self.assertFalse(result.available)
        self.assertIn("no TPM 2.0 device", result.reason)

    def test_device_without_client_reports_missing_optional_extra(self) -> None:
        result = self._probe(exists=lambda path: path == "/dev/tpmrm0")
        self.assertFalse(result.available)
        self.assertIn("no TPM2 client", result.reason)

    def test_device_with_client_but_no_handle_reports_env_var(self) -> None:
        result = self._probe(
            exists=lambda path: path == "/dev/tpmrm0", tss="tpm2-pytss", tools="/usr/bin/tpm2_sign"
        )
        self.assertFalse(result.available)
        self.assertIn("MIMP_TPM2_KEY_HANDLE", result.reason)

    def test_ready_when_device_client_and_handle_present(self) -> None:
        result = self._probe(
            exists=lambda path: path == "/dev/tpmrm0",
            tss="tpm2-pytss",
            tools="/usr/bin/tpm2_sign",
            handle="0x81000001",
        )
        self.assertTrue(result.available)
        self.assertIn("/dev/tpmrm0", result.reason)

    def test_off_platform_is_honest(self) -> None:
        with mock.patch("postboxd.enclave_linux_tpm.host_platform", return_value="darwin"):
            result = LinuxTpm2Backend().probe()
        self.assertFalse(result.available)
        self.assertIn("host is darwin", result.reason)

    def test_injected_signer_is_used(self) -> None:
        backend = LinuxTpm2Backend(signer=lambda digest: "ab" * 64)
        self.assertEqual(backend.sign_sha256_digest(b"\x01" * 32), "ab" * 64)

    def test_injected_signer_output_is_validated(self) -> None:
        backend = LinuxTpm2Backend(signer=lambda digest: "too-short")
        with self.assertRaises(BackendUnavailable) as ctx:
            backend.sign_sha256_digest(b"\x01" * 32)
        self.assertIn("128 hex chars", str(ctx.exception))

    def test_no_signer_raises_with_probe_reason(self) -> None:
        with mock.patch("postboxd.enclave_linux_tpm.host_platform", return_value="linux"):
            with mock.patch("postboxd.enclave_linux_tpm.os.path.exists", return_value=False):
                with self.assertRaises(BackendUnavailable) as ctx:
                    LinuxTpm2Backend().sign_sha256_digest(b"\x01" * 32)
        self.assertIn("no TPM 2.0 device", str(ctx.exception))


class TestOtherBackends(unittest.TestCase):
    def test_secure_enclave_off_platform(self) -> None:
        with mock.patch("postboxd.enclave.host_platform", return_value="linux"):
            result = MacSecureEnclaveBackend().probe()
        self.assertFalse(result.available)
        self.assertIn("only on macOS", result.reason)

    def test_secure_enclave_probe_on_macos_is_probe_only(self) -> None:
        with mock.patch("postboxd.enclave.host_platform", return_value="darwin"):
            with mock.patch("postboxd.enclave.os.path.exists", return_value=True):
                result = MacSecureEnclaveBackend().probe()
        self.assertTrue(result.available)
        self.assertIn("probe only", result.reason)
        with self.assertRaises(BackendUnavailable):
            MacSecureEnclaveBackend().sign_sha256_digest(b"\x01" * 32)

    def test_strongbox_off_platform(self) -> None:
        with mock.patch("postboxd.enclave.host_platform", return_value="linux"):
            result = AndroidStrongBoxBackend().probe()
        self.assertFalse(result.available)
        self.assertIn("only on Android", result.reason)

    def test_strongbox_feature_probe(self) -> None:
        proc = mock.Mock(stdout="android.hardware.strongbox_keystore\n", returncode=0)
        with mock.patch("postboxd.enclave.host_platform", return_value="android"):
            with mock.patch("postboxd.enclave.shutil.which", return_value="/system/bin/pm"):
                with mock.patch("postboxd.enclave.subprocess.run", return_value=proc):
                    result = AndroidStrongBoxBackend().probe()
        self.assertTrue(result.available)
        self.assertIn("probe only", result.reason)

    def test_strongbox_probe_without_pm(self) -> None:
        with mock.patch("postboxd.enclave.host_platform", return_value="android"):
            with mock.patch("postboxd.enclave.shutil.which", return_value=None):
                with mock.patch("postboxd.enclave.os.path.exists", return_value=False):
                    result = AndroidStrongBoxBackend().probe()
        self.assertFalse(result.available)
        self.assertIn("package manager", result.reason)

    def test_windows_cng_off_platform(self) -> None:
        with mock.patch("postboxd.enclave.host_platform", return_value="linux"):
            result = WindowsCngBackend().probe()
        self.assertFalse(result.available)
        self.assertIn("only on Windows", result.reason)

    def test_software_backend_never_claims_hardware(self) -> None:
        from postboxd.crypto_hal import p256_ecdsa_verify

        backend = SoftwareP256Backend()
        result = backend.probe()
        self.assertTrue(result.available)
        self.assertFalse(result.hardware_backed)
        digest = b"\x02" * 32
        signature = backend.sign_sha256_digest(digest)
        self.assertEqual(len(signature), 128)
        self.assertTrue(p256_ecdsa_verify(backend.pub_hex, digest.hex(), signature))


class TestCliStatus(unittest.TestCase):
    def test_status_report_surfaces_demo_ca(self) -> None:
        from postboxd.cli import build_status_report

        rows = [_fake("SoftThing", "any", True, False, "software")]
        with mock.patch.dict(os.environ, {}, clear=True):
            report = build_status_report(backends=rows, host="linux")
        self.assertEqual(report["host_platform"], "linux")
        self.assertTrue(report["factory_ca"]["is_demo"])
        self.assertFalse(report["factory_ca"]["usable"])
        self.assertEqual(report["enclave_backends"][0]["backend"], "SoftThing")

    def test_dev_flag_makes_demo_ca_usable_in_report(self) -> None:
        from postboxd.cli import build_status_report

        with mock.patch.dict(os.environ, {}, clear=True):
            report = build_status_report(dev=True, backends=[], host="linux")
        self.assertTrue(report["factory_ca"]["dev_opt_in"])
        self.assertTrue(report["factory_ca"]["usable"])

    def test_status_command_prints_json_matrix(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "postboxd.cli", "status", "--json"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertIn("factory_ca", data)
        self.assertIn("enclave_backends", data)
        self.assertTrue(data["enclave_backends"])

    def test_status_command_text_format(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "postboxd.cli", "status", "--format", "text"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("factory CA:", proc.stdout)
        self.assertIn("SoftwareP256", proc.stdout)


if __name__ == "__main__":
    unittest.main()
