"""Hardware key backend interface and capability probes.

Each backend answers one question honestly: *can this host use me, and if
not, why?*  Probes never import a hardware SDK at module load, never raise
for a missing device, and never claim hardware backing that they did not
find.  ``probe_matrix`` renders the platform x backend status matrix that
``postbox status`` prints.

Only the Windows CNG path performs real key operations today.  Linux TPM
2.0 is optional and needs an injected signer; macOS Secure Enclave and
Android StrongBox are probe-only.  The software fallback is always
available but is explicitly *not* hardware-backed.
"""

from __future__ import annotations

import os
import platform as _platform
import shutil
import subprocess
import sys
from dataclasses import dataclass
from typing import Iterable, Sequence

AVAILABLE = "available"
UNAVAILABLE = "unavailable"
NOT_APPLICABLE = "not_applicable"


class BackendUnavailable(RuntimeError):
    """Raised when a hardware backend cannot perform an operation on this host."""


@dataclass(frozen=True)
class ProbeResult:
    """One backend's honest answer about this host."""

    backend: str
    target_platform: str
    available: bool
    hardware_backed: bool
    reason: str


class HardwareKeyBackend:
    """Minimal interface: probe now, sign only when a backend is usable."""

    name = "abstract"
    target_platform = "any"
    probe_only = False

    def probe(self) -> ProbeResult:  # pragma: no cover - interface
        raise NotImplementedError

    def sign_sha256_digest(self, digest: bytes) -> str:
        raise BackendUnavailable(f"{self.name}: signing is not implemented in this build")


def host_platform() -> str:
    """Normalised host platform label: ``linux``, ``android``, ``darwin``, ``win32``."""
    if sys.platform == "win32":
        return "win32"
    if sys.platform == "darwin":
        return "darwin"
    if sys.platform.startswith("linux"):
        if (
            os.environ.get("ANDROID_ROOT")
            or os.environ.get("ANDROID_DATA")
            or os.path.exists("/system/build.prop")
            or "android" in _platform.platform().lower()
        ):
            return "android"
        return "linux"
    return sys.platform


class SoftwareP256Backend(HardwareKeyBackend):
    """Pure-Python P-256 signer used when no hardware backend is usable."""

    name = "SoftwareP256"
    target_platform = "any"

    def __init__(self) -> None:
        import secrets

        from .crypto_hal import p256_derive_pubkey

        self._priv_hex = secrets.token_hex(32)
        self.pub_hex = p256_derive_pubkey(self._priv_hex)

    def probe(self) -> ProbeResult:
        return ProbeResult(
            backend=self.name,
            target_platform=self.target_platform,
            available=True,
            hardware_backed=False,
            reason="software fallback: always available, NOT hardware-backed",
        )

    def sign_sha256_digest(self, digest: bytes) -> str:
        from .crypto_hal import p256_ecdsa_sign

        if len(digest) != 32:
            raise ValueError("expected a 32-byte SHA-256 digest")
        return p256_ecdsa_sign(self._priv_hex, digest.hex())


class WindowsCngBackend(HardwareKeyBackend):
    """Windows CNG (``bcrypt.dll``) P-256 signer; live only on win32."""

    name = "WindowsCNG"
    target_platform = "win32"

    def probe(self) -> ProbeResult:
        host = host_platform()
        if host != "win32":
            return ProbeResult(
                self.name, self.target_platform, False, True,
                f"not available: Windows CNG is only on Windows (host is {host})",
            )
        try:
            from .win_tpm_enclave import detect_native_hardware_enclave

            info = detect_native_hardware_enclave()
        except Exception as exc:  # pragma: no cover - Windows-only path
            return ProbeResult(
                self.name, self.target_platform, False, True,
                f"Windows CNG probe failed: {exc}",
            )
        if info.get("hardware_backed"):
            return ProbeResult(
                self.name, self.target_platform, True, True,
                "Windows CNG P-256 signer available via bcrypt.dll",
            )
        return ProbeResult(
            self.name, self.target_platform, False, False,
            f"Windows CNG unavailable: {info.get('driver', 'unknown reason')}",
        )

    def sign_sha256_digest(self, digest: bytes) -> str:
        if not self.probe().available:
            raise BackendUnavailable(f"{self.name}: {self.probe().reason}")
        from .win_tpm_enclave import get_platform_p256_signer

        signer = get_platform_p256_signer()
        try:
            return signer.sign_sha256_digest(digest)
        finally:
            signer.close()


class MacSecureEnclaveBackend(HardwareKeyBackend):
    """Probe-only macOS Secure Enclave backend."""

    name = "AppleSecureEnclave"
    target_platform = "darwin"
    probe_only = True

    def probe(self) -> ProbeResult:
        host = host_platform()
        if host != "darwin":
            return ProbeResult(
                self.name, self.target_platform, False, True,
                f"not available: Secure Enclave is only on macOS (host is {host}); probe only",
            )
        if not os.path.exists("/System/Library/Frameworks/Security.framework"):
            return ProbeResult(
                self.name, self.target_platform, False, True,
                "Security.framework not found; Secure Enclave unavailable",
            )
        return ProbeResult(
            self.name, self.target_platform, True, True,
            "Security.framework present; Secure Enclave probe only "
            "(key operations require a signed app and are not enabled in this build)",
        )


class AndroidStrongBoxBackend(HardwareKeyBackend):
    """Probe-only Android StrongBox backend."""

    name = "AndroidStrongBox"
    target_platform = "android"
    probe_only = True

    def probe(self) -> ProbeResult:
        host = host_platform()
        if host != "android":
            return ProbeResult(
                self.name, self.target_platform, False, True,
                f"not available: StrongBox is only on Android (host is {host}); probe only",
            )
        pm = shutil.which("pm") or ("/system/bin/pm" if os.path.exists("/system/bin/pm") else None)
        if pm is None:
            return ProbeResult(
                self.name, self.target_platform, False, True,
                "Android host detected but package manager (pm) not found; cannot check StrongBox feature",
            )
        try:
            proc = subprocess.run(
                [pm, "list", "features"], capture_output=True, text=True, timeout=5, check=False
            )
        except Exception as exc:
            return ProbeResult(
                self.name, self.target_platform, False, True,
                f"StrongBox feature probe failed: {exc}",
            )
        features = proc.stdout or ""
        if "android.hardware.strongbox_keystore" in features:
            return ProbeResult(
                self.name, self.target_platform, True, True,
                "StrongBox keystore feature declared; probe only (no key operations in this build)",
            )
        return ProbeResult(
            self.name, self.target_platform, False, True,
            "StrongBox keystore feature not declared by this device "
            "(a TEE-backed Keystore may still exist)",
        )


def default_backends() -> list[HardwareKeyBackend]:
    from .enclave_linux_tpm import LinuxTpm2Backend

    return [
        LinuxTpm2Backend(),
        MacSecureEnclaveBackend(),
        AndroidStrongBoxBackend(),
        WindowsCngBackend(),
        SoftwareP256Backend(),
    ]


def probe_matrix(
    backends: Iterable[HardwareKeyBackend] | None = None,
    host: str | None = None,
) -> list[dict[str, object]]:
    """Render the platform x backend matrix for ``host`` (default: this host)."""
    host_name = host or host_platform()
    rows: list[dict[str, object]] = []
    for backend in backends if backends is not None else default_backends():
        result = backend.probe()
        if result.target_platform not in ("any", host_name):
            status = NOT_APPLICABLE
            available = False
            reason = f"not applicable: host is {host_name}; backend targets {result.target_platform}"
        else:
            status = AVAILABLE if result.available else UNAVAILABLE
            available = bool(result.available)
            reason = result.reason
        rows.append(
            {
                "platform": result.target_platform,
                "backend": result.backend,
                "status": status,
                "available": available,
                "hardware_backed": bool(result.hardware_backed),
                "reason": reason,
            }
        )
    return rows


def format_matrix_text(rows: Sequence[dict[str, object]]) -> str:
    """Compact human-readable table for ``postbox status --format text``."""
    header = f"{'platform':<10} {'backend':<20} {'status':<15} {'hw':<5} reason"
    lines = [header, "-" * len(header)]
    for row in rows:
        lines.append(
            f"{str(row['platform']):<10} {str(row['backend']):<20} "
            f"{str(row['status']):<15} {str(row['hardware_backed']):<5} {row['reason']}"
        )
    return "\n".join(lines)
