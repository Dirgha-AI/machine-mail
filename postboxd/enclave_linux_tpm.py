"""Optional Linux TPM 2.0 hardware-key backend.

No hard dependency: the TPM client library (``tpm2-pytss``) is imported only
inside the probe, guarded by ``try/except``, and ``tpm2-tools`` is looked up
on PATH.  Key operations are injected rather than linked: pass a ``signer``
callable backed by your TPM stack, or this backend stays probe-only and
raises :class:`BackendUnavailable` with the probe's reason.

On a host without a TPM the probe skips cleanly instead of failing.
"""

from __future__ import annotations

import os
import shutil
from typing import Callable

from .enclave import BackendUnavailable, HardwareKeyBackend, ProbeResult, host_platform

TPM_DEVICE_CANDIDATES = ("/dev/tpmrm0", "/dev/tpm0")
TPM2_KEY_HANDLE_ENV = "MIMP_TPM2_KEY_HANDLE"


def _optional_tss() -> str | None:
    """Return the TPM client module name if the optional extra is installed."""
    try:
        import tpm2_pytss  # type: ignore  # noqa: F401  (optional extra only)
    except Exception:
        return None
    return "tpm2-pytss"


class LinuxTpm2Backend(HardwareKeyBackend):
    """TPM 2.0 probe plus injectable signing for Linux."""

    name = "TPM2.0"
    target_platform = "linux"

    def __init__(self, signer: Callable[[bytes], str] | None = None) -> None:
        self._signer = signer

    def probe(self) -> ProbeResult:
        host = host_platform()
        if host != "linux":
            return ProbeResult(
                self.name, self.target_platform, False, True,
                f"not available: TPM 2.0 backend targets Linux (host is {host})",
            )
        device = next((path for path in TPM_DEVICE_CANDIDATES if os.path.exists(path)), None)
        tss = _optional_tss()
        tools = shutil.which("tpm2_sign")
        handle = os.environ.get(TPM2_KEY_HANDLE_ENV, "").strip()
        if device is None:
            return ProbeResult(
                self.name, self.target_platform, False, True,
                "no TPM 2.0 device found (/dev/tpmrm0 or /dev/tpm0); skipping cleanly",
            )
        if tss is None and tools is None:
            return ProbeResult(
                self.name, self.target_platform, False, True,
                f"TPM device {device} found but no TPM2 client is installed "
                "(optional tpm2-pytss extra or tpm2-tools); skipping cleanly",
            )
        if not handle:
            return ProbeResult(
                self.name, self.target_platform, False, True,
                f"TPM device {device} found; set {TPM2_KEY_HANDLE_ENV} to a provisioned persistent key handle",
            )
        return ProbeResult(
            self.name, self.target_platform, True, True,
            f"TPM 2.0 ready via {device} (persistent handle {handle})",
        )

    def sign_sha256_digest(self, digest: bytes) -> str:
        if len(digest) != 32:
            raise ValueError("expected a 32-byte SHA-256 digest")
        if self._signer is None:
            result = self.probe()
            if not result.available:
                raise BackendUnavailable(f"TPM2.0 backend unavailable: {result.reason}")
            raise BackendUnavailable(
                "TPM2.0 key operations are not linked in this build; inject a signer "
                "(hardware backends are optional)"
            )
        signature = self._signer(digest)
        if not isinstance(signature, str) or len(signature) != 128:
            raise BackendUnavailable(
                "injected TPM2.0 signer must return a 64-byte (r||s) signature as 128 hex chars"
            )
        return signature
