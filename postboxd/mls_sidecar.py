"""Client for the OpenMLS sidecar (``rust/mls-sidecar``).

Why a subprocess and not a binding
----------------------------------
``docs/13-LANDSCAPE-AUDIT.md`` adopts OpenMLS as the MLS engine of record but
keeps it outside this daemon: MLS is reached through a separate Rust process
speaking JSON lines over stdio, never by linking Rust into the stdlib-only
Python core. This module is that process boundary.

Protocol
--------
One JSON object per line in, one JSON object per line out. Requests carry an
``op`` (``new``, ``keypackage``, ``group_create``, ``welcome``, ``join``,
``encrypt``, ``decrypt``); responses are ``{"ok": true, ...}`` or
``{"ok": false, "error": "..."}``. Binary values travel base64-encoded.

Binary discovery
----------------
``MLS_SIDECAR_BIN`` if set, otherwise ``rust/mls-sidecar/target/release/
mls-sidecar`` (``.exe`` on Windows) relative to the repository root. When no
binary exists, :class:`MlsSidecarUnavailable` says how to build one. A path
ending in ``.py`` is run with the current interpreter - that is how the test
suite drives a fake sidecar.

Failure handling
----------------
Each call has a timeout. A crashed process is restarted once and the call is
retried; a timed-out or protocol-violating process is killed. The sidecar is
stateless across restarts by design, so callers must treat a retried call as a
fresh request.
"""

from __future__ import annotations

import base64
import json
import os
import queue
import subprocess
import sys
import threading
from collections import deque
from pathlib import Path
from typing import Any

DEFAULT_TIMEOUT_SECONDS = 30.0

_RELEASE_BINARY = (
    Path("rust") / "mls-sidecar" / "target" / "release"
    / ("mls-sidecar.exe" if os.name == "nt" else "mls-sidecar")
)


class MlsSidecarUnavailable(RuntimeError):
    """The sidecar binary is missing or cannot be located."""


class MlsSidecarError(RuntimeError):
    """The sidecar failed, crashed twice, or broke the JSON-lines protocol."""


class MlsSidecarTimeout(MlsSidecarError):
    """The sidecar did not answer one call within the configured timeout."""


def default_binary_path() -> Path:
    """Return the in-repo release binary path for this platform."""
    return Path(__file__).resolve().parent.parent / _RELEASE_BINARY


def find_sidecar_binary() -> Path | None:
    """Return the configured sidecar path if it exists, else ``None``.

    ``MLS_SIDECAR_BIN`` wins over the in-repo release build.
    """
    env = os.environ.get("MLS_SIDECAR_BIN")
    candidate = Path(env) if env else default_binary_path()
    return candidate if candidate.exists() else None


def _pump_stdout(stream: Any, sink: "queue.Queue[str | None]") -> None:
    try:
        for line in stream:
            sink.put(line)
    except (OSError, ValueError):
        pass
    finally:
        sink.put(None)  # EOF sentinel


def _pump_stderr(stream: Any, tail: "deque[str]") -> None:
    try:
        for line in stream:
            tail.append(line.rstrip("\r\n"))
    except (OSError, ValueError):
        pass


class MlsSidecarClient:
    """One sidecar process, driven with JSON lines.

    Use as a context manager or call :meth:`close` when done. The process is
    spawned lazily on the first :meth:`call`.
    """

    def __init__(
        self,
        binary: str | os.PathLike[str] | None = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        if binary is not None:
            path = Path(binary)
        else:
            found = find_sidecar_binary()
            if found is None:
                env = os.environ.get("MLS_SIDECAR_BIN")
                where = Path(env) if env else default_binary_path()
                raise MlsSidecarUnavailable(
                    f"MLS sidecar binary not found at {where}. Build it with "
                    "`cargo build --release` in rust/mls-sidecar (see its README) "
                    "or point MLS_SIDECAR_BIN at an existing mls-sidecar binary."
                )
            path = found
        if not path.exists():
            raise MlsSidecarUnavailable(f"MLS sidecar binary does not exist: {path}")
        self._binary = path
        self._timeout = float(timeout)
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[str] | None = None
        self._queue: "queue.Queue[str | None] | None" = None
        self._stderr_tail: "deque[str]" = deque(maxlen=20)
        self._closed = False

    # -- process management ------------------------------------------------

    @property
    def binary(self) -> Path:
        return self._binary

    def _command(self) -> list[str]:
        if self._binary.suffix.lower() == ".py":
            # Test fakes are plain Python scripts, not executables.
            return [sys.executable, str(self._binary)]
        return [str(self._binary)]

    def _spawn(self) -> None:
        proc = subprocess.Popen(
            self._command(),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        self._proc = proc
        self._queue = queue.Queue()
        self._stderr_tail.clear()
        threading.Thread(
            target=_pump_stdout,
            args=(proc.stdout, self._queue),
            name="mls-sidecar-stdout",
            daemon=True,
        ).start()
        threading.Thread(
            target=_pump_stderr,
            args=(proc.stderr, self._stderr_tail),
            name="mls-sidecar-stderr",
            daemon=True,
        ).start()

    def _kill(self) -> int | None:
        proc, self._proc = self._proc, None
        if proc is None:
            return None
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
        try:
            code: int | None = proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            code = None
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            try:
                if stream is not None:
                    stream.close()
            except OSError:
                pass
        return code

    def _ensure_running(self) -> None:
        if self._proc is None or self._proc.poll() is not None:
            self._kill()
            self._spawn()

    def _with_stderr(self, message: str) -> str:
        stderr = " | ".join(self._stderr_tail)
        return f"{message} (stderr: {stderr})" if stderr else message

    # -- calls -------------------------------------------------------------

    def call(self, op: str, **fields: Any) -> dict[str, Any]:
        """Send one request and return its ``ok: true`` response object.

        Raises :class:`MlsSidecarTimeout` when no line arrives in time,
        :class:`MlsSidecarError` for ``ok: false`` responses, malformed
        responses or a process that crashes twice. A single crash is retried
        after a restart.
        """
        request = json.dumps({"op": op, **fields}, separators=(",", ":"))
        with self._lock:
            if self._closed:
                raise MlsSidecarError("client is closed")
            for attempt in range(2):  # one restart-and-retry after a crash
                self._ensure_running()
                proc = self._proc
                assert proc is not None and proc.stdin is not None
                assert self._queue is not None
                try:
                    proc.stdin.write(request + "\n")
                    proc.stdin.flush()
                except (BrokenPipeError, OSError):
                    self._kill()
                    if attempt:
                        raise MlsSidecarError(
                            self._with_stderr(f"sidecar died before accepting op {op!r}")
                        )
                    continue
                try:
                    line = self._queue.get(timeout=self._timeout)
                except queue.Empty:
                    self._kill()
                    raise MlsSidecarTimeout(
                        f"no response from MLS sidecar within {self._timeout:g}s "
                        f"for op {op!r}"
                    )
                if line is None:
                    code = self._kill()
                    if attempt:
                        raise MlsSidecarError(
                            self._with_stderr(
                                f"MLS sidecar exited (code {code}) while handling op {op!r}"
                            )
                        )
                    continue
                return self._parse_response(op, line)
        raise MlsSidecarError("unreachable")  # pragma: no cover

    def _parse_response(self, op: str, line: str) -> dict[str, Any]:
        try:
            response = json.loads(line)
        except json.JSONDecodeError as exc:
            self._kill()  # resynchronise: the stream is no longer trustworthy
            raise MlsSidecarError(
                f"malformed JSON from MLS sidecar for op {op!r}: {line!r}"
            ) from exc
        if not isinstance(response, dict) or "ok" not in response:
            self._kill()
            raise MlsSidecarError(
                f"MLS sidecar response for op {op!r} is not an object with 'ok': {line!r}"
            )
        if response.get("ok") is not True:
            raise MlsSidecarError(
                f"MLS sidecar op {op!r} failed: {response.get('error') or 'unknown error'}"
            )
        return response

    # -- convenience wrappers ---------------------------------------------

    def new(self, name: str) -> dict[str, Any]:
        return self.call("new", name=name)

    def keypackage(self) -> dict[str, Any]:
        return self.call("keypackage")

    def group_create(self, members: list[str]) -> dict[str, Any]:
        return self.call("group_create", members=list(members))

    def welcome(self, group_id: str) -> dict[str, Any]:
        return self.call("welcome", group_id=group_id)

    def join(self, welcome_b64: str) -> dict[str, Any]:
        return self.call("join", welcome_b64=welcome_b64)

    def encrypt(self, group_id: str, plaintext: bytes) -> str:
        response = self.call(
            "encrypt",
            group_id=group_id,
            plaintext_b64=base64.b64encode(plaintext).decode("ascii"),
        )
        return response["ciphertext_b64"]

    def decrypt(self, group_id: str, ciphertext_b64: str) -> bytes:
        response = self.call(
            "decrypt", group_id=group_id, ciphertext_b64=ciphertext_b64
        )
        if "plaintext_b64" not in response:
            raise MlsSidecarError(
                f"sidecar returned no plaintext (kind {response.get('kind')!r})"
            )
        return base64.b64decode(response["plaintext_b64"])

    # -- lifecycle ---------------------------------------------------------

    def close(self) -> None:
        with self._lock:
            self._closed = True
            self._kill()

    def __enter__(self) -> "MlsSidecarClient":
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.close()


__all__ = [
    "DEFAULT_TIMEOUT_SECONDS",
    "MlsSidecarClient",
    "MlsSidecarError",
    "MlsSidecarTimeout",
    "MlsSidecarUnavailable",
    "default_binary_path",
    "find_sidecar_binary",
]
