#!/usr/bin/env python3
"""Lightweight budget harness for Machine Mail (ROADMAP E0-04).

Measures the budgets that keep the project able to claim "light enough to run
on any spare machine" (ROADMAP section 2) and fails when one regresses:

    python scripts/check_budgets.py              # measure; core gates fail, perf warns
    python scripts/check_budgets.py --strict     # perf budgets fail too (release gate)
    python scripts/check_budgets.py --soft       # warn only, never fail (CI job)
    python scripts/check_budgets.py --json       # machine-readable report

Metrics
    dependencies        ``[project].dependencies`` in pyproject.toml; must be ``[]``
    mcp_tools           ``len(inbox.mcp.TOOLS)``; the advertised surface is 24
    console_files       inline console source files; the console is one file
    console_external_resources  external ``src``/``href``/``@import``/stylesheet
                        references in ``inbox/ui.py``; CDN, fonts and images are 0
    import_ms           cold-subprocess import of store + server + mailgw
    startup_ms          ``python -m inbox serve`` to the first ``/healthz`` 200
    rss_mb              idle working set of that server process
    smtp_loopback_median_ms  median of 5 real SMTP transactions through an
                        in-process implicit-TLS loopback gateway (falls back to
                        ``compose_median_ms`` if the gateway cannot be built)

Nothing here installs, downloads, or touches the network beyond ``127.0.0.1``.
Wall time is a few seconds; the server child is always terminated and its
temporary database removed.
"""
from __future__ import annotations

import argparse
import ctypes
import json
import os
import re
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent

EXPECTED_MCP_TOOLS = 24
EXPECTED_CONSOLE_FILES = 1

#: warn threshold, strict-mode fail threshold, per metric.
IMPORT_MS_WARN, IMPORT_MS_FAIL = 800.0, 2000.0
STARTUP_MS_WARN, STARTUP_MS_FAIL = 2000.0, 2000.0
RSS_MB_WARN, RSS_MB_FAIL = 35.0, 35.0
SMTP_MS_WARN, SMTP_MS_FAIL = 300.0, 300.0
LATENCY_SAMPLES = 5
HEALTH_TIMEOUT_S = 10.0

_IMPORT_PROBE = (
    "import time; t = time.perf_counter(); "
    "import inbox.store, inbox.server, inbox.mailgw; "
    "print((time.perf_counter() - t) * 1000.0)"
)

_MESSAGE = (
    "From: laptop@dirgha.mail\r\n"
    "To: phone@dirgha.mail\r\n"
    "Subject: budget probe\r\n"
    "Date: Mon, 21 Dec 2026 10:00:00 +0000\r\n"
    "Message-ID: <budget-probe@dirgha.mail>\r\n"
    "MIME-Version: 1.0\r\n"
    "Content-Type: text/plain; charset=utf-8\r\n"
    "\r\n"
    "loopback latency probe\r\n"
)


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _printable(text: str) -> str:
    """Keep table output ASCII-safe on a cp1252 Windows console."""
    return text.encode("ascii", "replace").decode("ascii")


def free_port() -> int:
    """Ask the kernel for an unused loopback port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _ensure_repo_on_path() -> None:
    root = str(REPO_ROOT)
    if root not in sys.path:
        sys.path.insert(0, root)


# ---------------------------------------------------------------------------
# Static metrics
# ---------------------------------------------------------------------------


def runtime_dependencies(root: Path = REPO_ROOT) -> list[str]:
    with (root / "pyproject.toml").open("rb") as handle:
        project = tomllib.load(handle).get("project", {})
    return list(project.get("dependencies") or [])


def mcp_tool_count() -> int:
    _ensure_repo_on_path()
    from inbox.mcp import TOOLS  # read-only import; no sockets, no side effects

    return len(TOOLS)


_CONSOLE_ATTR = re.compile(
    r"""(?P<attr>\b(?:src|href)\s*=\s*)(?P<quote>["'])(?P<url>[^"']+)(?P=quote)""",
    re.IGNORECASE,
)
_CONSOLE_IMPORT = re.compile(
    r"""@import\s+(?:url\(\s*)?["']?(?P<url>[^"')\s;]+)""", re.IGNORECASE
)
_CONSOLE_CSS_URL = re.compile(
    r"""url\(\s*["']?(?P<url>[^"')\s]+)""", re.IGNORECASE
)
_EXTERNAL = re.compile(r"^(?:https?:)?//", re.IGNORECASE)


def _is_external(url: str) -> bool:
    return bool(_EXTERNAL.match(url.strip())) or url.strip().lower().startswith(
        ("http://", "https://")
    )


def console_audit(root: Path = REPO_ROOT) -> tuple[int, int, list[str]]:
    """Return ``(console_files, external_resources, details)``."""
    source = root / "inbox" / "ui.py"
    files = [source] if source.is_file() else []
    for pattern in ("*.html", "*.css", "*.js", "*.mjs"):
        files.extend(sorted((root / "inbox").rglob(pattern)))
    details: list[str] = []
    external = 0
    for path in files:
        text = path.read_text(encoding="utf-8", errors="replace")
        try:
            display = path.relative_to(root).as_posix()
        except ValueError:
            display = path.as_posix()
        urls: list[str] = []
        urls.extend(match.group("url") for match in _CONSOLE_ATTR.finditer(text))
        urls.extend(match.group("url") for match in _CONSOLE_IMPORT.finditer(text))
        urls.extend(match.group("url") for match in _CONSOLE_CSS_URL.finditer(text))
        for url in urls:
            if _is_external(url):
                external += 1
                details.append(f"{display}: {url}")
    return len(files), external, details


# ---------------------------------------------------------------------------
# Dynamic metrics
# ---------------------------------------------------------------------------


def measure_import_ms() -> float | None:
    """Cold-subprocess import time for the hot modules."""
    try:
        proc = subprocess.run(
            [sys.executable, "-c", _IMPORT_PROBE],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=60,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    try:
        return float(proc.stdout.strip().splitlines()[-1])
    except (IndexError, ValueError):
        return None


class _ProcessMemoryCounters(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_ulong),
        ("PageFaultCount", ctypes.c_ulong),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def _windows_rss_bytes(pid: int) -> int | None:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    handle = kernel32.OpenProcess(0x1000, False, pid)  # QUERY_LIMITED_INFORMATION
    if not handle:
        return None
    try:
        counters = _ProcessMemoryCounters()
        counters.cb = ctypes.sizeof(_ProcessMemoryCounters)
        getter = getattr(psapi, "GetProcessMemoryInfo", None)
        if getter is None:
            getter = kernel32.K32GetProcessMemoryInfo
        getter.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(_ProcessMemoryCounters),
            ctypes.c_ulong,
        ]
        getter.restype = ctypes.c_bool
        if not getter(handle, ctypes.byref(counters), counters.cb):
            return None
        return int(counters.WorkingSetSize)
    finally:
        kernel32.CloseHandle(handle)


def rss_bytes(pid: int) -> int | None:
    """Resident set size of ``pid``, or ``None`` where the platform hides it."""
    if os.name == "nt":
        try:
            return _windows_rss_bytes(pid)
        except (OSError, AttributeError):
            return None
    try:
        status = Path(f"/proc/{pid}/status").read_text(encoding="utf-8")
    except OSError:
        return None
    for line in status.splitlines():
        if line.startswith("VmRSS:"):
            parts = line.split()
            try:
                return int(parts[1]) * 1024
            except (IndexError, ValueError):
                return None
    return None


def measure_startup() -> dict[str, Any]:
    """Spawn ``inbox serve`` and time the first healthy response; read its RSS."""
    workdir = Path(tempfile.mkdtemp(prefix="inbox-budget-"))
    db_path = workdir / "budget.db"
    log_path = workdir / "server.log"
    port = free_port()
    result: dict[str, Any] = {
        "startup_ms": None,
        "rss_mb": None,
        "startup_failed": False,
        "error": None,
        "port": port,
    }
    log_handle = log_path.open("wb")
    proc: subprocess.Popen[bytes] | None = None
    try:
        started = time.perf_counter()
        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "inbox",
                "serve",
                "--port",
                str(port),
                "--db",
                str(db_path),
                "--no-mailgw",
            ],
            cwd=str(REPO_ROOT),
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
        deadline = started + HEALTH_TIMEOUT_S
        url = f"http://127.0.0.1:{port}/healthz"
        healthy = False
        while time.perf_counter() < deadline:
            if proc.poll() is not None:
                break
            try:
                with urllib.request.urlopen(url, timeout=0.4) as response:
                    if response.status == 200:
                        healthy = True
                        break
            except (urllib.error.URLError, OSError, TimeoutError):
                pass
            time.sleep(0.02)
        if healthy:
            result["startup_ms"] = (time.perf_counter() - started) * 1000.0
            size = rss_bytes(proc.pid)
            result["rss_mb"] = (size / (1024 * 1024)) if size else None
        else:
            result["startup_failed"] = True
            result["error"] = "no /healthz 200 within %.0f s" % HEALTH_TIMEOUT_S
    except OSError as exc:
        result["startup_failed"] = True
        result["error"] = f"{exc.__class__.__name__}: {exc}"
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
        log_handle.close()
        if result["startup_failed"]:
            try:
                tail = log_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                tail = ""
            if tail.strip():
                result["error"] = f"{result['error']}; server output: {tail.strip()[-400:]}"
        shutil.rmtree(workdir, ignore_errors=True)
    return result


def measure_smtp_loopback() -> dict[str, Any]:
    """Median of 5 real SMTP submissions through a loopback TLS gateway.

    Falls back to in-process ``store.compose`` if the gateway cannot be built,
    and labels the metric it actually measured.
    """
    _ensure_repo_on_path()
    try:
        import smtplib
        import ssl

        from inbox.k9_setup import generate_self_signed_cert
        from inbox.mailauth import AppPasswordStore, MailAuth
        from inbox.mailgw import SMTPGateway, TLSConfig
        from inbox.store import InboxStore
    except Exception as exc:  # optional path only; never a gate failure
        return {"metric": None, "error": f"{exc.__class__.__name__}: {exc}"}

    workdir = Path(tempfile.mkdtemp(prefix="inbox-smtp-budget-"))
    gateway = None
    try:
        cert = str(workdir / "cert.pem")
        key = str(workdir / "key.pem")
        generate_self_signed_cert(cert, key)
        store = InboxStore()
        passwords = AppPasswordStore(iterations=1000)  # test speed, not production
        _record, secret = passwords.create("laptop@dirgha.mail")
        gateway = SMTPGateway(
            store,
            "127.0.0.1",
            0,
            tls=TLSConfig(mode="implicit", certfile=cert, keyfile=key),
            auth=MailAuth(passwords),
        )
        host, port = gateway.start()
        context = ssl._create_unverified_context()
        samples: list[float] = []
        for _ in range(LATENCY_SAMPLES):
            started = time.perf_counter()
            with smtplib.SMTP_SSL(host, port, timeout=5, context=context) as client:
                client.login("laptop@dirgha.mail", secret)
                client.sendmail("laptop@dirgha.mail", ["phone@dirgha.mail"], _MESSAGE)
            samples.append((time.perf_counter() - started) * 1000.0)
        return {
            "metric": "smtp_loopback_median_ms",
            "value": statistics.median(samples),
            "samples": samples,
        }
    except Exception as exc:  # fall through to the compose timing
        fallback = _measure_compose()
        fallback["fallback_reason"] = f"{exc.__class__.__name__}: {exc}"
        return fallback
    finally:
        if gateway is not None:
            try:
                gateway.stop()
            except OSError:
                pass
        shutil.rmtree(workdir, ignore_errors=True)


def _measure_compose() -> dict[str, Any]:
    _ensure_repo_on_path()
    try:
        from inbox.store import InboxStore
    except Exception as exc:
        return {"metric": None, "error": f"{exc.__class__.__name__}: {exc}"}
    store = InboxStore()
    samples: list[float] = []
    try:
        for index in range(LATENCY_SAMPLES):
            started = time.perf_counter()
            store.compose(
                "laptop@dirgha.mail",
                "phone@dirgha.mail",
                f"budget probe {index}",
                "compose latency probe",
            )
            samples.append((time.perf_counter() - started) * 1000.0)
    except Exception as exc:
        return {"metric": None, "error": f"{exc.__class__.__name__}: {exc}"}
    return {
        "metric": "compose_median_ms",
        "value": statistics.median(samples),
        "samples": samples,
    }


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------


def evaluate(
    metrics: dict[str, Any], mode: str
) -> tuple[list[dict[str, str]], list[str], list[str]]:
    """Return ``(rows, warnings, failures)`` for ``mode`` in soft/default/strict."""
    rows: list[dict[str, str]] = []
    warnings: list[str] = []
    failures: list[str] = []

    def core(label: str, value_text: str, budget_text: str, ok: bool, message: str) -> None:
        if ok:
            rows.append({"metric": label, "value": value_text, "budget": budget_text,
                         "status": "PASS"})
            return
        status = "WARN" if mode == "soft" else "FAIL"
        rows.append({"metric": label, "value": value_text, "budget": budget_text,
                     "status": status})
        (warnings if mode == "soft" else failures).append(message)

    deps = metrics.get("dependencies")
    deps_text = "[]" if deps == [] else (", ".join(deps) if deps else "unknown")
    core("runtime dependencies", deps_text, "0 (hard)", deps == [],
         f"runtime dependencies must be empty, found {deps!r}")

    tools = metrics.get("mcp_tools")
    core("mcp tools", str(tools), str(EXPECTED_MCP_TOOLS), tools == EXPECTED_MCP_TOOLS,
         f"MCP tool count is {tools}, expected {EXPECTED_MCP_TOOLS}")

    console_files = metrics.get("console_files")
    core("console files", str(console_files), f"<= {EXPECTED_CONSOLE_FILES}",
         isinstance(console_files, int) and console_files <= EXPECTED_CONSOLE_FILES,
         f"console must stay one inline file, found {console_files}")

    external = metrics.get("console_external_resources")
    core("console external resources", str(external), "0 (hard)", external == 0,
         f"console references {external} external resource(s): "
         f"{metrics.get('console_external_details') or []}")

    def perf(label: str, key: str, unit: str, warn_at: float, fail_at: float) -> None:
        value = metrics.get(key)
        budget = f"<= {warn_at:g} {unit}"
        if value is None:
            rows.append({"metric": label, "value": "unavailable", "budget": budget,
                         "status": "n/a"})
            warnings.append(f"{label}: unavailable on this machine")
            return
        status = "PASS"
        if value > fail_at and mode == "strict":
            status = "FAIL"
            failures.append(
                f"{label} {value:.1f} {unit} exceeds the hard budget "
                f"{fail_at:g} {unit}"
            )
        elif value > warn_at:
            status = "WARN"
            warnings.append(
                f"{label} {value:.1f} {unit} exceeds the soft budget "
                f"{warn_at:g} {unit}"
            )
        rows.append({"metric": label, "value": f"{value:.1f} {unit}",
                     "budget": budget, "status": status})

    if metrics.get("startup_failed"):
        rows.append({"metric": "startup to first /healthz", "value": "failed",
                     "budget": f"<= {STARTUP_MS_WARN:g} ms",
                     "status": "FAIL" if mode == "strict" else "WARN"})
        message = f"server never answered /healthz: {metrics.get('startup_error')}"
        (failures if mode == "strict" else warnings).append(message)
    else:
        perf("startup to first /healthz", "startup_ms", "ms", STARTUP_MS_WARN, STARTUP_MS_FAIL)

    perf("import (store+server+mailgw)", "import_ms", "ms", IMPORT_MS_WARN, IMPORT_MS_FAIL)
    perf("idle working set", "rss_mb", "MB", RSS_MB_WARN, RSS_MB_FAIL)

    latency_key = metrics.get("latency_metric")
    if latency_key:
        label = ("loopback SMTP median" if latency_key == "smtp_loopback_median_ms"
                 else "compose median")
        perf(label, latency_key, "ms", SMTP_MS_WARN, SMTP_MS_FAIL)
    else:
        rows.append({"metric": "loopback SMTP median", "value": "unavailable",
                     "budget": f"<= {SMTP_MS_WARN:g} ms", "status": "n/a"})
        warnings.append("loopback latency: unavailable (gateway and compose both failed)")

    return rows, warnings, failures


def collect() -> dict[str, Any]:
    """Run every measurement once and return the report."""
    metrics: dict[str, Any] = {
        "python": sys.version.split()[0],
        "platform": sys.platform,
        "dependencies": runtime_dependencies(),
        "mcp_tools": mcp_tool_count(),
    }
    console_files, external, details = console_audit()
    metrics["console_files"] = console_files
    metrics["console_external_resources"] = external
    metrics["console_external_details"] = details

    startup = measure_startup()
    metrics["startup_ms"] = startup["startup_ms"]
    metrics["rss_mb"] = startup["rss_mb"]
    metrics["startup_failed"] = startup["startup_failed"]
    metrics["startup_error"] = startup["error"]
    metrics["server_port"] = startup["port"]

    metrics["import_ms"] = measure_import_ms()

    latency = measure_smtp_loopback()
    metrics["latency_metric"] = latency.get("metric")
    if latency.get("metric"):
        metrics[latency["metric"]] = latency.get("value")
    metrics["latency_samples"] = latency.get("samples")
    if latency.get("error"):
        metrics["latency_error"] = latency["error"]
    if latency.get("fallback_reason"):
        metrics["latency_fallback_reason"] = latency["fallback_reason"]
    return metrics


def _render(rows: list[dict[str, str]], mode: str, warnings: list[str],
            failures: list[str]) -> str:
    width = max(len(row["metric"]) for row in rows) + 2
    lines = [f"Machine Mail budget gates (mode: {mode})", ""]
    lines.append(f"  {'metric'.ljust(width)} {'value':>16}  {'budget':<14} status")
    lines.append(f"  {'-' * width} {'-' * 16}  {'-' * 14} ------")
    for row in rows:
        lines.append(
            f"  {row['metric'].ljust(width)} {row['value']:>16}  "
            f"{row['budget']:<14} {row['status']}"
        )
    if failures:
        lines.append("")
        lines.extend(f"  FAIL {message}" for message in failures)
    if warnings:
        lines.append("")
        lines.extend(f"  warn {message}" for message in warnings)
    lines.append("")
    lines.append("budgets OK" if not failures else "budgets FAILED")
    return "\n".join(_printable(line) for line in lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true", help="emit a JSON report")
    parser.add_argument("--soft", action="store_true",
                        help="warn only: no budget fails the run")
    parser.add_argument("--strict", action="store_true",
                        help="performance budgets fail the run too (release gate)")
    args = parser.parse_args(argv)
    if args.soft and args.strict:
        parser.error("--soft and --strict are mutually exclusive")
    mode = "soft" if args.soft else ("strict" if args.strict else "default")

    metrics = collect()
    rows, warnings, failures = evaluate(metrics, mode)
    report = {
        "mode": mode,
        "metrics": metrics,
        "budgets": {
            "dependencies_max": 0,
            "mcp_tools": EXPECTED_MCP_TOOLS,
            "console_files_max": EXPECTED_CONSOLE_FILES,
            "console_external_resources_max": 0,
            "import_ms_warn": IMPORT_MS_WARN,
            "import_ms_fail": IMPORT_MS_FAIL,
            "startup_ms": STARTUP_MS_WARN,
            "rss_mb": RSS_MB_WARN,
            "latency_ms": SMTP_MS_WARN,
            "latency_samples": LATENCY_SAMPLES,
        },
        "rows": rows,
        "warnings": warnings,
        "failures": failures,
        "ok": not failures,
    }
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True, default=str))
    else:
        print(_render(rows, mode, warnings, failures))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
