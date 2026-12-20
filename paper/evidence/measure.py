"""Tiny, bounded measurements for the Machine Mail preprint (no heavy runs).

All timings are single-machine observations on this Windows 10 host with
CPython 3.12.6. Output: measurements.json next to this script.
"""
from __future__ import annotations

import ast
import ctypes
import ctypes.wintypes as wt
import json
import os
import re
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

REPO = Path(os.environ.get("MACHINE_MAIL_REPO", Path(__file__).resolve().parents[2]))
PY = sys.executable
OUT = Path(__file__).resolve().parent / "measurements.json"
res: dict = {"python": sys.version.split()[0], "platform": sys.platform}


# ---------------------------------------------------------------- static counts
def static_counts() -> dict:
    test_dir = REPO / "tests"
    mods = sorted(test_dir.glob("test_*.py"))
    total = 0
    inbox_importing = 0
    inbox_mods = 0
    per_mod = {}
    for m in mods:
        src = m.read_text(encoding="utf-8", errors="replace")
        n = len(re.findall(r"^\s*def test_", src, flags=re.M))
        total += n
        per_mod[m.name] = n
        if re.search(r"^\s*(from inbox|import inbox)\b", src, flags=re.M):
            inbox_importing += n
            inbox_mods += 1
    sys.path.insert(0, str(REPO))
    import inbox.mcp as mcp_mod  # noqa: E402

    tools = list(getattr(mcp_mod, "TOOLS", []))
    names = [t.get("name") if isinstance(t, dict) else getattr(t, "name", str(t)) for t in tools]
    import postboxd  # noqa: E402

    ver = None
    for line in (REPO / "pyproject.toml").read_text(encoding="utf-8").splitlines():
        if line.strip().startswith("version"):
            ver = line.split("=", 1)[1].strip().strip('"')
            break
    return {
        "test_modules": len(mods),
        "test_functions": total,
        "test_modules_importing_inbox": inbox_mods,
        "test_functions_in_inbox_importing_modules": inbox_importing,
        "mcp_tools": len(tools),
        "mcp_tool_names": names,
        "pyproject_version": ver,
    }


# ---------------------------------------------------------------- loopback SMTP
def smtp_latency(n: int = 10) -> dict:
    sys.path.insert(0, str(REPO))
    from email.message import EmailMessage

    import smtplib

    from postboxd.bridges import LoopbackSMTPServer
    from postboxd.teams import PostboxNode, ServerlessOrgMesh

    t0 = time.perf_counter()
    mesh = ServerlessOrgMesh(org_domain="dirgha.mail")
    sender = PostboxNode("laptop", "dirgha.mail", "WindowsCNG", role="member")
    receiver = PostboxNode("linux", "dirgha.mail", "TPM2.0", role="server")
    mesh.register_node(sender)
    mesh.register_node(receiver)
    enroll_ms = (time.perf_counter() - t0) * 1000.0

    srv = LoopbackSMTPServer(mesh, "127.0.0.1", 0)
    host, port = srv.start()
    samples = []
    delivered = 0
    try:
        for i in range(n + 1):  # first is a warm-up, not recorded
            msg = EmailMessage()
            msg["From"] = sender.address
            msg["To"] = receiver.address
            msg["Subject"] = f"loopback latency probe {i}"
            msg["X-MIMP-Intent"] = "server.health.ping"
            msg.set_content(f"probe {i}: minimal machine mail payload")
            t = time.perf_counter()
            with smtplib.SMTP(host, port, timeout=10) as client:
                client.send_message(msg)
            dt = (time.perf_counter() - t) * 1000.0
            if i > 0:
                samples.append(dt)
        delivered = len(receiver.storage.list_messages("inbox", limit=100))
    finally:
        srv.stop()
    return {
        "n": len(samples),
        "median_ms": round(statistics.median(samples), 1),
        "min_ms": round(min(samples), 1),
        "max_ms": round(max(samples), 1),
        "mean_ms": round(statistics.mean(samples), 1),
        "samples_ms": [round(s, 1) for s in samples],
        "node_init_enroll_ms": round(enroll_ms, 1),
        "delivered_to_inbox": delivered,
        "sender": sender.address,
        "receiver": receiver.address,
    }


# ---------------------------------------------------------------- inbox startup
class _PMC(ctypes.Structure):
    _fields_ = [
        ("cb", wt.DWORD),
        ("PageFaultCount", wt.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def _working_set_mb(pid: int) -> float | None:
    try:
        k32 = ctypes.windll.kernel32
        k32.K32GetProcessMemoryInfo.argtypes = [wt.HANDLE, ctypes.POINTER(_PMC), wt.DWORD]
        k32.K32GetProcessMemoryInfo.restype = wt.BOOL
        h = k32.OpenProcess(0x0400 | 0x0010, False, pid)  # QUERY_INFORMATION | VM_READ
        if not h:
            return None
        pmc = _PMC()
        pmc.cb = ctypes.sizeof(_PMC)
        ok = k32.K32GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb)
        k32.CloseHandle(h)
        if not ok:
            return None
        return round(pmc.WorkingSetSize / (1024 * 1024), 2)
    except Exception:
        return None


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def inbox_startup() -> dict:
    port = _free_port()
    tmpdir = Path(tempfile.mkdtemp(prefix="mm-measure-"))
    db = tmpdir / "inbox.db"
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=str(REPO))
    t0 = time.perf_counter()
    proc = subprocess.Popen(
        [PY, "-m", "inbox", "serve", "--port", str(port), "--db", str(db), "--no-mailgw"],
        cwd=str(REPO),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    health_at = None
    health_body = None
    try:
        deadline = t0 + 40
        while time.perf_counter() < deadline:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=1) as r:
                    health_body = json.loads(r.read().decode("utf-8"))
                    health_at = time.perf_counter() - t0
                    break
            except Exception:
                if proc.poll() is not None:
                    break
                time.sleep(0.05)
        out = {"startup_to_first_healthz_s": None if health_at is None else round(health_at, 3)}
        if health_at is not None:
            t = time.perf_counter()
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=10) as r:
                html = r.read()
            out["get_root_ms"] = round((time.perf_counter() - t) * 1000, 1)
            out["get_root_bytes"] = len(html)
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/state", timeout=10) as r:
                state = json.loads(r.read().decode("utf-8"))
            out["threads_in_state"] = len(state.get("threads", [])) if isinstance(state, dict) else None
            out["org"] = state.get("org") if isinstance(state, dict) else None
            for path in ("/manifest.webmanifest", "/sw.js", "/icon-192.png", "/icon-512.png", "/icon-512-maskable.png"):
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=10) as r:
                        out[f"{path}_bytes"] = len(r.read())
                        out[f"{path}_status"] = r.status
                except Exception as e:  # noqa: BLE001
                    out[f"{path}_error"] = str(e)
            time.sleep(0.3)
            out["working_set_mb"] = _working_set_mb(proc.pid)
            out["peak_working_set_mb"] = _peak_ws(proc.pid)
            db_files = {}
            for suffix in ("", "-wal", "-shm"):
                p = Path(str(db) + suffix)
                if p.exists():
                    db_files[suffix or "db"] = p.stat().st_size
            out["db_files_while_running"] = db_files
            out["healthz"] = health_body
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except Exception:
            proc.kill()
        time.sleep(0.3)
    for suffix in ("", "-wal", "-shm"):
        p = Path(str(db) + suffix)
        if p.exists():
            res.setdefault("_db_after_stop", {})[suffix or "db"] = p.stat().st_size
    # clean up temp db files
    try:
        for p in tmpdir.glob("*"):
            p.unlink(missing_ok=True)
        tmpdir.rmdir()
    except Exception:
        pass
    return out


def _peak_ws(pid: int) -> float | None:
    try:
        k32 = ctypes.windll.kernel32
        k32.K32GetProcessMemoryInfo.argtypes = [wt.HANDLE, ctypes.POINTER(_PMC), wt.DWORD]
        k32.K32GetProcessMemoryInfo.restype = wt.BOOL
        h = k32.OpenProcess(0x0400 | 0x0010, False, pid)
        if not h:
            return None
        pmc = _PMC()
        pmc.cb = ctypes.sizeof(_PMC)
        ok = k32.K32GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb)
        k32.CloseHandle(h)
        if not ok:
            return None
        return round(pmc.PeakWorkingSetSize / (1024 * 1024), 2)
    except Exception:
        return None


if __name__ == "__main__":
    res["static"] = static_counts()
    print("static done", flush=True)
    res["smtp"] = smtp_latency(10)
    print("smtp done", flush=True)
    res["inbox"] = inbox_startup()
    print("inbox done", flush=True)
    OUT.write_text(json.dumps(res, indent=2), encoding="utf-8")
    print(json.dumps(res, indent=2))
