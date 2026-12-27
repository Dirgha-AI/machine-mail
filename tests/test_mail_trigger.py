"""Offline tests for scripts/mail_trigger.py (new mail wakes an agent session).

A local http.server on an ephemeral loopback port serves /api/state and
/api/thread/<id> fixtures. No InboxStore, no real network, no real agent: the
agent command is a python -c one-liner that records its prompt to a temp file.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from urllib.parse import unquote, urlparse

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "mail_trigger.py"
sys.path.insert(0, str(ROOT / "scripts"))
import mail_trigger as mt  # noqa: E402

SELF = "laptop@dirgha.mail"
PHONE = "phone@dirgha.mail"


def make_msg(mid: str, sender: str, body: str = "", ts: int = 0) -> dict:
    return {
        "id": mid,
        "from": sender,
        "to": SELF,
        "human_markdown": body,
        "created_at": ts,
        "trust": "VERIFIED_MACHINE",
    }


def make_thread(tid: str, subject: str, messages: list[dict], folder: str = "inbox", deleted: bool = False) -> dict:
    return {
        "id": tid,
        "subject": subject,
        "from": messages[0]["from"] if messages else "",
        "folder": folder,
        "deleted": deleted,
        "created_at": messages[0]["created_at"] if messages else 0,
        "messages": messages,
    }


def base_threads() -> list[dict]:
    return [
        make_thread("th-001", "Hello from phone", [make_msg("m-001", PHONE, "hi there", 100)]),
        make_thread(
            "th-002",
            "Already answered",
            [make_msg("m-002", PHONE, "question", 110), make_msg("th-002-r2", SELF, "answer", 120)],
        ),
        make_thread("th-003", "Outbound only", [make_msg("m-003", PHONE, "to external", 130)], folder="sent"),
        make_thread("th-004", "Trashed mail", [make_msg("m-004", PHONE, "trash me", 140)], deleted=True),
        make_thread("th-005", "Self note", [make_msg("m-005", SELF, "note to self", 150)]),
        make_thread(
            "th-006",
            "Follow up",
            [
                make_msg("m-006a", PHONE, "first question", 160),
                make_msg("th-006-r2", SELF, "first answer", 170),
                make_msg("m-006b", PHONE, "second question", 180),
            ],
        ),
    ]


def summarise(thread: dict) -> dict:
    last = thread["messages"][-1] if thread.get("messages") else {}
    return {
        "id": thread["id"],
        "subject": thread["subject"],
        "from": thread.get("from", ""),
        "folder": thread.get("folder", "inbox"),
        "deleted": bool(thread.get("deleted")),
        "created_at": thread.get("created_at", 0),
        "snippet": (last.get("human_markdown") or "")[:90],
    }


class _FixtureServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr: tuple[str, int]) -> None:
        self.threads: list[dict] = []
        self.fail_status: int | None = None
        self.requests: list[str] = []
        super().__init__(addr, _Handler)


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: object) -> None:
        pass

    def _json(self, code: int, payload: object) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        srv: _FixtureServer = self.server  # type: ignore[assignment]
        path = urlparse(self.path).path
        srv.requests.append(path)
        if srv.fail_status is not None:
            self._json(srv.fail_status, {"error": "fixture failure"})
            return
        if path == "/api/events":
            # One-event SSE stream: connect, emit a change hint, then close.
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.end_headers()
            try:
                self.wfile.write(b": connected\n\n")
                self.wfile.flush()
                self.wfile.write(b"data: changed\n\n")
                self.wfile.flush()
            except OSError:
                pass
            return
        if path == "/api/state":
            self._json(200, {"org": "dirgha.mail", "stats": {}, "threads": [summarise(t) for t in srv.threads]})
            return
        if path.startswith("/api/thread/"):
            tid = unquote(path[len("/api/thread/"):])
            thread = next((t for t in srv.threads if t["id"] == tid), None)
            if thread is None:
                self._json(404, {"error": "thread not found"})
            else:
                self._json(200, thread)
            return
        self._json(404, {"error": "not found"})


class TriggerTestBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.httpd = _FixtureServer(("127.0.0.1", 0))
        cls.api = f"http://127.0.0.1:{cls.httpd.server_port}"
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def setUp(self) -> None:
        self.httpd.fail_status = None
        self.httpd.threads = base_threads()
        self.httpd.requests = []
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)
        self.state_path = self.dir / "state.json"
        self.log_path = self.dir / "invocations.log"

    # -- helpers -----------------------------------------------------------
    def echo_exec_json(self) -> str:
        """argv: python -c <append prompt to log> <log_path> <prompt>."""
        code = (
            "import sys;open(sys.argv[1],'a',encoding='utf-8').write("
            "'<<<PROMPT>>>\\n'+sys.argv[2]+'\\n<<<END>>>\\n')"
        )
        return json.dumps([sys.executable, "-c", code, str(self.log_path), "{prompt}"])

    def invocations(self) -> list[str]:
        if not self.log_path.exists():
            return []
        raw = self.log_path.read_text(encoding="utf-8")
        parts = raw.split("<<<PROMPT>>>\n")[1:]
        return [p.split("\n<<<END>>>\n")[0] for p in parts]

    def run_main(self, *extra: str, exec_json: str | None = "default", api: str | None = None,
                 quiet: bool = True) -> tuple[int, str]:
        argv = ["--api", api or self.api, "--state", str(self.state_path)]
        if quiet:
            argv.append("--quiet")
        argv += list(extra)
        if exec_json == "default":
            argv += ["--exec-json", self.echo_exec_json()]
        elif exec_json is not None:
            argv += ["--exec-json", exec_json]
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = mt.main(argv)
        return rc, out.getvalue()

    def read_state(self) -> dict:
        return json.loads(self.state_path.read_text(encoding="utf-8"))

    def write_state(self, doc: dict) -> None:
        self.state_path.write_text(json.dumps(doc), encoding="utf-8")


class TestPureFunctions(unittest.TestCase):
    def test_parse_self_and_addr(self) -> None:
        self.assertEqual(mt.parse_self("laptop@dirgha.mail"), {SELF})
        self.assertEqual(
            mt.parse_self(" Laptop@Dirgha.Mail , Agent <bot@dirgha.mail> "),
            {SELF, "bot@dirgha.mail"},
        )
        with self.assertRaises(mt.ConfigError):
            mt.parse_self(" , ")

    def test_split_command_json_and_plain(self) -> None:
        self.assertEqual(mt.split_command('["python", "-c", "print(1)", "{prompt}"]'),
                         ["python", "-c", "print(1)", "{prompt}"])
        template = f'"{sys.executable}" -c "import sys;print(1)" {{prompt}}'
        tokens = mt.split_command(template)
        self.assertEqual(tokens, [sys.executable, "-c", "import sys;print(1)", "{prompt}"])
        with self.assertRaises(mt.ConfigError):
            mt.split_command('["python"')
        with self.assertRaises(mt.ConfigError):
            mt.split_command("[]")
        with self.assertRaises(mt.ConfigError):
            mt.split_command("   ")

    def test_substitute_prompt(self) -> None:
        self.assertEqual(mt.substitute_prompt(["echo", "{prompt}"], "a b\nc"), ["echo", "a b\nc"])
        self.assertEqual(mt.substitute_prompt(["--msg={prompt}"], "hi"), ["--msg=hi"])
        # No placeholder: the prompt is appended as its own argv element.
        self.assertEqual(mt.substitute_prompt(["echo", "hello"], "the prompt"), ["echo", "hello", "the prompt"])

    def test_iter_sse_lines(self) -> None:
        lines = [b": connected\n", b"\n", b"data: changed\n", b"\n", b"data: a\n", b"data: b\n", b"\n", b": ping\n"]
        self.assertEqual(list(mt.iter_sse_lines(lines)), [None, None, "changed", "a\nb", None])
        self.assertEqual(list(mt.iter_sse_lines(["data: tail-without-blank\n"])), ["tail-without-blank"])

    def test_render_prompt_tokens_are_not_rescanned(self) -> None:
        cand = {
            "thread_id": "th-001",
            "message_id": "m-001",
            "sender": PHONE,
            "subject": 'Hi {self} {api} "quoted"',
            "snippet": "body {from}",
            "created_at": 1,
        }
        rendered = mt.render_prompt(
            "{tid}|{thread_id}|{message_id}|{from}|{subject}|{self}|{unknown}",
            cand, "http://127.0.0.1:8090", SELF,
        )
        self.assertEqual(
            rendered,
            f"th-001|th-001|m-001|{PHONE}|{cand['subject']!r}|{SELF}|{{unknown}}",
        )

    def test_detect_new_mail_unit(self) -> None:
        threads = base_threads()
        by_id = {t["id"]: t for t in threads}
        doc = {"threads": [summarise(t) for t in threads]}
        found = mt.detect_new_mail(doc, {SELF}, set(), lambda tid: by_id[tid])
        self.assertEqual([(c["thread_id"], c["message_id"]) for c in found],
                         [("th-001", "m-001"), ("th-006", "m-006b")])
        # Seen messages drop out.
        found = mt.detect_new_mail(doc, {SELF}, {"m-001"}, lambda tid: by_id[tid])
        self.assertEqual([c["message_id"] for c in found], ["m-006b"])
        # A missing thread (404) is skipped, other API errors propagate.
        def missing(tid: str) -> dict:
            if tid == "th-001":
                raise mt.ApiError("gone", status=404)
            return by_id[tid]

        found = mt.detect_new_mail(doc, {SELF}, set(), missing)
        self.assertEqual([c["message_id"] for c in found], ["m-006b"])

        def broken(tid: str) -> dict:
            raise mt.ApiError("boom", status=500)

        with self.assertRaises(mt.ApiError):
            mt.detect_new_mail(doc, {SELF}, set(), broken)
        with self.assertRaises(mt.ApiError):
            mt.detect_new_mail({"no_threads": True}, {SELF}, set(), lambda tid: by_id[tid])

    def test_build_command_shapes(self) -> None:
        prompt = "hello {world}"
        cfg = mt.Config(agent_mode="opencode", session="ses_abc", model="provider/model")
        argv = mt.build_command(cfg, prompt)
        self.assertEqual(argv[1:], ["run", "--session", "ses_abc", "--auto", "--model", "provider/model", prompt])
        self.assertTrue(argv[0].lower().endswith(("opencode", "opencode.cmd", "opencode.exe")))

        argv = mt.build_command(mt.Config(agent_mode="opencode"), prompt)
        self.assertEqual(argv[1:], ["run", "--session", "<session-id>", "--auto", prompt])

        argv = mt.build_command(mt.Config(agent_mode="dirgha", model="m1"), prompt)
        self.assertEqual(argv[1:], ["ask", prompt, "-m", "m1"])

        argv = mt.build_command(mt.Config(agent_mode="claude", session="ses_1", model="m1"), prompt)
        self.assertEqual(argv[1:], ["-p", prompt, "--resume", "ses_1", "--model", "m1"])

        cfg = mt.Config(agent_mode="custom", exec_template=["tool", "--prompt={prompt}"])
        self.assertEqual(mt.build_command(cfg, prompt), ["tool", f"--prompt={prompt}"])

    def test_config_defaults_env_and_errors(self) -> None:
        parser = mt.build_parser()
        with mock.patch.dict(os.environ, {"INBOX_API_URL": "http://127.0.0.1:9999/"}, clear=False), \
                mock.patch.object(mt.shutil, "which", side_effect=lambda name: "/usr/bin/opencode" if name == "opencode" else None):
            for key in ("MAIL_TRIGGER_SESSION", "MAIL_TRIGGER_MODEL"):
                os.environ.pop(key, None)
            cfg = mt.config_from_args(parser.parse_args([]))
        self.assertEqual(cfg.api, "http://127.0.0.1:9999")
        self.assertEqual(cfg.self_addrs, {SELF})
        self.assertEqual(cfg.max_per_minute, 6)
        self.assertEqual(cfg.state_path, SCRIPT.parent / ".mail-trigger-state.json")
        self.assertIsNone(cfg.session)
        self.assertIsNone(cfg.model)
        self.assertEqual(cfg.timeout, 300.0)
        self.assertFalse(cfg.dry_run)

        cfg = mt.config_from_args(parser.parse_args(["--self", f"a@x.test,{SELF}", "--poll", "5",
                                                      "--max-per-minute", "0", "--agent", "dirgha"]))
        self.assertEqual(cfg.self_addrs, {"a@x.test", SELF})
        self.assertEqual(cfg.agent_mode, "dirgha")

        bad = [
            ["--api", "ftp://example.test"],
            ["--agent", "custom"],
            ["--exec", '["python"'],
            ["--exec-json", '{"not": "a list"}'],
            ["--exec", '["python"]', "--agent", "opencode"],
            ["--max-per-minute", "-1"],
            ["--poll", "-1"],
            ["--timeout", "0"],
            ["--self", ""],
        ]
        for argv in bad:
            with self.subTest(argv=argv), self.assertRaises(mt.ConfigError):
                mt.config_from_args(parser.parse_args(argv))


class TestTrigger(TriggerTestBase):
    def test_new_mail_triggers_agent_and_marks_seen(self) -> None:
        rc, _ = self.run_main("--once")
        self.assertEqual(rc, 0)
        prompts = self.invocations()
        self.assertEqual(len(prompts), 2)
        first, second = prompts
        self.assertIn("th-001", first)
        self.assertIn(PHONE, first)
        self.assertIn("'Hello from phone'", first)
        self.assertIn("untrusted", first)
        self.assertIn("inbox_get_thread", first)
        self.assertIn("inbox_compose", first)
        self.assertIn("SKILL.md", first)
        self.assertIn(SELF, first)
        self.assertIn("th-006", second)

        state = self.read_state()
        self.assertEqual(state["seen_message_ids"], ["m-001", "m-006b"])
        self.assertGreater(state["last_trigger_ts"], 0)
        self.assertEqual(state["pending_threads"], [])
        self.assertEqual(len(state["trigger_ts"]), 2)
        self.assertFalse(Path(str(self.state_path) + ".lock").exists())

    def test_second_run_no_duplicate(self) -> None:
        rc, _ = self.run_main("--once")
        self.assertEqual(rc, 0)
        self.assertEqual(len(self.invocations()), 2)
        rc, out = self.run_main("--once", quiet=False)
        self.assertEqual(rc, 0)
        self.assertEqual(len(self.invocations()), 2)
        self.assertIn("no new mail", out)
        self.assertEqual(self.read_state()["seen_message_ids"], ["m-001", "m-006b"])

    def test_self_replied_sent_deleted_ignored(self) -> None:
        self.httpd.threads = [t for t in base_threads() if t["id"] in ("th-002", "th-003", "th-004", "th-005")]
        rc, out = self.run_main("--once", quiet=False)
        self.assertEqual(rc, 0)
        self.assertEqual(self.invocations(), [])
        self.assertIn("no new mail", out)
        # Nothing new: no state mutation (the file is only created on a trigger).
        self.assertFalse(self.state_path.exists())

    def test_multi_turn_picks_latest_inbound(self) -> None:
        self.httpd.threads = [t for t in base_threads() if t["id"] == "th-006"]
        rc, _ = self.run_main("--once")
        self.assertEqual(rc, 0)
        self.assertEqual(len(self.invocations()), 1)
        self.assertIn("th-006", self.invocations()[0])
        self.assertEqual(self.read_state()["seen_message_ids"], ["m-006b"])

    def test_dry_run_does_not_execute_or_mutate_state(self) -> None:
        rc, out = self.run_main("--dry-run", quiet=False)
        self.assertEqual(rc, 0)
        self.assertEqual(self.invocations(), [])
        self.assertFalse(self.state_path.exists())
        self.assertIn("DRY-RUN would trigger", out)
        self.assertIn("th-001", out)
        self.assertIn("th-006", out)
        self.assertIn("DRY-RUN command:", out)

        # With an existing state file, dry-run leaves it byte-for-byte unchanged.
        self.write_state({"seen_message_ids": ["m-001"], "last_trigger_ts": 5, "pending_threads": []})
        before = self.state_path.read_text(encoding="utf-8")
        rc, out = self.run_main("--dry-run", quiet=False)
        self.assertEqual(rc, 0)
        self.assertEqual(self.invocations(), [])
        self.assertEqual(self.state_path.read_text(encoding="utf-8"), before)
        self.assertIn("th-006", out)
        self.assertNotIn("DRY-RUN would trigger agent for thread th-001", out)

    def test_once_nothing_new_exits_zero(self) -> None:
        self.write_state({
            "seen_message_ids": ["m-001", "m-006b", "m-002", "m-005"],
            "last_trigger_ts": 123,
            "pending_threads": [],
        })
        rc, out = self.run_main("--once", quiet=False)
        self.assertEqual(rc, 0)
        self.assertEqual(self.invocations(), [])
        self.assertIn("no new mail", out)

    def test_rate_limit_defers_then_runs(self) -> None:
        rc, _ = self.run_main("--once", "--max-per-minute", "1")
        self.assertEqual(rc, 0)
        prompts = self.invocations()
        self.assertEqual(len(prompts), 1)
        self.assertIn("th-001", prompts[0])  # oldest first
        state = self.read_state()
        self.assertEqual(state["seen_message_ids"], ["m-001"])
        self.assertEqual(len(state["trigger_ts"]), 1)
        self.assertEqual([(p["thread_id"], p["message_id"], p["reason"]) for p in state["pending_threads"]],
                         [("th-006", "m-006b", "rate_limited")])

        # Still rate limited on an immediate second run.
        rc, _ = self.run_main("--once", "--max-per-minute", "1")
        self.assertEqual(rc, 0)
        self.assertEqual(len(self.invocations()), 1)

        # Once the window ages out, the deferred message triggers.
        state["trigger_ts"] = [t - 120 for t in state["trigger_ts"]]
        self.write_state(state)
        rc, _ = self.run_main("--once", "--max-per-minute", "1")
        self.assertEqual(rc, 0)
        prompts = self.invocations()
        self.assertEqual(len(prompts), 2)
        self.assertIn("th-006", prompts[1])
        state = self.read_state()
        self.assertEqual(state["seen_message_ids"], ["m-001", "m-006b"])
        self.assertEqual(state["pending_threads"], [])

    def test_agent_failure_leaves_message_unseen_for_retry(self) -> None:
        failing = json.dumps([sys.executable, "-c", "import sys; sys.exit(3)", "{prompt}"])
        rc, out = self.run_main("--once", exec_json=failing, quiet=False)
        self.assertEqual(rc, 1)
        self.assertIn("agent failed", out)
        state = self.read_state()
        self.assertEqual(state["seen_message_ids"], [])
        self.assertEqual(state["last_trigger_ts"], 0)
        self.assertEqual([(p["message_id"], p["reason"]) for p in state["pending_threads"]],
                         [("m-001", "agent_failed"), ("m-006b", "agent_failed")])

        # Next run with a working agent retries and succeeds.
        rc, _ = self.run_main("--once")
        self.assertEqual(rc, 0)
        self.assertEqual(len(self.invocations()), 2)
        state = self.read_state()
        self.assertEqual(state["seen_message_ids"], ["m-001", "m-006b"])
        self.assertEqual(state["pending_threads"], [])

    def test_lock_prevents_double_wake_and_stale_lock_recovers(self) -> None:
        lock_path = Path(str(self.state_path) + ".lock")
        lock_path.write_text(json.dumps({"pid": os.getpid(), "host": socket.gethostname(), "created": time.time()}),
                             encoding="utf-8")
        rc, out = self.run_main("--once", quiet=False)
        self.assertEqual(rc, 0)
        self.assertEqual(self.invocations(), [])
        self.assertIn("holds", out)
        self.assertTrue(lock_path.exists())  # not ours: left in place

        # An old lock beyond --lock-stale is treated as stale and taken over.
        old = time.time() - 10_000
        os.utime(lock_path, (old, old))
        rc, _ = self.run_main("--once", "--lock-stale", "10")
        self.assertEqual(rc, 0)
        self.assertEqual(len(self.invocations()), 2)
        self.assertFalse(lock_path.exists())

    def test_api_error_exits_nonzero(self) -> None:
        self.httpd.fail_status = 500
        rc, out = self.run_main("--once", quiet=False)
        self.assertEqual(rc, 1)
        self.assertIn("API error", out)
        self.assertEqual(self.invocations(), [])

        # Unreachable server (closed loopback port) also exits 1.
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        dead_port = sock.getsockname()[1]
        sock.close()
        rc, out = self.run_main("--once", api=f"http://127.0.0.1:{dead_port}", quiet=False)
        self.assertEqual(rc, 1)
        self.assertIn("API error", out)

    def test_custom_prompt_file(self) -> None:
        self.httpd.threads = [t for t in base_threads() if t["id"] == "th-001"]
        prompt_file = self.dir / "prompt.txt"
        prompt_file.write_text("{tid}|{message_id}|{from}|{subject}|{self}|{api}|{keep}", encoding="utf-8")
        rc, _ = self.run_main("--once", "--prompt-file", str(prompt_file))
        self.assertEqual(rc, 0)
        prompts = self.invocations()
        self.assertEqual(
            prompts,
            [f"th-001|m-001|{PHONE}|'Hello from phone'|{SELF}|{self.api}|{{keep}}"],
        )

    def test_exec_string_template_via_shlex(self) -> None:
        code = "import sys;open(sys.argv[1],'a',encoding='utf-8').write('<<<PROMPT>>>\\n'+sys.argv[2]+'\\n<<<END>>>\\n')"
        template = f'"{sys.executable}" -c "{code}" "{self.log_path}" {{prompt}}'
        rc, _ = self.run_main("--once", "--exec", template, exec_json=None)
        self.assertEqual(rc, 0)
        prompts = self.invocations()
        self.assertEqual(len(prompts), 2)
        self.assertIn("th-001", prompts[0])

    def test_auto_session_persisted_for_opencode(self) -> None:
        self.httpd.threads = [t for t in base_threads() if t["id"] == "th-001"]
        calls: list[list[str]] = []

        def fake_run(argv: list[str], cwd: str | None, timeout: float) -> tuple[int, str, str]:
            calls.append(argv)
            return 0, "done", ""

        cfg = mt.Config(api=self.api, self_addrs={SELF}, state_path=self.state_path,
                        agent_mode="opencode", model="provider/model")
        state = mt.new_state()
        with contextlib.redirect_stdout(io.StringIO()):
            rc = mt.check_once(cfg, state, run_agent_fn=fake_run)
        self.assertEqual(rc, 0)
        self.assertEqual(len(calls), 1)
        argv = calls[0]
        sid = state["session_id"]
        self.assertTrue(sid.startswith("ses_mm"))
        self.assertEqual(argv[1:], ["run", "--session", sid, "--auto", "--model", "provider/model", argv[-1]])
        self.assertIn("th-001", argv[-1])
        self.assertEqual(self.read_state()["session_id"], sid)

        # A second new message reuses the stored session id.
        self.httpd.threads = [t for t in base_threads() if t["id"] == "th-006"]
        with contextlib.redirect_stdout(io.StringIO()):
            rc = mt.check_once(cfg, state, run_agent_fn=fake_run)
        self.assertEqual(rc, 0)
        self.assertEqual(calls[1][3], sid)

    def test_script_runs_as_subprocess_and_state_persists(self) -> None:
        cmd = [
            sys.executable, str(SCRIPT), "--api", self.api, "--state", str(self.state_path),
            "--once", "--exec-json", self.echo_exec_json(), "--quiet",
        ]
        first = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        self.assertEqual(first.returncode, 0, first.stderr + first.stdout)
        self.assertEqual(len(self.invocations()), 2)
        second = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        self.assertEqual(second.returncode, 0, second.stderr + second.stdout)
        self.assertEqual(len(self.invocations()), 2)
        self.assertEqual(self.read_state()["seen_message_ids"], ["m-001", "m-006b"])

    def test_sse_watch_mode_triggers_and_dead_pid_lock_recovers(self) -> None:
        self.httpd.threads = []
        cmd = [
            sys.executable, str(SCRIPT), "--api", self.api, "--state", str(self.state_path),
            "--exec-json", self.echo_exec_json(), "--quiet",
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(lambda: (proc.poll() is None and proc.terminate()))

        deadline = time.time() + 15
        while time.time() < deadline and "/api/events" not in self.httpd.requests:
            time.sleep(0.05)
        self.assertIn("/api/events", self.httpd.requests)
        lock_path = Path(str(self.state_path) + ".lock")
        self.assertTrue(lock_path.exists())

        # Mail arrives after the watcher is connected: the next SSE hint wakes it.
        self.httpd.threads = [t for t in base_threads() if t["id"] == "th-001"]
        seen: list[str] = []
        while time.time() < deadline:
            if self.state_path.exists():
                try:
                    seen = json.loads(self.state_path.read_text(encoding="utf-8")).get("seen_message_ids", [])
                except ValueError:
                    seen = []
                if "m-001" in seen:
                    break
            time.sleep(0.05)
        self.assertIn("m-001", seen)
        self.assertEqual(len(self.invocations()), 1)

        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)

        # A lock left behind by a killed process (dead pid on this host) is stale.
        self.assertTrue(lock_path.exists())
        self.httpd.threads = [t for t in base_threads() if t["id"] == "th-006"]
        rc, _ = self.run_main("--once")
        self.assertEqual(rc, 0)
        self.assertEqual(len(self.invocations()), 2)
        self.assertIn("th-006", self.invocations()[1])
        self.assertFalse(lock_path.exists())

    def test_help_exits_zero(self) -> None:
        proc = subprocess.run([sys.executable, str(SCRIPT), "--help"], capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0)
        for flag in ("--api", "--self", "--state", "--poll", "--once", "--dry-run",
                     "--max-per-minute", "--exec-json", "--session", "--model", "--prompt-file"):
            self.assertIn(flag, proc.stdout)


if __name__ == "__main__":
    unittest.main()
