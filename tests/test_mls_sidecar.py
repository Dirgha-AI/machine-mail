"""Tests for the OpenMLS sidecar boundary (postboxd/mls_sidecar.py).

Two layers:

* JSON framing, timeout, crash-restart, malformed JSON and error propagation
  are tested against a *fake* sidecar - a small Python script written to a
  temp dir and passed through ``MLS_SIDECAR_BIN``. These run everywhere.
* Real MLS tests (two-member group, encrypt/decrypt both ways, tampered
  ciphertext rejection) need the Rust binary and are skipped unless it is
  built: ``cargo build --release`` in ``rust/mls-sidecar``.
"""
from __future__ import annotations

import base64
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from postboxd.mls_sidecar import (
    MlsSidecarClient,
    MlsSidecarError,
    MlsSidecarTimeout,
    MlsSidecarUnavailable,
    find_sidecar_binary,
)

#: Minimal JSON-lines sidecar. Behaviour is selected by the request ``op``.
FAKE_SIDECAR = '''
import json
import os
import sys
import time

marker = os.environ.get("FAKE_CRASH_MARKER", "")

def reply(payload):
    sys.stdout.write(json.dumps(payload) + "\\n")
    sys.stdout.flush()

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    request = json.loads(line)
    op = request.get("op")
    if op == "echo":
        reply({"ok": True, "echo": request})
    elif op == "fail":
        reply({"ok": False, "error": "boom"})
    elif op == "badjson":
        sys.stdout.write("this is not json\\n")
        sys.stdout.flush()
    elif op == "slow":
        time.sleep(30)
        reply({"ok": True})
    elif op == "crash":
        if marker and os.path.exists(marker):
            reply({"ok": True, "restarted": True})
        else:
            if marker:
                open(marker, "w").close()
            sys.exit(3)
    else:
        reply({"ok": False, "error": "unknown op"})
'''


class FakeSidecarTests(unittest.TestCase):
    """The framing layer, exercised without any Rust toolchain."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)
        self.fake = self.tmpdir / "fake_sidecar.py"
        self.fake.write_text(FAKE_SIDECAR, encoding="utf-8")
        self.marker = self.tmpdir / "crash-marker"
        patcher = mock.patch.dict(
            os.environ,
            {
                "MLS_SIDECAR_BIN": str(self.fake),
                "FAKE_CRASH_MARKER": str(self.marker),
            },
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def client(self, timeout: float = 10.0) -> MlsSidecarClient:
        client = MlsSidecarClient(timeout=timeout)
        self.addCleanup(client.close)
        return client

    def test_json_framing_roundtrip(self) -> None:
        client = self.client()
        response = client.call("echo", value="hello", number=7)
        self.assertTrue(response["ok"])
        self.assertEqual(
            response["echo"], {"op": "echo", "value": "hello", "number": 7}
        )

    def test_error_response_propagates(self) -> None:
        client = self.client()
        with self.assertRaises(MlsSidecarError) as caught:
            client.call("fail")
        self.assertIn("boom", str(caught.exception))

    def test_unknown_op_is_an_error_not_a_crash(self) -> None:
        client = self.client()
        with self.assertRaises(MlsSidecarError):
            client.call("nope")
        # The process is still alive and serving.
        self.assertEqual(client.call("echo", value=1)["echo"]["value"], 1)

    def test_malformed_json_raises_and_recovers(self) -> None:
        client = self.client()
        with self.assertRaises(MlsSidecarError) as caught:
            client.call("badjson")
        self.assertIn("malformed JSON", str(caught.exception))
        # The client killed the desynchronised process; the next call respawns.
        self.assertEqual(client.call("echo", value=2)["echo"]["value"], 2)

    def test_timeout_kills_process_and_next_call_recovers(self) -> None:
        # 1.0 s is still far below the fake sidecar's 30 s "slow" sleep, but leaves
        # headroom for a process spawn on a loaded machine (0.3 s flaked in CI).
        client = self.client(timeout=1.0)
        started = time.monotonic()
        with self.assertRaises(MlsSidecarTimeout):
            client.call("slow")
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(client.call("echo", value=3)["echo"]["value"], 3)

    def test_crash_restarts_once_and_retries(self) -> None:
        client = self.client()
        response = client.call("crash")
        self.assertTrue(response["restarted"])
        self.assertTrue(self.marker.exists())

    def test_unavailable_when_binary_missing(self) -> None:
        with self.assertRaises(MlsSidecarUnavailable):
            MlsSidecarClient(binary=self.tmpdir / "does-not-exist")

    def test_find_sidecar_binary_honours_env(self) -> None:
        self.assertEqual(find_sidecar_binary(), self.fake)


BINARY = find_sidecar_binary()


@unittest.skipUnless(
    BINARY is not None,
    "mls-sidecar binary not built (cargo build --release in rust/mls-sidecar)",
)
class RealMlsSidecarTests(unittest.TestCase):
    """End-to-end MLS through the real OpenMLS binary."""

    def client(self) -> MlsSidecarClient:
        client = MlsSidecarClient()
        self.addCleanup(client.close)
        return client

    def two_member_group(self) -> tuple[MlsSidecarClient, MlsSidecarClient, str]:
        alice, bob = self.client(), self.client()
        alice.new("alice")
        bob.new("bob")
        created = alice.group_create([bob.keypackage()["keypackage_b64"]])
        group_id = created["group_id"]
        joined = bob.join(alice.welcome(group_id)["welcome_b64"])
        self.assertEqual(joined["group_id"], group_id)
        return alice, bob, group_id

    def test_two_member_group_encrypt_decrypt_both_ways(self) -> None:
        alice, bob, group_id = self.two_member_group()
        self.assertEqual(
            bob.decrypt(group_id, alice.encrypt(group_id, b"hello bob")),
            b"hello bob",
        )
        self.assertEqual(
            alice.decrypt(group_id, bob.encrypt(group_id, b"hello alice")),
            b"hello alice",
        )

    def test_tampered_ciphertext_is_rejected(self) -> None:
        alice, bob, group_id = self.two_member_group()
        ciphertext = bytearray(base64.b64decode(alice.encrypt(group_id, b"tamper me")))
        ciphertext[-1] ^= 0xFF
        with self.assertRaises(MlsSidecarError):
            bob.decrypt(group_id, base64.b64encode(ciphertext).decode("ascii"))
        # A valid message still decrypts afterwards: the rejection is not fatal.
        self.assertEqual(
            bob.decrypt(group_id, alice.encrypt(group_id, b"still fine")),
            b"still fine",
        )


if __name__ == "__main__":
    unittest.main()
