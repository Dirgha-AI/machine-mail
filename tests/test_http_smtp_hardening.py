#!/usr/bin/env python3
"""
Hardening Regression Suite for the Loopback HTTP/JMAP and SMTP Bridges
=====================================================================
Verifies that `postboxd.bridges` bounds request bodies, validates Blossom content
hashes, and enforces the SMTP message/recipient limits without breaking valid flows:

  1. HTTP: oversized JSON body -> 413; oversized Blossom blob body -> 413.
  2. `/blossom/<hash>`: traversal attempts ('..%2F', 'a/b', backslash) -> 400/404,
     while a valid 64-hex (and blake3:-prefixed) hash still pulls the blob.
  3. SMTP: a 101st recipient -> 452; a message over 10 MiB -> 552.
"""

from __future__ import annotations

import http.client
import json
import smtplib
import sys
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from postboxd.bridges import (
    MAX_BLOB_REQUEST_BYTES,
    MAX_JSON_REQUEST_BYTES,
    MAX_SMTP_MESSAGE_BYTES,
    LoopbackJMAPServer,
    LoopbackSMTPServer,
)
from postboxd.crypto_hal import sha256_hex
from postboxd.teams import PostboxNode, ServerlessOrgMesh


def _mesh() -> ServerlessOrgMesh:
    mesh = ServerlessOrgMesh(org_domain="dirgha.mail")
    mesh.register_node(PostboxNode("worker-01", "dirgha.mail", "TPM2.0", role="server"))
    return mesh


class TestHTTPBodyLimits(unittest.TestCase):
    def setUp(self) -> None:
        self.mesh = _mesh()
        self.server = LoopbackJMAPServer(self.mesh, "127.0.0.1", 0)
        self.host, self.port = self.server.start()

    def tearDown(self) -> None:
        self.server.stop()

    def _request_with_declared_length(
        self, method: str, path: str, declared_length: int
    ) -> tuple[int, dict]:
        """Sends headers whose Content-Length exceeds the limit but no body bytes.

        The server must reject from the header alone, so nothing is ever read.
        """
        conn = http.client.HTTPConnection(self.host, self.port, timeout=10)
        try:
            conn.putrequest(method, path)
            conn.putheader("Content-Type", "application/json")
            conn.putheader("Content-Length", str(declared_length))
            conn.endheaders()
            resp = conn.getresponse()
            payload = json.loads(resp.read().decode("utf-8"))
            return resp.status, payload
        finally:
            conn.close()

    def test_oversize_json_body_rejected_with_413(self) -> None:
        status, payload = self._request_with_declared_length(
            "POST", "/api/v1/dispatch", MAX_JSON_REQUEST_BYTES + 1
        )
        self.assertEqual(status, 413)
        self.assertIn("error", payload)
        self.assertEqual(payload["limit_bytes"], MAX_JSON_REQUEST_BYTES)

    def test_oversize_blob_body_rejected_with_413(self) -> None:
        status, payload = self._request_with_declared_length(
            "PUT", "/upload", MAX_BLOB_REQUEST_BYTES + 1
        )
        self.assertEqual(status, 413)
        self.assertIn("error", payload)
        self.assertEqual(payload["limit_bytes"], MAX_BLOB_REQUEST_BYTES)


class TestBlossomPathSanitisation(unittest.TestCase):
    def setUp(self) -> None:
        self.mesh = _mesh()
        self.server = LoopbackJMAPServer(self.mesh, "127.0.0.1", 0)
        self.host, self.port = self.server.start()

    def tearDown(self) -> None:
        self.server.stop()

    def _get(self, path: str) -> tuple[int, dict]:
        try:
            with urllib.request.urlopen(f"http://{self.host}:{self.port}{path}", timeout=10) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_traversal_attempts_on_blossom_are_rejected(self) -> None:
        for path in (
            "/blossom/..%2F..%2Fetc%2Fpasswd",
            "/blossom/a/b",
            "/blossom/a%5Cb",
            "/blossom/..",
            "/blossom/%2e%2e%2fsecret",
        ):
            with self.subTest(path=path):
                status, payload = self._get(path)
                self.assertIn(status, (400, 404))
                self.assertIn("error", payload)

    def test_valid_64_hex_blossom_pull_still_works(self) -> None:
        enc_json = json.dumps({"v": 1, "ciphertext": "deadbeef" * 8})
        content_hash = f"blake3:{sha256_hex(enc_json)}"
        record = {
            "content_hash": content_hash,
            "mime_type": "application/octet-stream",
            "size_bytes": 16,
            "encrypted_json": enc_json,
            "transport_uri": f"iroh://testnode/{content_hash}",
            "filename": "probe.bin",
        }
        up_req = urllib.request.Request(
            f"http://{self.host}:{self.port}/upload",
            data=json.dumps(record).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="PUT",
        )
        with urllib.request.urlopen(up_req, timeout=10) as resp:
            upload = json.loads(resp.read().decode("utf-8"))
        self.assertEqual(upload["status"], "BLOSSOM_UPLOADED")

        hex_hash = content_hash.split(":", 1)[1]
        for accepted in (hex_hash, content_hash):
            with self.subTest(hash=accepted):
                with urllib.request.urlopen(
                    f"http://{self.host}:{self.port}/blossom/{accepted}", timeout=10
                ) as resp:
                    pulled = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(pulled["content_hash"], content_hash)
                self.assertEqual(pulled["encrypted_json"], enc_json)


class TestSMTPHardening(unittest.TestCase):
    def setUp(self) -> None:
        self.mesh = _mesh()
        self.server = LoopbackSMTPServer(self.mesh, "127.0.0.1", 0)
        self.host, self.port = self.server.start()

    def tearDown(self) -> None:
        self.server.stop()

    def test_recipient_flood_gets_452(self) -> None:
        with smtplib.SMTP(self.host, self.port, timeout=10) as client:
            client.ehlo()
            code, _ = client.mail("sender@dirgha.mail")
            self.assertEqual(code, 250)
            codes = [client.rcpt(f"user{i:03d}@dirgha.mail")[0] for i in range(101)]
        self.assertEqual(codes[:100], [250] * 100)
        self.assertEqual(codes[100], 452)

    def test_oversize_message_gets_552(self) -> None:
        oversize_body = "X" * (MAX_SMTP_MESSAGE_BYTES + 1024)
        with smtplib.SMTP(self.host, self.port, timeout=30) as client:
            with self.assertRaises(smtplib.SMTPDataError) as ctx:
                client.sendmail("sender@dirgha.mail", ["worker-01@dirgha.mail"], oversize_body)
        self.assertEqual(ctx.exception.smtp_code, 552)


if __name__ == "__main__":
    unittest.main()
