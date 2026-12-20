"""Transport extras: loopback relay roundtrip, Nostr relay transport, optional iroh
(simulated absent with the project's documented ``sys.modules`` pattern), the
content-addressed blob store with a Blossom mirror stub, and the default factory."""
from __future__ import annotations

import json
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from postboxd.crypto_hal import HardwareEnclaveHAL, compute_event_id, curve_sign
from postboxd.nostr_relay import LocalNostrRelayServer, NostrRelayClient
from postboxd.transport import (
    BlobTransport,
    IrohTransport,
    LoopbackRelayTransport,
    NostrRelayTransport,
    TransportUnavailable,
    get_default_transport,
)


def _new_hal(label: str) -> HardwareEnclaveHAL:
    return HardwareEnclaveHAL(handle=f"transport-{label}", enclave_profile="TPM2.0", org_domain="dirgha.mail")


def _signed_event(hal: HardwareEnclaveHAL, kind: int = 1059, content: str = "sealed") -> dict:
    ev = {
        "pubkey": hal.nostr_pub_hex,
        "created_at": 1_700_000_000,
        "kind": kind,
        "tags": [["p", "ab" * 32]],
        "content": content,
    }
    ev["id"] = compute_event_id(ev)
    ev["sig"] = curve_sign(hal._nostr_priv, ev["id"], "secp256k1")
    return ev


class TestLoopbackRelayTransport(unittest.TestCase):
    def setUp(self) -> None:
        self.hal = _new_hal("loopback")

    def test_send_receive_roundtrip(self) -> None:
        with LoopbackRelayTransport() as transport:
            ev = _signed_event(self.hal)
            receipt = transport.send(ev)
            self.assertTrue(receipt["ok"], receipt["reason"])
            self.assertEqual(receipt["id"], ev["id"])
            self.assertEqual(receipt["transport"], "loopback")
            self.assertEqual([e["id"] for e in transport.receive()], [ev["id"]])

    def test_unsigned_envelope_rejected_not_faked(self) -> None:
        with LoopbackRelayTransport() as transport:
            receipt = transport.send({"id": "not-an-event"})
            self.assertFalse(receipt["ok"])
            self.assertIn("invalid", receipt["reason"])

    def test_close_is_idempotent(self) -> None:
        transport = LoopbackRelayTransport()
        transport.close()
        transport.close()


class TestNostrRelayTransport(unittest.TestCase):
    def setUp(self) -> None:
        self.relay = LocalNostrRelayServer("127.0.0.1", 0)
        self.host, self.port = self.relay.start()
        self.hal = _new_hal("nostr")

    def tearDown(self) -> None:
        self.relay.stop()

    def test_url_parsing(self) -> None:
        ws = NostrRelayTransport(f"ws://{self.host}:{self.port}")
        self.assertEqual((ws.host, ws.port, ws.scheme), (self.host, self.port, "ws"))
        tcp = NostrRelayTransport(f"tcp://{self.host}:{self.port}")
        self.assertEqual((tcp.host, tcp.port, tcp.scheme), (self.host, self.port, "tcp"))
        bare = NostrRelayTransport(f"{self.host}:{self.port}")
        self.assertEqual((bare.host, bare.port), (self.host, self.port))
        for transport in (ws, tcp, bare):
            transport.close()

    def test_send_and_receive_against_local_relay(self) -> None:
        url = f"ws://{self.host}:{self.port}"
        with NostrRelayTransport(url) as transport:
            ev = _signed_event(self.hal)
            receipt = transport.send(ev)
            self.assertTrue(receipt["ok"], receipt["reason"])
            self.assertEqual(receipt["relay"], url)
            got = transport.receive({"kinds": [1059]})
            self.assertEqual([e["id"] for e in got], [ev["id"]])


class TestIrohTransportIsOptional(unittest.TestCase):
    def test_module_import_never_pulls_iroh(self) -> None:
        import postboxd.transport as transport_mod

        self.assertFalse(hasattr(transport_mod, "iroh"))

    def test_missing_extra_raises_transport_unavailable(self) -> None:
        with mock.patch.dict(sys.modules, {"iroh": None}):
            with self.assertRaises(TransportUnavailable) as ctx:
                IrohTransport()
        self.assertIn("pip install iroh", str(ctx.exception))

    def test_available_reflects_absence(self) -> None:
        with mock.patch.dict(sys.modules, {"iroh": None}):
            self.assertFalse(IrohTransport.available())


class TestBlobTransport(unittest.TestCase):
    def test_blob_store_roundtrip(self) -> None:
        transport = BlobTransport()
        try:
            payload = b"\x00 binary attachment \xff"
            tag = transport.put(payload, mime_type="application/octet-stream", filename="x.bin")
            self.assertEqual(tag[0], "attachment")
            self.assertEqual(tag[6], "x.bin")
            self.assertEqual(transport.fetch(tag[1], tag[5]), payload)
        finally:
            transport.close()

    def test_send_serialises_envelope_and_receive_is_pull_only(self) -> None:
        transport = BlobTransport()
        try:
            receipt = transport.send({"kind": 1059, "content": "hello"})
            self.assertTrue(receipt["ok"])
            self.assertEqual(transport.receive(), [])
            raw = transport.fetch(receipt["content_hash"], receipt["attachment"][5])
            self.assertEqual(json.loads(raw), {"content": "hello", "kind": 1059})
        finally:
            transport.close()

    def test_mirror_requires_blossom_configuration(self) -> None:
        with mock.patch.dict(os.environ, {"BLOSSOM_SERVER_URL": ""}):
            transport = BlobTransport()
        try:
            tag = transport.put(b"x")
            with self.assertRaises(TransportUnavailable):
                transport.mirror(tag[1])
        finally:
            transport.close()

    def test_blossom_url_is_read_from_environment(self) -> None:
        with mock.patch.dict(os.environ, {"BLOSSOM_SERVER_URL": "http://127.0.0.1:9"}):
            transport = BlobTransport()
        try:
            self.assertEqual(transport.blossom_url, "http://127.0.0.1:9")
        finally:
            transport.close()


class _BlossomStubHandler(BaseHTTPRequestHandler):
    uploads: list[dict] = []

    def do_PUT(self) -> None:  # noqa: N802 - http.server API
        length = int(self.headers.get("Content-Length", 0))
        _BlossomStubHandler.uploads.append(json.loads(self.rfile.read(length)))
        body = json.dumps({"status": "ok"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: object) -> None:
        pass


class TestBlossomMirror(unittest.TestCase):
    def setUp(self) -> None:
        _BlossomStubHandler.uploads = []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _BlossomStubHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        host, port = self.server.server_address
        self.url = f"http://{host}:{port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def test_mirror_pushes_encrypted_blob_to_blossom(self) -> None:
        transport = BlobTransport(blossom_url=self.url)
        try:
            tag = transport.put(b"mirror me", filename="m.bin")
            reply = transport.mirror(tag[1])
            self.assertEqual(reply, {"status": "ok"})
            self.assertEqual(len(_BlossomStubHandler.uploads), 1)
            self.assertEqual(_BlossomStubHandler.uploads[0]["content_hash"], tag[1])
        finally:
            transport.close()


class TestDefaultTransportFactory(unittest.TestCase):
    def test_default_with_nothing_configured_is_loopback(self) -> None:
        transport = get_default_transport(None)
        self.assertIsInstance(transport, LoopbackRelayTransport)
        transport.close()

    def test_relay_url_string_selects_nostr(self) -> None:
        transport = get_default_transport("ws://127.0.0.1:7777")
        self.assertIsInstance(transport, NostrRelayTransport)
        transport.close()

    def test_existing_transport_passes_through(self) -> None:
        transport = LoopbackRelayTransport()
        try:
            self.assertIs(get_default_transport(transport), transport)
        finally:
            transport.close()

    def test_local_relay_wraps_loopback_without_owning_it(self) -> None:
        relay = LocalNostrRelayServer("127.0.0.1", 0)
        relay.start()
        try:
            transport = get_default_transport(relay)
            self.assertIsInstance(transport, LoopbackRelayTransport)
            transport.close()  # must not stop the caller-owned relay
            self.assertEqual(NostrRelayClient(relay.host, relay.port).query("probe", {}), [])
        finally:
            relay.stop()


if __name__ == "__main__":
    unittest.main()
