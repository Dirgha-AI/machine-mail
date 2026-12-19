"""Transport truth (MM6): capability registry honesty labels, Blossom hash
verification, the Reticulum sidecar mock, the Meshtastic mock device, BLE courier
dedupe/TTL, clean skips for optional binaries and the ``postbox transports`` CLI.

Every external boundary is injected; no optional transport stack is imported.
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import struct
import subprocess
import sys
import threading
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from postboxd.transport_adapters import (
    BLEFrameError,
    BLECourier,
    BlossomBlobAdapter,
    MeshtasticAdapter,
    MeshtasticFrameError,
    ReticulumSidecarAdapter,
    SidecarProtocolError,
)
from postboxd.transport_registry import (
    HonestyLabel,
    TransportCapability,
    TransportRegistry,
    build_transport_registry,
    default_transport_registry,
    module_available,
    normalize_honesty,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
ALL_KEYS = {
    "nostr-relay",
    "iroh",
    "blossom",
    "reticulum-sidecar",
    "meshtastic",
    "ble-courier",
}


# ---------------------------------------------------------------------------
# Registry: labels, invariants, probes
# ---------------------------------------------------------------------------


class TestHonestyLabels(unittest.TestCase):
    def test_normalize_accepts_enum_and_string(self) -> None:
        self.assertIs(normalize_honesty("REAL"), HonestyLabel.REAL)
        self.assertIs(normalize_honesty(HonestyLabel.MOCK), HonestyLabel.MOCK)

    def test_normalize_rejects_unknown(self) -> None:
        with self.assertRaises(ValueError) as ctx:
            normalize_honesty("probably")
        self.assertIn("allowed", str(ctx.exception))

    def test_capability_rejects_available_with_unavailable_label(self) -> None:
        with self.assertRaises(ValueError):
            TransportCapability(
                key="x", honesty=HonestyLabel.UNAVAILABLE, available=True, detail=""
            )

    def test_capability_rejects_unavailable_with_real_label(self) -> None:
        with self.assertRaises(ValueError):
            TransportCapability(key="x", honesty=HonestyLabel.REAL, available=False, detail="")

    def test_capability_rejects_bad_license_status(self) -> None:
        with self.assertRaises(ValueError):
            TransportCapability(
                key="x",
                honesty=HonestyLabel.REAL,
                available=True,
                detail="",
                license_status="copyleft",
            )

    def test_registry_rejects_duplicate_keys(self) -> None:
        cap = TransportCapability(key="x", honesty=HonestyLabel.REAL, available=True, detail="")
        with self.assertRaises(ValueError):
            TransportRegistry([cap, cap])

    def test_registry_lookup_and_rendering(self) -> None:
        registry = build_transport_registry()
        with self.assertRaises(KeyError):
            registry.get("nope")
        lines = registry.render_lines()
        self.assertEqual(len(lines), len(ALL_KEYS))
        self.assertTrue(any("nostr-relay" in line and "real" in line for line in lines))


class TestDefaultRegistry(unittest.TestCase):
    def test_covers_every_required_transport(self) -> None:
        registry = default_transport_registry()
        self.assertEqual({cap.key for cap in registry}, ALL_KEYS)
        self.assertEqual(len(registry), len(ALL_KEYS))

    def test_nostr_relay_is_real_and_available(self) -> None:
        cap = default_transport_registry().get("nostr-relay")
        self.assertIs(cap.honesty, HonestyLabel.REAL)
        self.assertTrue(cap.available)
        self.assertEqual(cap.license_status, "permissive")

    def test_iroh_absent_is_unavailable_not_a_failure(self) -> None:
        with mock.patch.dict(sys.modules, {"iroh": None}):
            cap = build_transport_registry().get("iroh")
        self.assertEqual(cap.honesty, HonestyLabel.UNAVAILABLE)
        self.assertFalse(cap.available)
        self.assertEqual(cap.extra, "iroh")
        self.assertIn("not installed", cap.detail)

    def test_iroh_present_is_simulated_streams_only(self) -> None:
        with mock.patch.dict(sys.modules, {"iroh": mock.MagicMock()}):
            cap = build_transport_registry().get("iroh")
        self.assertEqual(cap.honesty, HonestyLabel.SIMULATED)
        self.assertTrue(cap.available)
        self.assertIn("dial()/accept()", cap.detail)

    def test_iroh_explicit_probe_overrides_import_state(self) -> None:
        with mock.patch.dict(sys.modules, {"iroh": None}):
            cap = build_transport_registry(iroh_available=True).get("iroh")
        self.assertEqual(cap.honesty, HonestyLabel.SIMULATED)

    def test_blossom_without_url_is_unavailable(self) -> None:
        cap = build_transport_registry(blossom_url=None).get("blossom")
        self.assertEqual(cap.honesty, HonestyLabel.UNAVAILABLE)
        self.assertIn("BLOSSOM_SERVER_URL", cap.detail)

    def test_blossom_with_url_is_real(self) -> None:
        cap = build_transport_registry(blossom_url="http://127.0.0.1:9").get("blossom")
        self.assertEqual(cap.honesty, HonestyLabel.REAL)
        self.assertTrue(cap.available)
        self.assertIn("http://127.0.0.1:9", cap.detail)

    def test_module_available_matches_sys_modules_semantics(self) -> None:
        with mock.patch.dict(sys.modules, {"definitely_absent_module_xyz": None}):
            self.assertFalse(module_available("definitely_absent_module_xyz"))
        with mock.patch.dict(sys.modules, {"stub_module_xyz": mock.MagicMock()}):
            self.assertTrue(module_available("stub_module_xyz"))

    def test_to_dict_is_json_serialisable(self) -> None:
        payload = default_transport_registry().to_dict()
        self.assertEqual(json.loads(json.dumps(payload)), payload)
        for entry in payload:
            self.assertIn(entry["honesty"], {"real", "simulated", "mock", "unavailable"})


class TestInjectedBoundaryRegistry(unittest.TestCase):
    def test_no_boundary_means_unavailable_with_license_boundary(self) -> None:
        registry = build_transport_registry()
        self.assertEqual(registry.get("reticulum-sidecar").license_status, "not-bundled")
        self.assertEqual(registry.get("meshtastic").license_status, "not-bundled")
        self.assertEqual(registry.get("ble-courier").license_status, "injectable-only")
        for key in ("reticulum-sidecar", "meshtastic", "ble-courier"):
            self.assertEqual(registry.get(key).honesty, HonestyLabel.UNAVAILABLE)

    def test_injected_boundary_defaults_to_simulated(self) -> None:
        boundary = object()
        registry = build_transport_registry(
            reticulum_sidecar=boundary, meshtastic_boundary=boundary, ble_gatt=boundary
        )
        for key in ("reticulum-sidecar", "meshtastic", "ble-courier"):
            self.assertEqual(registry.get(key).honesty, HonestyLabel.SIMULATED)
            self.assertTrue(registry.get(key).available)

    def test_injected_boundary_can_declare_mock(self) -> None:
        class _MockBoundary:
            honesty = "mock"

        registry = build_transport_registry(reticulum_sidecar=_MockBoundary())
        self.assertEqual(registry.get("reticulum-sidecar").honesty, HonestyLabel.MOCK)

    def test_injected_boundary_can_declare_unavailable(self) -> None:
        class _DeadBoundary:
            honesty = "unavailable"

        cap = build_transport_registry(meshtastic_boundary=_DeadBoundary()).get("meshtastic")
        self.assertEqual(cap.honesty, HonestyLabel.UNAVAILABLE)
        self.assertFalse(cap.available)

    def test_injected_boundary_with_unknown_label_is_rejected(self) -> None:
        class _BadBoundary:
            honesty = "definitely"

        with self.assertRaises(ValueError):
            build_transport_registry(ble_gatt=_BadBoundary())


# ---------------------------------------------------------------------------
# Blossom: HTTP upload/download with content-hash verification
# ---------------------------------------------------------------------------


class _BlossomHandler(BaseHTTPRequestHandler):
    blobs: dict[str, bytes] = {}
    tamper: set[str] = set()
    uploads: list[bytes] = []

    def do_PUT(self) -> None:  # noqa: N802 - http.server API
        length = int(self.headers.get("Content-Length", 0))
        data = self.rfile.read(length)
        digest = hashlib.sha256(data).hexdigest()
        type(self).blobs[digest] = data
        type(self).uploads.append(data)
        body = json.dumps({"sha256": digest, "url": f"/{digest}"}).encode()
        self._reply(200, body)

    def do_GET(self) -> None:  # noqa: N802 - http.server API
        digest = self.path.strip("/")
        data = type(self).blobs.get(digest)
        if data is None:
            self._reply(404, b"missing")
            return
        if digest in type(self).tamper:
            data = b"tampered bytes"
        self._reply(200, data)

    def _reply(self, code: int, body: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: object) -> None:
        pass


class _FakeResponse:
    def __init__(self, body: bytes) -> None:
        self._body = body
        self.headers: dict[str, str] = {}

    def read(self, size: int = -1) -> bytes:
        return self._body if size is None or size < 0 else self._body[:size]

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *exc: object) -> bool:
        return False


class TestBlossomBlobAdapter(unittest.TestCase):
    def setUp(self) -> None:
        _BlossomHandler.blobs = {}
        _BlossomHandler.tamper = set()
        _BlossomHandler.uploads = []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _BlossomHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        host, port = self.server.server_address
        self.url = f"http://{host}:{port}"
        self.adapter = BlossomBlobAdapter(self.url)

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def test_upload_then_download_verifies_hash(self) -> None:
        payload = b"blossom blob \x00\xff"
        receipt = self.adapter.upload(payload, mime_type="application/octet-stream")
        expected = hashlib.sha256(payload).hexdigest()
        self.assertEqual(receipt["sha256"], expected)
        self.assertEqual(receipt["url"], f"{self.url}/{expected}")
        self.assertEqual(_BlossomHandler.uploads, [payload])
        self.assertEqual(self.adapter.download(expected), payload)

    def test_download_accepts_sha256_prefix_and_case(self) -> None:
        payload = b"prefixed"
        digest = self.adapter.upload(payload)["sha256"]
        self.assertEqual(self.adapter.download("sha256:" + digest.upper()), payload)

    def test_download_rejects_tampered_body(self) -> None:
        payload = b"original"
        digest = self.adapter.upload(payload)["sha256"]
        _BlossomHandler.tamper.add(digest)
        with self.assertRaises(ValueError) as ctx:
            self.adapter.download(digest)
        self.assertIn("verification failed", str(ctx.exception))

    def test_download_enforces_max_bytes(self) -> None:
        digest = self.adapter.upload(b"x" * 100)["sha256"]
        with self.assertRaises(ValueError):
            self.adapter.download(digest, max_bytes=10)

    def test_download_rejects_non_sha256_address(self) -> None:
        with self.assertRaises(ValueError):
            self.adapter.download("blake3:" + "00" * 32)

    def test_upload_rejects_lying_descriptor(self) -> None:
        def opener(request: object, timeout: float | None = None) -> _FakeResponse:
            return _FakeResponse(json.dumps({"sha256": "00" * 32}).encode())

        adapter = BlossomBlobAdapter(self.url, opener=opener)
        with self.assertRaises(ValueError) as ctx:
            adapter.upload(b"data")
        self.assertIn("mismatch", str(ctx.exception))

    def test_upload_accepts_descriptor_without_hash(self) -> None:
        def opener(request: object, timeout: float | None = None) -> _FakeResponse:
            return _FakeResponse(b"")

        adapter = BlossomBlobAdapter(self.url, opener=opener)
        receipt = adapter.upload(b"data")
        self.assertEqual(receipt["sha256"], hashlib.sha256(b"data").hexdigest())
        self.assertEqual(receipt["descriptor"], {})

    def test_constructor_rejects_non_http_url(self) -> None:
        with self.assertRaises(ValueError):
            BlossomBlobAdapter("ftp://example.org")


# ---------------------------------------------------------------------------
# Reticulum sidecar mock
# ---------------------------------------------------------------------------


class _MockReticulumSidecar:
    """In-memory sidecar speaking the documented JSON-lines protocol."""

    honesty = "mock"

    def __init__(self) -> None:
        self._outbox: list[bytes] = []
        self.requests: list[dict] = []
        self.messages: list[dict] = []
        self.closed = False
        self.fail_next: str | None = None
        self.event_first: dict | None = None
        self.raw_override: bytes | None = None

    def write(self, data: bytes) -> int:
        for line in data.decode("utf-8").splitlines():
            request = json.loads(line)
            self.requests.append(request)
            if self.event_first is not None:
                self._outbox.append(json.dumps(self.event_first).encode() + b"\n")
                self.event_first = None
            if self.raw_override is not None:
                self._outbox.append(self.raw_override)
                self.raw_override = None
                continue
            if self.fail_next is not None:
                reply = {"v": 1, "id": request["id"], "ok": False, "error": self.fail_next}
                self.fail_next = None
            elif request["op"] == "status":
                reply = {"v": 1, "id": request["id"], "ok": True, "link": "up", "peers": 2}
            elif request["op"] == "send":
                reply = {"v": 1, "id": request["id"], "ok": True, "message_id": "m-1"}
            elif request["op"] == "recv":
                reply = {"v": 1, "id": request["id"], "ok": True, "messages": self.messages}
                self.messages = []
            else:
                reply = {"v": 1, "id": request["id"], "ok": False, "error": "unknown op"}
            self._outbox.append(json.dumps(reply).encode() + b"\n")
        return len(data)

    def readline(self) -> bytes:
        return self._outbox.pop(0) if self._outbox else b""

    def close(self) -> None:
        self.closed = True


class TestReticulumSidecar(unittest.TestCase):
    def setUp(self) -> None:
        self.sidecar = _MockReticulumSidecar()
        self.adapter = ReticulumSidecarAdapter(self.sidecar)

    def tearDown(self) -> None:
        self.adapter.close()

    def test_status(self) -> None:
        self.assertEqual(self.adapter.status(), {"link": "up", "peers": 2})
        self.assertEqual(self.sidecar.requests[0]["op"], "status")

    def test_send_base64_payload_and_receipt(self) -> None:
        receipt = self.adapter.send({"id": "evt-1", "destination": "abc", "content": "hi"})
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["id"], "m-1")
        request = self.sidecar.requests[0]
        self.assertEqual(request["destination"], "abc")
        self.assertEqual(
            json.loads(base64.b64decode(request["payload_b64"])), {"destination": "abc", "id": "evt-1", "content": "hi"}
        )

    def test_receive_decodes_payload(self) -> None:
        self.sidecar.messages = [
            {"from": "peer", "payload_b64": base64.b64encode(b"hello").decode()}
        ]
        messages = self.adapter.receive()
        self.assertEqual(messages, [{"from": "peer", "payload_bytes": b"hello"}])

    def test_sidecar_error_is_raised(self) -> None:
        self.sidecar.fail_next = "link down"
        with self.assertRaises(SidecarProtocolError) as ctx:
            self.adapter.status()
        self.assertIn("link down", str(ctx.exception))

    def test_unsolicited_event_is_queued_not_returned_as_answer(self) -> None:
        self.sidecar.event_first = {"event": "peer_up", "peer": "abc"}
        status = self.adapter.status()
        self.assertEqual(status["link"], "up")
        self.assertEqual(self.adapter.drain_events(), [{"event": "peer_up", "peer": "abc"}])
        self.assertEqual(self.adapter.drain_events(), [])

    def test_malformed_json_is_a_protocol_error(self) -> None:
        self.sidecar.raw_override = b"this is not json\n"
        with self.assertRaises(SidecarProtocolError):
            self.adapter.status()

    def test_closed_sidecar_is_a_protocol_error(self) -> None:
        sidecar = _MockReticulumSidecar()
        adapter = ReticulumSidecarAdapter(sidecar)
        # Drain nothing: the sidecar answers, then close it and ask again.
        adapter.status()
        sidecar.close()
        sidecar.write = lambda data: len(data)  # type: ignore[method-assign]
        sidecar._outbox.clear()
        with self.assertRaises(SidecarProtocolError):
            adapter.status()

    def test_close_is_idempotent_and_closes_boundary(self) -> None:
        self.adapter.close()
        self.adapter.close()
        self.assertTrue(self.sidecar.closed)

    def test_boundary_without_protocol_methods_is_rejected(self) -> None:
        with self.assertRaises(TypeError):
            ReticulumSidecarAdapter(object())


# ---------------------------------------------------------------------------
# Meshtastic mock device
# ---------------------------------------------------------------------------


class _MockMeshtasticDevice:
    """In-memory serial/TCP boundary answering the thin JSON client protocol."""

    honesty = "mock"

    def __init__(self) -> None:
        self._inbound = bytearray()
        self._outbound = bytearray()
        self.sent: list[dict] = []
        self.closed = False

    def write(self, data: bytes) -> int:
        self._inbound.extend(data)
        while len(self._inbound) >= 4:
            (length,) = struct.unpack(">I", bytes(self._inbound[:4]))
            if len(self._inbound) < 4 + length:
                break
            body = bytes(self._inbound[4 : 4 + length])
            del self._inbound[: 4 + length]
            message = json.loads(body)
            self.sent.append(message)
            self._handle(message)
        return len(data)

    def _handle(self, message: dict) -> None:
        if message["type"] == "get_device_info":
            self._push({"type": "device_info", "id": "!mock", "firmware": "0.0-mock"})
        elif message["type"] == "send_text":
            self._push({"type": "text_ack", "packet_id": message["packet_id"], "text": message["text"]})

    def _push(self, message: dict) -> None:
        body = json.dumps(message).encode()
        self._outbound.extend(struct.pack(">I", len(body)) + body)

    def read(self, size: int) -> bytes:
        chunk = bytes(self._outbound[:size])
        del self._outbound[:size]
        return chunk

    def close(self) -> None:
        self.closed = True


class _RawBoundary:
    def __init__(self, data: bytes = b"") -> None:
        self._data = bytearray(data)
        self.closed = False

    def read(self, size: int) -> bytes:
        chunk = bytes(self._data[:size])
        del self._data[:size]
        return chunk

    def write(self, data: bytes) -> int:
        return len(data)

    def close(self) -> None:
        self.closed = True


class TestMeshtasticAdapter(unittest.TestCase):
    def setUp(self) -> None:
        self.device = _MockMeshtasticDevice()
        self.adapter = MeshtasticAdapter(self.device)

    def tearDown(self) -> None:
        self.adapter.close()

    def test_device_info_handshake(self) -> None:
        info = self.adapter.device_info()
        self.assertEqual(info["firmware"], "0.0-mock")
        self.assertEqual(self.device.sent[0], {"type": "get_device_info"})

    def test_send_text_and_receive_ack(self) -> None:
        receipt = self.adapter.send_text("hello", destination="!peer", channel=2)
        self.assertTrue(receipt["ok"])
        self.assertEqual(len(receipt["id"]), 8)
        frames = self.adapter.receive()
        self.assertEqual(frames[0]["type"], "text_ack")
        self.assertEqual(frames[0]["packet_id"], receipt["id"])
        self.assertEqual(frames[0]["text"], "hello")
        self.assertEqual(self.device.sent[0]["to"], "!peer")
        self.assertEqual(self.device.sent[0]["channel"], 2)

    def test_send_envelope_uses_text_field(self) -> None:
        receipt = self.adapter.send({"id": "env-1", "text": "short", "destination": "!x"})
        self.assertEqual(receipt["id"], "env-1")

    def test_send_envelope_without_text_is_json(self) -> None:
        receipt = self.adapter.send({"kind": 1401, "content": "payload"})
        self.assertTrue(receipt["ok"])
        sent = self.device.sent[0]
        self.assertEqual(json.loads(sent["text"]), {"content": "payload", "kind": 1401})

    def test_oversized_declared_frame_is_rejected(self) -> None:
        boundary = _RawBoundary(struct.pack(">I", 10_000) + b"{}")
        adapter = MeshtasticAdapter(boundary, max_frame_bytes=1024)
        with self.assertRaises(MeshtasticFrameError):
            adapter.receive()

    def test_truncated_frame_stays_buffered_until_complete(self) -> None:
        body = json.dumps({"type": "note"}).encode()
        frame = struct.pack(">I", len(body)) + body
        boundary = _RawBoundary(frame[:6])
        adapter = MeshtasticAdapter(boundary)
        self.assertEqual(adapter.receive(), [])
        boundary._data.extend(frame[6:])
        self.assertEqual(adapter.receive(), [{"type": "note"}])

    def test_closed_adapter_refuses_io(self) -> None:
        self.adapter.close()
        self.adapter.close()
        self.assertTrue(self.device.closed)
        with self.assertRaises(RuntimeError):
            self.adapter.receive()
        with self.assertRaises(RuntimeError):
            self.adapter.send_text("late")

    def test_boundary_without_io_is_rejected(self) -> None:
        with self.assertRaises(TypeError):
            MeshtasticAdapter(object())


# ---------------------------------------------------------------------------
# BLE courier: dedupe, TTL, fragmentation, copy budget
# ---------------------------------------------------------------------------


class _FakeClock:
    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class _MockGatt:
    honesty = "mock"

    def __init__(self) -> None:
        self.inbound: list[bytes] = []
        self.writes: list[tuple[str, bytes]] = []
        self.closed = False

    def write(self, characteristic: str, data: bytes) -> None:
        self.writes.append((characteristic, bytes(data)))

    def read(self, characteristic: str) -> bytes:
        return self.inbound.pop(0) if self.inbound else b""

    def close(self) -> None:
        self.closed = True


class TestBLECourier(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = _FakeClock()
        self.gatt = _MockGatt()
        self.courier = BLECourier(self.gatt, clock=self.clock, mtu=100)

    def _frames_from(self, payload: bytes, *, ttl: int = 60, copies: int = 1) -> list[bytes]:
        sender = BLECourier(_MockGatt(), clock=self.clock, mtu=100)
        sender.enqueue(payload, ttl=ttl, copies=copies)
        sender.forward()
        return [data for _, data in sender.gatt.writes]

    def test_fragment_reassembly_roundtrip(self) -> None:
        payload = bytes(range(256)) * 4  # 1024 bytes -> many fragments at mtu=100
        frames = self._frames_from(payload)
        self.assertGreater(len(frames), 1)
        for frame in frames:
            self.courier.ingest(frame)
        self.assertEqual(self.courier.spool_size(), 1)
        message_id = self.courier.spooled_ids[0]
        self.assertEqual(self.courier._spool[message_id].payload, payload)

    def test_duplicate_fragments_deliver_once(self) -> None:
        frames = self._frames_from(b"hello courier")
        first = self.courier.ingest(frames[0])
        second = self.courier.ingest(frames[0])
        self.assertEqual(first["status"], "accepted")
        self.assertEqual(second["status"], "duplicate_fragment")
        self.assertEqual(self.courier.spool_size(), 1)
        self.assertEqual(self.courier.stats["duplicates"], 1)

    def test_ttl_expiry_drops_before_forward(self) -> None:
        frames = self._frames_from(b"short lived", ttl=2)
        self.courier.ingest(frames[0])
        self.clock.advance(5)
        result = self.courier.forward()
        self.assertEqual(self.courier.spool_size(), 0)
        self.assertEqual(self.gatt.writes, [])
        self.assertEqual(result["expired"], 1)
        self.assertGreaterEqual(self.courier.stats["expired"], 1)

    def test_zero_ttl_is_expired_on_ingest(self) -> None:
        payload = b"dead on arrival"
        identifier = hashlib.sha256(payload).digest()[:16]
        frame = (
            BLECourier.HEADER.pack(
                BLECourier.MAGIC, BLECourier.VERSION, 0, identifier, 0, 1, len(payload)
            )
            + payload
        )
        result = self.courier.ingest(frame)
        self.assertEqual(result["status"], "expired")
        self.assertEqual(self.courier.spool_size(), 0)

    def test_copy_budget_decrements_per_forward(self) -> None:
        self.courier.enqueue(b"spray", ttl=60, copies=2)
        self.courier.forward()
        self.assertEqual(self.courier.spool_size(), 1)
        self.courier.forward()
        self.assertEqual(self.courier.spool_size(), 0)
        self.assertEqual(len(self.gatt.writes), 2)

    def test_encounter_forwards_then_ingests(self) -> None:
        sender = BLECourier(_MockGatt(), clock=self.clock, mtu=100)
        sender.enqueue(json.dumps({"hello": "peer"}).encode(), ttl=60, copies=1)
        sender.forward()
        self.courier.gatt.inbound.extend(data for _, data in sender.gatt.writes)
        outcome = self.courier.encounter()
        self.assertEqual(outcome["forwarded"]["messages"], 0)
        self.assertEqual([item["status"] for item in outcome["received"]], ["accepted"])
        self.assertEqual(self.courier.spool_size(), 1)

    def test_send_and_receive_transport_surface(self) -> None:
        receipt = self.courier.send({"kind": 1401, "content": "hi"})
        self.assertTrue(receipt["ok"])
        peer = BLECourier(_MockGatt(), clock=self.clock, mtu=100)
        peer.gatt.inbound.extend(self._frames_from(json.dumps({"kind": 1401, "content": "hi"}).encode()))
        received = peer.receive()
        self.assertEqual(received[0]["envelope"], {"kind": 1401, "content": "hi"})

    def test_malformed_frame_is_rejected(self) -> None:
        with self.assertRaises(BLEFrameError):
            self.courier.ingest(b"too short")
        bad = struct.pack(">2sBH16sHHH", b"XX", 1, 1, b"\x00" * 16, 0, 1, 0)
        with self.assertRaises(BLEFrameError):
            self.courier.ingest(bad)

    def test_closed_courier_refuses_work(self) -> None:
        self.courier.close()
        self.courier.close()
        self.assertTrue(self.gatt.closed)
        with self.assertRaises(RuntimeError):
            self.courier.enqueue(b"late")
        with self.assertRaises(RuntimeError):
            self.courier.forward()

    def test_mtu_must_exceed_header(self) -> None:
        with self.assertRaises(ValueError):
            BLECourier(_MockGatt(), mtu=BLECourier.HEADER.size)


# ---------------------------------------------------------------------------
# Clean skips: optional binaries/modules absent -> skip with a reason
# ---------------------------------------------------------------------------


HAS_IROH = module_available("iroh")
HAS_PYSERIAL = module_available("serial")
MESHTASTIC_PORT = os.environ.get("MESHTASTIC_PORT", "")
RETICULUM_SIDECAR_CMD = os.environ.get("RETICULUM_SIDECAR_CMD", "")


class TestOptionalExtrasSkipCleanly(unittest.TestCase):
    @unittest.skipUnless(HAS_IROH, "iroh extra not installed")
    def test_real_iroh_extra_constructs(self) -> None:
        from postboxd.transport import IrohTransport

        transport = IrohTransport()
        transport.close()

    @unittest.skipUnless(
        MESHTASTIC_PORT and HAS_PYSERIAL,
        "MESHTASTIC_PORT not set or pyserial not installed: no real Meshtastic device on this host",
    )
    def test_real_meshtastic_device_info(self) -> None:
        import serial  # type: ignore[import-not-found]

        adapter = MeshtasticAdapter(serial.Serial(MESHTASTIC_PORT, 115200, timeout=0.5))
        try:
            self.assertEqual(adapter.device_info().get("type"), "device_info")
        finally:
            adapter.close()

    @unittest.skipUnless(
        RETICULUM_SIDECAR_CMD,
        "RETICULUM_SIDECAR_CMD not set: no Reticulum sidecar process on this host",
    )
    def test_real_reticulum_sidecar_status(self) -> None:
        import shlex

        process = subprocess.Popen(
            shlex.split(RETICULUM_SIDECAR_CMD),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )

        class _ProcessBoundary:
            def write(self, data: bytes) -> int:
                assert process.stdin is not None
                process.stdin.write(data)
                process.stdin.flush()
                return len(data)

            def readline(self) -> bytes:
                assert process.stdout is not None
                return process.stdout.readline()

            def close(self) -> None:
                process.terminate()
                process.wait(timeout=5)

        adapter = ReticulumSidecarAdapter(_ProcessBoundary())
        try:
            status = adapter.status()
            self.assertIsInstance(status, dict)
        finally:
            adapter.close()


class TestNoThirdPartyImports(unittest.TestCase):
    def test_adapters_import_no_optional_transport_stack(self) -> None:
        code = (
            "import postboxd.transport_adapters, sys; "
            "bad=[m for m in ('RNS','meshtastic','iroh','serial') if m in sys.modules]; "
            "print(','.join(bad))"
        )
        result = subprocess.run(
            [sys.executable, "-c", code],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "")


# ---------------------------------------------------------------------------
# CLI: postbox transports
# ---------------------------------------------------------------------------


class TestCliTransports(unittest.TestCase):
    def _run(self, argv: list[str]) -> str:
        from postboxd import cli

        buffer = io.StringIO()
        with mock.patch.object(sys, "argv", ["postbox", *argv]), redirect_stdout(buffer):
            cli.main()
        return buffer.getvalue()

    def test_json_output_lists_every_transport(self) -> None:
        payload = json.loads(self._run(["transports", "--json"]))
        self.assertEqual({entry["key"] for entry in payload}, ALL_KEYS)
        for entry in payload:
            self.assertIn(entry["honesty"], {"real", "simulated", "mock", "unavailable"})

    def test_text_output_is_honest_about_absent_sidecar(self) -> None:
        output = self._run(["transports"])
        self.assertIn("reticulum-sidecar", output)
        self.assertIn("unavailable", output)
        self.assertIn("nostr-relay", output)
        self.assertIn("real", output)

    def test_blossom_url_flag_marks_it_available(self) -> None:
        payload = json.loads(self._run(["transports", "--json", "--blossom-url", "http://127.0.0.1:9"]))
        blossom = next(entry for entry in payload if entry["key"] == "blossom")
        self.assertEqual(blossom["honesty"], "real")
        self.assertTrue(blossom["available"])


if __name__ == "__main__":
    unittest.main()
