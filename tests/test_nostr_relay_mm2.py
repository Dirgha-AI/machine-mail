"""MM2 relay-completeness tests: NIP-11/42/45/09/40/65/86, live subs, kind ranges, persistence."""
from __future__ import annotations

import json
import os
import socket
import tempfile
import time
import unittest
from typing import Any

from postboxd.crypto_hal import compute_event_id, curve_sign, derive_pub
from postboxd.nostr_relay import (
    LocalNostrRelayServer,
    NostrRelayClient,
    build_auth_event,
    build_nip65_relay_list_tags,
    build_relay_list_event,
    parse_nip65_relay_list,
)
from postboxd.nostr_ws_client import PublicNostrWSClient

PRIV_A = "11" * 32
PRIV_B = "22" * 32
PUB_A = derive_pub(PRIV_A, "secp256k1")
PUB_B = derive_pub(PRIV_B, "secp256k1")


def _signed(
    priv_hex: str,
    kind: int,
    tags: list[list[str]] | None = None,
    content: str = "",
    created_at: int | None = None,
) -> dict[str, Any]:
    ev: dict[str, Any] = {
        "pubkey": derive_pub(priv_hex, "secp256k1"),
        "created_at": int(time.time() if created_at is None else created_at),
        "kind": kind,
        "tags": list(tags or []),
        "content": content,
    }
    ev["id"] = compute_event_id(ev)
    ev["sig"] = curve_sign(priv_hex, ev["id"], "secp256k1")
    return ev


class _RawTCP:
    """Line-delimited raw TCP NIP-01 client with a non-prefetching buffer."""

    def __init__(self, host: str, port: int, timeout: float = 5.0) -> None:
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self._buf = b""

    def send(self, frame: list[Any]) -> None:
        self.sock.sendall((json.dumps(frame) + "\n").encode("utf-8"))

    def expect_auth(self) -> list[Any]:
        # Raw TCP is detected from the first line; a blank line asks for the challenge.
        self.sock.sendall(b"\n")
        return self.read_until(lambda f: f[0] == "AUTH")

    def read(self, timeout: float | None = None) -> list[Any]:
        old_timeout = self.sock.gettimeout()
        if timeout is not None:
            self.sock.settimeout(timeout)
        try:
            while b"\n" not in self._buf:
                chunk = self.sock.recv(65536)
                if not chunk:
                    raise ConnectionError("connection closed")
                self._buf += chunk
            line, self._buf = self._buf.split(b"\n", 1)
            return json.loads(line.decode("utf-8"))
        finally:
            self.sock.settimeout(old_timeout)

    def read_until(self, predicate: Any, timeout: float | None = None) -> list[Any]:
        deadline = time.time() + (timeout if timeout is not None else 5.0)
        while True:
            remaining = max(0.05, deadline - time.time())
            frame = self.read(timeout=remaining)
            if predicate(frame):
                return frame

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def _http_request(host: str, port: int, method: str, path: str, headers: dict[str, str] | None = None, body: bytes = b"") -> tuple[int, dict[str, str], bytes]:
    with socket.create_connection((host, port), timeout=5.0) as sock:
        lines = [f"{method} {path} HTTP/1.1", f"Host: {host}:{port}"]
        hdrs = dict(headers or {})
        if body:
            hdrs.setdefault("Content-Length", str(len(body)))
        for k, v in hdrs.items():
            lines.append(f"{k}: {v}")
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin1") + body)
        chunks: list[bytes] = []
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
    raw = b"".join(chunks)
    head, _, payload = raw.partition(b"\r\n\r\n")
    head_lines = head.decode("latin1").split("\r\n")
    status = int(head_lines[0].split(" ")[1])
    resp_headers: dict[str, str] = {}
    for line in head_lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            resp_headers[k.strip().lower()] = v.strip()
    return status, resp_headers, payload


class _RelayCase(unittest.TestCase):
    relay_kwargs: dict[str, Any] = {}

    def setUp(self) -> None:
        self.relay = LocalNostrRelayServer("127.0.0.1", 0, **self.relay_kwargs)
        self.host, self.port = self.relay.start()
        self.client = NostrRelayClient(self.host, self.port)
        self.relay_url = f"ws://{self.host}:{self.port}"

    def tearDown(self) -> None:
        self.relay.stop()


class TestNip11InformationDocument(_RelayCase):
    def test_get_relay_information_document(self) -> None:
        status, headers, body = _http_request(
            self.host, self.port, "GET", "/", {"Accept": "application/nostr+json"}
        )
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("content-type"), "application/nostr+json")
        self.assertEqual(headers.get("access-control-allow-origin"), "*")
        doc = json.loads(body.decode("utf-8"))
        for nip in (1, 9, 11, 40, 42, 45, 65):
            self.assertIn(nip, doc["supported_nips"])
        self.assertNotIn(86, doc["supported_nips"])
        self.assertEqual(doc["name"], "Machine Mail Local Relay")
        self.assertEqual(doc["limitation"]["max_message_length"], 1_048_576)
        self.assertFalse(doc["limitation"]["auth_required"])

    def test_admin_enabled_advertises_nip86(self) -> None:
        relay = LocalNostrRelayServer("127.0.0.1", 0, admin_token="s3cret")
        host, port = relay.start()
        try:
            status, _headers, body = _http_request(
                host, port, "GET", "/", {"Accept": "application/nostr+json"}
            )
            self.assertEqual(status, 200)
            self.assertIn(86, json.loads(body)["supported_nips"])
        finally:
            relay.stop()


class TestNip42Auth(_RelayCase):
    relay_kwargs = {"auth_required_kinds": {1059}, "require_auth_matches_pubkey": True}

    def _connect_and_read_challenge(self) -> tuple[_RawTCP, str]:
        raw = _RawTCP(self.host, self.port)
        self.addCleanup(raw.close)
        frame = raw.expect_auth()
        return raw, str(frame[1])

    def test_challenge_verify_and_per_connection_state(self) -> None:
        authed, challenge = self._connect_and_read_challenge()
        auth_ev = build_auth_event(PRIV_A, challenge, self.relay_url)
        authed.send(["AUTH", auth_ev])
        ok_frame = authed.read_until(lambda f: f[0] == "OK")
        self.assertEqual(ok_frame[1], auth_ev["id"])
        self.assertTrue(ok_frame[2], ok_frame[3])

        # Authenticated connection may publish an auth-required kind.
        ev = _signed(PRIV_A, 1059, [["p", PUB_B]], "sealed")
        authed.send(["EVENT", ev])
        ok = authed.read_until(lambda f: f[0] == "OK" and f[1] == ev["id"])
        self.assertTrue(ok[2], ok[3])

        # A separate connection has its own (anonymous) auth state.
        anon, _challenge2 = self._connect_and_read_challenge()
        anon.send(["EVENT", ev])
        rejected = anon.read_until(lambda f: f[0] == "OK" and f[1] == ev["id"])
        self.assertFalse(rejected[2])
        self.assertIn("auth-required", rejected[3])

        # Auth events are never stored as regular events.
        self.assertEqual(self.client.query("q-auth", {"kinds": [22242]}), [])

    def test_bad_challenge_bad_relay_and_stale_timestamp_rejected(self) -> None:
        raw, challenge = self._connect_and_read_challenge()
        wrong_challenge = build_auth_event(PRIV_A, "deadbeef", self.relay_url)
        raw.send(["AUTH", wrong_challenge])
        reply = raw.read_until(lambda f: f[0] == "OK" and f[1] == wrong_challenge["id"])
        self.assertFalse(reply[2])
        self.assertIn("challenge", reply[3])

        wrong_relay = build_auth_event(PRIV_A, challenge, "wss://relay.example.com")
        raw.send(["AUTH", wrong_relay])
        reply = raw.read_until(lambda f: f[0] == "OK" and f[1] == wrong_relay["id"])
        self.assertFalse(reply[2])
        self.assertIn("relay", reply[3])

        stale = build_auth_event(PRIV_A, challenge, self.relay_url, created_at=int(time.time()) - 3600)
        raw.send(["AUTH", stale])
        reply = raw.read_until(lambda f: f[0] == "OK" and f[1] == stale["id"])
        self.assertFalse(reply[2])
        self.assertIn("timestamp", reply[3])

    def test_client_auto_auth_tcp_and_websocket(self) -> None:
        ev = _signed(PRIV_A, 1059, [["p", PUB_B]], "auto")
        client = NostrRelayClient(self.host, self.port, auth_priv_hex=PRIV_A)
        ok, reason = client.publish_event(ev)
        self.assertTrue(ok, reason)
        self.assertEqual(client.count("c1", {"kinds": [1059]}), 1)

        ev2 = _signed(PRIV_A, 1059, [["p", PUB_B]], "auto-ws")
        ws = PublicNostrWSClient(self.relay_url, auth_priv_hex=PRIV_A)
        res = ws.publish_event(ev2)
        self.assertTrue(res["accepted"], res)
        self.assertEqual(ws.count("c2", {"kinds": [1059]}), 2)

    def test_auth_policy_hook_sees_connection_pubkey(self) -> None:
        seen: list[str | None] = []

        def auth_policy(ev: dict[str, Any], auth_pubkey: str | None) -> tuple[bool, str]:
            seen.append(auth_pubkey)
            return (auth_pubkey == PUB_A, "must be authenticated as author")

        relay = LocalNostrRelayServer("127.0.0.1", 0, auth_policy=auth_policy)
        host, port = relay.start()
        try:
            ev = _signed(PRIV_A, 1, content="hello")
            ok, reason = NostrRelayClient(host, port).publish_event(ev)
            self.assertFalse(ok)
            self.assertIn("policy", reason)
            ok, reason = NostrRelayClient(host, port, auth_priv_hex=PRIV_A).publish_event(ev)
            self.assertTrue(ok, reason)
            self.assertEqual(seen, [None, PUB_A])
        finally:
            relay.stop()


class TestNip45Count(_RelayCase):
    def test_count_over_tcp_and_websocket_with_filters(self) -> None:
        for i in range(3):
            ok, reason = self.client.publish_event(
                _signed(PRIV_A, 1, [["t", "alpha"]], f"a{i}", created_at=1_700_000_000 + i)
            )
            self.assertTrue(ok, reason)
        ok, reason = self.client.publish_event(
            _signed(PRIV_B, 1059, [["p", PUB_A]], "wrap", created_at=1_700_000_010)
        )
        self.assertTrue(ok, reason)

        raw = _RawTCP(self.host, self.port)
        self.addCleanup(raw.close)
        raw.expect_auth()
        raw.send(["COUNT", "c1", {"kinds": [1]}])
        frame = raw.read_until(lambda f: f[0] == "COUNT")
        self.assertEqual(frame[1], "c1")
        self.assertEqual(frame[2], {"count": 3})

        raw.send(["COUNT", "c2", {"kinds": [1], "authors": [PUB_B]}, {"kinds": [1059]}])
        frame = raw.read_until(lambda f: f[0] == "COUNT" and f[1] == "c2")
        self.assertEqual(frame[2], {"count": 1})

        self.assertEqual(self.client.count("c3", {"kinds": [1]}), 3)
        self.assertEqual(PublicNostrWSClient(self.relay_url).count("c4", {"kinds": [1059]}), 1)


class TestNip09Deletion(_RelayCase):
    def test_delete_by_id_is_author_scoped_and_tombstoned(self) -> None:
        target = _signed(PRIV_A, 1, content="to delete", created_at=1_700_000_000)
        self.assertTrue(self.client.publish_event(target)[0])
        other = _signed(PRIV_B, 1, content="other", created_at=1_700_000_001)
        self.assertTrue(self.client.publish_event(other)[0])

        # A different author cannot delete PRIV_A's event.
        forged = _signed(PRIV_B, 5, [["e", target["id"]]], "", created_at=1_700_000_005)
        self.assertTrue(self.client.publish_event(forged)[0])
        self.assertEqual(len(self.client.query("q1", {"ids": [target["id"]]})), 1)

        delete_ev = _signed(PRIV_A, 5, [["e", target["id"]]], "", created_at=1_700_000_010)
        ok, reason = self.client.publish_event(delete_ev)
        self.assertTrue(ok, reason)
        self.assertEqual(self.client.query("q2", {"ids": [target["id"]]}), [])
        self.assertEqual(len(self.client.query("q3", {"ids": [delete_ev["id"]]})), 1)
        self.assertEqual(len(self.client.query("q4", {"ids": [other["id"]]})), 1)

        # Republishing a deleted event is blocked.
        ok, reason = self.client.publish_event(target)
        self.assertFalse(ok)
        self.assertIn("NIP-09", reason)

    def test_delete_addressable_coordinate_and_allow_newer_version(self) -> None:
        old = _signed(PRIV_A, 30023, [["d", "slug"], ["title", "v1"]], "old", created_at=1_700_000_000)
        self.assertTrue(self.client.publish_event(old)[0])
        delete_ev = _signed(
            PRIV_A, 5, [["a", f"30023:{PUB_A}:slug"]], "", created_at=1_700_000_050
        )
        self.assertTrue(self.client.publish_event(delete_ev)[0])
        self.assertEqual(self.client.query("q1", {"kinds": [30023]}), [])

        older = _signed(PRIV_A, 30023, [["d", "slug"]], "older", created_at=1_700_000_020)
        ok, reason = self.client.publish_event(older)
        self.assertFalse(ok)
        self.assertIn("NIP-09", reason)

        newer = _signed(PRIV_A, 30023, [["d", "slug"], ["title", "v2"]], "new", created_at=1_700_000_060)
        ok, reason = self.client.publish_event(newer)
        self.assertTrue(ok, reason)
        stored = self.client.query("q2", {"kinds": [30023], "#d": ["slug"]})
        self.assertEqual([e["id"] for e in stored], [newer["id"]])


class TestNip40Expiration(unittest.TestCase):
    def setUp(self) -> None:
        self.now = [1_700_000_000]
        self.relay = LocalNostrRelayServer("127.0.0.1", 0, now_fn=lambda: self.now[0])
        self.host, self.port = self.relay.start()
        self.client = NostrRelayClient(self.host, self.port)

    def tearDown(self) -> None:
        self.relay.stop()

    def test_expired_rejected_and_future_event_purged_after_clock_advance(self) -> None:
        expired = _signed(
            PRIV_A, 1, [["expiration", str(self.now[0] - 1)]], "gone", created_at=self.now[0] - 10
        )
        ok, reason = self.client.publish_event(expired)
        self.assertFalse(ok)
        self.assertIn("expired", reason)

        malformed = _signed(PRIV_A, 1, [["expiration", "not-a-timestamp"]], "bad", created_at=self.now[0])
        ok, reason = self.client.publish_event(malformed)
        self.assertFalse(ok)
        self.assertIn("expiration", reason)

        future = _signed(
            PRIV_A, 1, [["expiration", str(self.now[0] + 60)]], "temporary", created_at=self.now[0]
        )
        ok, reason = self.client.publish_event(future)
        self.assertTrue(ok, reason)
        self.assertEqual(len(self.client.query("q1", {"kinds": [1]})), 1)

        self.now[0] += 61
        self.assertEqual(self.client.query("q2", {"kinds": [1]}), [])
        self.assertEqual(self.client.count("c1", {"kinds": [1]}), 0)
        self.assertNotIn(future["id"], self.relay.events)


class TestLiveSubscriptions(_RelayCase):
    def test_eose_then_live_push_and_close(self) -> None:
        initial = _signed(PRIV_A, 1, content="before", created_at=1_700_000_000)
        self.assertTrue(self.client.publish_event(initial)[0])

        raw = _RawTCP(self.host, self.port)
        self.addCleanup(raw.close)
        raw.expect_auth()
        raw.send(["REQ", "live-1", {"kinds": [1]}])
        frames: list[list[Any]] = []
        while True:
            frame = raw.read()
            frames.append(frame)
            if frame[0] == "EOSE":
                break
        event_frames = [f for f in frames if f[0] == "EVENT"]
        self.assertEqual([f[2]["id"] for f in event_frames], [initial["id"]])
        self.assertEqual(frames[-1][1], "live-1")

        live = _signed(PRIV_A, 1, content="live", created_at=1_700_000_001)
        self.assertTrue(self.client.publish_event(live)[0])
        pushed = raw.read_until(lambda f: f[0] == "EVENT" and f[1] == "live-1")
        self.assertEqual(pushed[2]["id"], live["id"])

        # Non-matching events are not pushed; the next frame is the next match.
        self.assertTrue(self.client.publish_event(_signed(PRIV_A, 1059, content="no"))[0])
        live2 = _signed(PRIV_A, 1, content="live2", created_at=1_700_000_002)
        self.assertTrue(self.client.publish_event(live2)[0])
        pushed2 = raw.read_until(lambda f: f[0] == "EVENT" and f[1] == "live-1")
        self.assertEqual(pushed2[2]["id"], live2["id"])

        raw.send(["CLOSE", "live-1"])
        closed = raw.read_until(lambda f: f[0] == "CLOSED" and f[1] == "live-1")
        self.assertEqual(closed[1], "live-1")
        self.assertTrue(self.client.publish_event(_signed(PRIV_A, 1, content="after"))[0])
        with self.assertRaises((socket.timeout, TimeoutError)):
            raw.read(timeout=0.25)

    def test_ephemeral_event_is_pushed_live_but_not_stored(self) -> None:
        raw = _RawTCP(self.host, self.port)
        self.addCleanup(raw.close)
        raw.expect_auth()
        raw.send(["REQ", "eph", {"kinds": [20001]}])
        self.assertEqual(raw.read()[0], "EOSE")

        eph = _signed(PRIV_A, 20001, content="ephemeral", created_at=1_700_000_000)
        ok, reason = self.client.publish_event(eph)
        self.assertTrue(ok, reason)
        pushed = raw.read_until(lambda f: f[0] == "EVENT" and f[1] == "eph")
        self.assertEqual(pushed[2]["id"], eph["id"])
        self.assertEqual(self.client.query("q", {"kinds": [20001]}), [])
        self.assertNotIn(eph["id"], self.relay.events)


class TestKindRanges(_RelayCase):
    def test_replaceable_kinds_0_3_10000_range(self) -> None:
        for kind in (0, 3, 10051):
            with self.subTest(kind=kind):
                old = _signed(PRIV_A, kind, content="old", created_at=1_700_000_000)
                new = _signed(PRIV_A, kind, content="new", created_at=1_700_000_100)
                self.assertTrue(self.client.publish_event(new)[0])
                # Older event is accepted (OK true) but does not replace newer.
                ok, reason = self.client.publish_event(old)
                self.assertTrue(ok)
                self.assertIn("newer", reason)
                stored = self.client.query(f"q-{kind}", {"kinds": [kind], "authors": [PUB_A]})
                self.assertEqual([e["id"] for e in stored], [new["id"]])
                newer = _signed(PRIV_A, kind, content="newer", created_at=1_700_000_200)
                self.assertTrue(self.client.publish_event(newer)[0])
                stored = self.client.query(f"q2-{kind}", {"kinds": [kind], "authors": [PUB_A]})
                self.assertEqual([e["id"] for e in stored], [newer["id"]])

    def test_replaceable_same_timestamp_lowest_id_wins(self) -> None:
        e1 = _signed(PRIV_A, 10051, [["d", "x"]], "one", created_at=1_700_000_000)
        e2 = _signed(PRIV_A, 10051, [["d", "x"]], "two", created_at=1_700_000_000)
        winner, loser = (e1, e2) if e1["id"] < e2["id"] else (e2, e1)
        self.assertTrue(self.client.publish_event(loser)[0])
        ok, reason = self.client.publish_event(winner)
        self.assertTrue(ok, reason)
        stored = self.client.query("q", {"kinds": [10051], "authors": [PUB_A]})
        self.assertEqual([e["id"] for e in stored], [winner["id"]])
        # Re-publishing the loser is ignored (still OK true).
        ok, _reason = self.client.publish_event(loser)
        self.assertTrue(ok)
        stored = self.client.query("q2", {"kinds": [10051], "authors": [PUB_A]})
        self.assertEqual([e["id"] for e in stored], [winner["id"]])

    def test_addressable_kinds_30000_range(self) -> None:
        a1 = _signed(PRIV_A, 30023, [["d", "post-1"]], "v1", created_at=1_700_000_000)
        a2 = _signed(PRIV_A, 30023, [["d", "post-1"]], "v2", created_at=1_700_000_100)
        b1 = _signed(PRIV_A, 30023, [["d", "post-2"]], "other", created_at=1_700_000_050)
        other_author = _signed(PRIV_B, 30023, [["d", "post-1"]], "other-author", created_at=1_700_000_001)
        for ev in (a1, a2, b1, other_author):
            ok, reason = self.client.publish_event(ev)
            self.assertTrue(ok, reason)
        stored = self.client.query("q", {"kinds": [30023]})
        self.assertEqual(
            sorted(e["id"] for e in stored),
            sorted([a2["id"], b1["id"], other_author["id"]]),
        )
        # Older addressable version does not replace.
        ok, reason = self.client.publish_event(a1)
        self.assertTrue(ok)
        self.assertIn("newer", reason)

    def test_ephemeral_and_regular_ranges(self) -> None:
        regular = _signed(PRIV_A, 1059, content="one", created_at=1_700_000_000)
        regular2 = _signed(PRIV_A, 1059, content="two", created_at=1_700_000_001)
        for ev in (regular, regular2):
            self.assertTrue(self.client.publish_event(ev)[0])
        self.assertEqual(len(self.client.query("q", {"kinds": [1059]})), 2)
        eph = _signed(PRIV_A, 29999, content="ephemeral", created_at=1_700_000_000)
        ok, reason = self.client.publish_event(eph)
        self.assertTrue(ok, reason)
        self.assertEqual(self.client.query("qe", {"kinds": [29999]}), [])


class TestNip65RelayList(_RelayCase):
    def test_build_parse_and_replaceable_relay_list(self) -> None:
        tags = build_nip65_relay_list_tags(
            ["wss://both.example", {"url": "wss://read.example", "marker": "read"}, ("wss://write.example", "write")]
        )
        self.assertEqual(
            tags,
            [["r", "wss://both.example"], ["r", "wss://read.example", "read"], ["r", "wss://write.example", "write"]],
        )
        with self.assertRaises(ValueError):
            build_nip65_relay_list_tags([("wss://x.example", "invalid")])

        ev = build_relay_list_event(
            PRIV_A,
            ["wss://both.example", {"url": "wss://read.example", "read": True, "write": False}, ("wss://write.example", "write")],
            created_at=1_700_000_000,
        )
        self.assertEqual(ev["kind"], 10002)
        parsed = parse_nip65_relay_list(ev)
        self.assertEqual(parsed["read"], ["wss://both.example", "wss://read.example"])
        self.assertEqual(parsed["write"], ["wss://both.example", "wss://write.example"])
        with self.assertRaises(ValueError):
            parse_nip65_relay_list({"kind": 1, "tags": []})

        ok, reason = self.client.publish_event(ev)
        self.assertTrue(ok, reason)
        newer = build_relay_list_event(PRIV_A, ["wss://new.example"], created_at=1_700_000_100)
        self.assertTrue(self.client.publish_event(newer)[0])
        latest = self.client.query_relay_list(PUB_A)
        self.assertIsNotNone(latest)
        assert latest is not None
        self.assertEqual(latest["read"], ["wss://new.example"])
        self.assertEqual(latest["write"], ["wss://new.example"])
        self.assertEqual(self.relay.get_relay_list(PUB_A)["relays"][0]["url"], "wss://new.example")


class TestPersistence(unittest.TestCase):
    def test_sqlite_events_tombstones_replaceable_and_admin_persist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "relay.sqlite")
            relay = LocalNostrRelayServer("127.0.0.1", 0, db_path=db_path, admin_token="tok")
            host, port = relay.start()
            try:
                client = NostrRelayClient(host, port)
                keep = _signed(PRIV_A, 1, content="keep", created_at=1_700_000_000)
                deleted = _signed(PRIV_A, 1, content="delete me", created_at=1_700_000_001)
                old_policy = _signed(PRIV_A, 10051, [["d", "a@x"]], "old", created_at=1_700_000_000)
                new_policy = _signed(PRIV_A, 10051, [["d", "a@x"]], "new", created_at=1_700_000_100)
                addr = _signed(PRIV_A, 30023, [["d", "s"]], "addr", created_at=1_700_000_000)
                for ev in (keep, deleted, old_policy, new_policy, addr):
                    self.assertTrue(client.publish_event(ev)[0])
                delete_ev = _signed(PRIV_A, 5, [["e", deleted["id"]]], "", created_at=1_700_000_200)
                self.assertTrue(client.publish_event(delete_ev)[0])
                relay.ban_pubkey(PUB_B, "spam")
            finally:
                relay.stop()

            relay2 = LocalNostrRelayServer("127.0.0.1", 0, db_path=db_path, admin_token="tok")
            host2, port2 = relay2.start()
            try:
                client2 = NostrRelayClient(host2, port2)
                ids = {e["id"] for e in client2.query("all", {})}
                self.assertIn(keep["id"], ids)
                self.assertIn(delete_ev["id"], ids)
                self.assertIn(new_policy["id"], ids)
                self.assertIn(addr["id"], ids)
                self.assertNotIn(old_policy["id"], ids)
                self.assertNotIn(deleted["id"], ids)
                ok, reason = client2.publish_event(deleted)
                self.assertFalse(ok)
                self.assertIn("NIP-09", reason)
                self.assertEqual(client2.count("c", {"kinds": [10051]}), 1)
                # Admin ban persisted.
                blocked = _signed(PRIV_B, 1, content="blocked")
                ok, reason = client2.publish_event(blocked)
                self.assertFalse(ok)
                self.assertIn("banned", reason)
            finally:
                relay2.stop()


class TestNip86Admin(_RelayCase):
    relay_kwargs = {"admin_token": "s3cret"}

    def _rpc(self, method: str, params: list[Any], token: str | None = "s3cret") -> tuple[int, dict[str, Any]]:
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
        status, _hdrs, payload = _http_request(self.host, self.port, "POST", "/", headers, body)
        return status, json.loads(payload.decode("utf-8"))

    def test_admin_rpc_ban_and_allow(self) -> None:
        ev = _signed(PRIV_A, 1, content="hello", created_at=1_700_000_000)
        self.assertTrue(self.client.publish_event(ev)[0])

        status, doc = self._rpc("stats", [])
        self.assertEqual(status, 200)
        self.assertEqual(doc["result"]["events"], 1)
        self.assertIn("banpubkey", self._rpc("supportedmethods", [])[1]["result"])

        status, _doc = self._rpc("stats", [], token="wrong")
        self.assertEqual(status, 401)
        status, _doc = self._rpc("stats", [], token=None)
        self.assertEqual(status, 401)

        status, doc = self._rpc("banpubkey", [PUB_A, "spam"])
        self.assertEqual(status, 200)
        self.assertTrue(doc["result"])
        banned = self._rpc("listbannedpubkeys", [])[1]["result"]
        self.assertEqual(banned, [{"pubkey": PUB_A, "reason": "spam"}])
        ok, reason = self.client.publish_event(_signed(PRIV_A, 1, content="blocked"))
        self.assertFalse(ok)
        self.assertIn("banned", reason)

        self.assertTrue(self._rpc("allowpubkey", [PUB_A, "ok"])[1]["result"])
        self.assertEqual(self._rpc("listbannedpubkeys", [])[1]["result"], [])
        self.assertTrue(self.client.publish_event(_signed(PRIV_A, 1, content="allowed"))[0])

        self.assertTrue(self._rpc("banevent", [ev["id"], "bad"])[1]["result"])
        self.assertEqual(self.client.query("q", {"ids": [ev["id"]]}), [])
        ok, reason = self.client.publish_event(ev)
        self.assertFalse(ok)
        self.assertIn("banned", reason)
        self.assertTrue(self._rpc("allowevent", [ev["id"]])[1]["result"])
        self.assertTrue(self.client.publish_event(ev)[0])

    def test_admin_disabled_returns_404(self) -> None:
        relay = LocalNostrRelayServer("127.0.0.1", 0)
        host, port = relay.start()
        try:
            status, _hdrs, _body = _http_request(
                host, port, "POST", "/", {"Content-Type": "application/json"}, b'{"method":"stats","params":[]}'
            )
            self.assertEqual(status, 404)
        finally:
            relay.stop()


if __name__ == "__main__":
    unittest.main()
