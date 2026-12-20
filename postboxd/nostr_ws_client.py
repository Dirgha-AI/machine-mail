"""
Phase 2A: Zero-Dependency RFC 6455 TLS WebSocket (`wss://` / `ws://`) Nostr Relay Client
=========================================================================================
Implements `PublicNostrWSClient` using Python's built-in `ssl`, `socket`, and `hashlib` modules
so `postboxd` can publish and fetch `kind: 1059` Gift-Wrapped emails and `kind: 10051` Inbox
Policies directly over `wss://` public Nostr relays (e.g. `wss://nos.lol`, `wss://relay.damus.io`)
with zero third-party package dependencies, falling back gracefully to the local TCP Nostr relay
when offline.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import socket
import ssl
import struct
import threading
import time
from typing import Any
from urllib.parse import urlparse

from .nostr_relay import NostrRelayClient, build_auth_event


WS_MAGIC_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class PublicNostrWSClient:
    """
    Minimal RFC 6455 WebSocket client supporting `wss://` (TLS) and `ws://` Nostr relays.
    """

    def __init__(self, relay_url: str, timeout: float = 4.0, auth_priv_hex: str | None = None) -> None:
        self.relay_url = relay_url
        self.timeout = timeout
        self.auth_priv_hex = auth_priv_hex
        parsed = urlparse(relay_url)
        self.scheme = parsed.scheme.lower()
        self.host = parsed.hostname or "127.0.0.1"
        self.port = parsed.port or (443 if self.scheme == "wss" else 80)
        self.path = parsed.path or "/"
        self._ws_buf = b""

    def _connect_ws(self) -> socket.socket:
        self._ws_buf = b""
        raw_sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        if self.scheme == "wss":
            ctx = ssl.create_default_context()
            sock: socket.socket = ctx.wrap_socket(raw_sock, server_hostname=self.host)
        else:
            sock = raw_sock

        key_bytes = os.urandom(16)
        sec_key = base64.b64encode(key_bytes).decode("ascii")
        handshake = (
            f"GET {self.path} HTTP/1.1\r\n"
            f"Host: {self.host}:{self.port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {sec_key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "User-Agent: postboxd-mimp/1.0\r\n\r\n"
        )
        sock.sendall(handshake.encode("ascii"))

        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = sock.recv(1024)
            if not chunk:
                sock.close()
                raise ConnectionError("WebSocket handshake closed prematurely")
            resp += chunk

        header_raw, _, leftover = resp.partition(b"\r\n\r\n")
        self._ws_buf = leftover
        header_block = header_raw.decode("latin1", errors="replace")
        if "101" not in header_block.splitlines()[0]:
            sock.close()
            raise ConnectionError(f"WebSocket upgrade rejected: {header_block.splitlines()[0]}")
        return sock

    def _read_exact(self, sock: socket.socket, n: int) -> bytes:
        while len(self._ws_buf) < n:
            chunk = sock.recv(max(4096, n - len(self._ws_buf)))
            if not chunk:
                break
            self._ws_buf += chunk
        data, self._ws_buf = self._ws_buf[:n], self._ws_buf[n:]
        return data

    @staticmethod
    def _send_text_frame(sock: socket.socket, text: str) -> None:
        payload = text.encode("utf-8")
        mask_key = os.urandom(4)
        header = bytearray([0x81])  # FIN=1, opcode=1 (text)
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack(">H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack(">Q", length))
        header.extend(mask_key)
        masked = bytearray(length)
        for i in range(length):
            masked[i] = payload[i] ^ mask_key[i & 3]
        sock.sendall(bytes(header) + bytes(masked))

    def _recv_text_frame(self, sock: socket.socket) -> str | None:
        first2 = self._read_exact(sock, 2)
        if len(first2) < 2:
            return None
        b0, b1 = first2[0], first2[1]
        opcode = b0 & 0x0F
        if opcode == 0x08:  # Close
            return None
        masked = bool(b1 & 0x80)
        length = b1 & 0x7F
        if length == 126:
            ext = self._read_exact(sock, 2)
            if len(ext) < 2:
                return None
            (length,) = struct.unpack(">H", ext)
        elif length == 127:
            ext = self._read_exact(sock, 8)
            if len(ext) < 8:
                return None
            (length,) = struct.unpack(">Q", ext)
        mask_key = self._read_exact(sock, 4) if masked else b""
        data = bytearray(self._read_exact(sock, length))
        if masked and len(mask_key) == 4:
            for i in range(len(data)):
                data[i] ^= mask_key[i & 3]
        return bytes(data).decode("utf-8", errors="replace")

    def _open_authenticated(self) -> socket.socket:
        sock = self._connect_ws()
        if not self.auth_priv_hex:
            return sock
        try:
            while True:
                reply_str = self._recv_text_frame(sock)
                if not reply_str:
                    raise ConnectionError("connection closed before AUTH challenge")
                frame = json.loads(reply_str)
                if isinstance(frame, list) and frame and frame[0] == "AUTH" and len(frame) >= 2:
                    auth_ev = build_auth_event(self.auth_priv_hex, str(frame[1]), self.relay_url)
                    self._send_text_frame(sock, json.dumps(["AUTH", auth_ev]))
                    while True:
                        auth_str = self._recv_text_frame(sock)
                        if not auth_str:
                            raise ConnectionError("connection closed before AUTH OK")
                        auth_reply = json.loads(auth_str)
                        if (
                            isinstance(auth_reply, list)
                            and auth_reply
                            and auth_reply[0] == "OK"
                            and len(auth_reply) >= 2
                            and auth_reply[1] == auth_ev["id"]
                        ):
                            if len(auth_reply) < 3 or not auth_reply[2]:
                                raise ConnectionError(
                                    f"NIP-42 AUTH rejected: {auth_reply[3] if len(auth_reply) > 3 else ''}"
                                )
                            return sock
        except Exception:
            sock.close()
            raise

    def publish_event(self, event: dict[str, Any]) -> dict[str, Any]:
        """Attempts to publish an event over wss:///ws://; returns structured status."""
        if self.scheme == "tcp":
            try:
                ok, msg = NostrRelayClient(self.host, self.port, timeout=self.timeout, auth_priv_hex=self.auth_priv_hex).publish_event(event)
                return {
                    "relay": self.relay_url,
                    "connected": True,
                    "accepted": ok,
                    "message": msg,
                }
            except Exception as exc:
                return {
                    "relay": self.relay_url,
                    "connected": False,
                    "accepted": False,
                    "message": f"Offline/Unreachable ({exc})",
                }
        try:
            sock = self._open_authenticated()
            try:
                self._send_text_frame(sock, json.dumps(["EVENT", event]))
                while True:
                    reply_str = self._recv_text_frame(sock)
                    if not reply_str:
                        return {"relay": self.relay_url, "connected": True, "accepted": True, "message": ""}
                    frame = json.loads(reply_str)
                    if not isinstance(frame, list) or not frame:
                        continue
                    if frame[0] == "AUTH":
                        if self.auth_priv_hex and len(frame) >= 2 and isinstance(frame[1], str):
                            auth_ev = build_auth_event(self.auth_priv_hex, frame[1], self.relay_url)
                            self._send_text_frame(sock, json.dumps(["AUTH", auth_ev]))
                        continue
                    if frame[0] == "NOTICE":
                        return {
                            "relay": self.relay_url,
                            "connected": True,
                            "accepted": False,
                            "message": str(frame[1]) if len(frame) > 1 else "notice",
                        }
                    if frame[0] == "OK":
                        reply_id = frame[1] if len(frame) > 1 else ""
                        if reply_id and reply_id != event.get("id"):
                            if len(frame) > 2 and not frame[2]:
                                return {
                                    "relay": self.relay_url,
                                    "connected": True,
                                    "accepted": False,
                                    "message": str(frame[3]) if len(frame) > 3 else "auth failed",
                                }
                            continue
                        return {
                            "relay": self.relay_url,
                            "connected": True,
                            "accepted": bool(frame[2]) if len(frame) > 2 else True,
                            "message": str(frame[3]) if len(frame) > 3 else "",
                        }
            finally:
                sock.close()
        except Exception as exc:
            return {
                "relay": self.relay_url,
                "connected": False,
                "accepted": False,
                "message": f"Offline/Unreachable ({exc})",
            }

    def query(self, sub_id: str, *filters: dict[str, Any]) -> list[dict[str, Any]]:
        """Queries a ws://, wss://, or tcp:// Nostr relay for matching NIP-01 events until EOSE."""
        if self.scheme == "tcp":
            return NostrRelayClient(self.host, self.port, timeout=self.timeout, auth_priv_hex=self.auth_priv_hex).query(sub_id, *filters)

        events: list[dict[str, Any]] = []
        sock = self._open_authenticated()
        try:
            req_frame: list[Any] = ["REQ", sub_id, *filters]
            self._send_text_frame(sock, json.dumps(req_frame))
            while True:
                reply_str = self._recv_text_frame(sock)
                if not reply_str:
                    break
                frame = json.loads(reply_str)
                if not isinstance(frame, list) or not frame:
                    continue
                if frame[0] == "AUTH":
                    if self.auth_priv_hex and len(frame) >= 2 and isinstance(frame[1], str):
                        auth_ev = build_auth_event(self.auth_priv_hex, frame[1], self.relay_url)
                        self._send_text_frame(sock, json.dumps(["AUTH", auth_ev]))
                    continue
                if frame[0] == "EVENT" and len(frame) >= 3 and frame[1] == sub_id:
                    events.append(frame[2])
                elif frame[0] == "EOSE" and len(frame) >= 2 and frame[1] == sub_id:
                    break
                elif frame[0] == "CLOSED" and len(frame) >= 2 and frame[1] == sub_id:
                    break
            self._send_text_frame(sock, json.dumps(["CLOSE", sub_id]))
        finally:
            sock.close()
        return events

    def count(self, sub_id: str, *filters: dict[str, Any]) -> int:
        """NIP-45 COUNT over ws:// / wss:// / tcp://; returns the matching event count."""
        if self.scheme == "tcp":
            return NostrRelayClient(self.host, self.port, timeout=self.timeout, auth_priv_hex=self.auth_priv_hex).count(sub_id, *filters)
        sock = self._open_authenticated()
        try:
            self._send_text_frame(sock, json.dumps(["COUNT", sub_id, *filters]))
            while True:
                reply_str = self._recv_text_frame(sock)
                if not reply_str:
                    return 0
                frame = json.loads(reply_str)
                if not isinstance(frame, list) or not frame:
                    continue
                if frame[0] == "AUTH":
                    if self.auth_priv_hex and len(frame) >= 2 and isinstance(frame[1], str):
                        auth_ev = build_auth_event(self.auth_priv_hex, frame[1], self.relay_url)
                        self._send_text_frame(sock, json.dumps(["AUTH", auth_ev]))
                    continue
                if frame[0] == "COUNT" and len(frame) >= 3 and frame[1] == sub_id:
                    payload = frame[2]
                    return int(payload.get("count", 0)) if isinstance(payload, dict) else 0
        finally:
            sock.close()


class RelaySyncDaemon:
    """
    Background WAN & LAN Nostr Relay Synchronization Daemon (`ws://`, `wss://`, `tcp://`).
    Continuously:
      1. Publishes replaceable `kind: 10051` Machine Inbox Policies for all local nodes.
      2. Flushes outbound `kind: 1059` Gift-Wrapped envelopes queued on the mesh.
      3. Polls configured relays for incoming `kind: 1059` Gift Wraps addressed to local nodes,
         replicates any embedded encrypted attachment blobs (`blob_payload`), verifies hardware
         P-256 + BIP-340 signatures, runs CaMeLFirewall, and delivers into SQLite.
    """

    def __init__(
        self,
        mesh: Any,
        relay_urls: list[str] | None = None,
        interval_sec: float = 3.0,
        timeout: float = 3.0,
    ) -> None:
        self.mesh = mesh
        self.relay_urls: list[str] = list(relay_urls or ["ws://127.0.0.1:7777"])
        self.interval_sec = max(0.2, float(interval_sec))
        self.timeout = timeout
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._published_wrap_ids: set[str] = set()
        self.sync_cycles: int = 0
        self.last_sync_at: int = 0
        self.total_delivered: int = 0
        self.total_blocked: int = 0
        self.total_policies_published: int = 0
        self.last_errors: list[str] = []

    def start(self) -> RelaySyncDaemon:
        if self._thread is not None and self._thread.is_alive():
            return self
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name="postboxd-relay-sync", daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def _run_loop(self) -> None:
        # Publish initial kind:10051 policies on boot
        try:
            self.publish_all_policies()
        except Exception:
            pass
        while not self._stop_event.is_set():
            try:
                self.sync_once()
            except Exception as exc:
                with self._lock:
                    self.last_errors = ([f"{int(time.time())}: {exc}"] + self.last_errors)[:10]
            self._stop_event.wait(self.interval_sec)

    def publish_all_policies(self) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for relay_url in list(self.relay_urls):
            client = PublicNostrWSClient(relay_url, timeout=self.timeout)
            for node in list(self.mesh.nodes.values()):
                policy_ev = node.build_inbox_policy_event(relay_url)
                res = client.publish_event(policy_ev)
                if res.get("accepted"):
                    with self._lock:
                        self.total_policies_published += 1
                results.append({"node": node.address, **res})
        return results

    def sync_once(self) -> dict[str, Any]:
        delivered_now = 0
        blocked_now = 0
        flushed_now = 0
        errors: list[str] = []

        for relay_url in list(self.relay_urls):
            client = PublicNostrWSClient(relay_url, timeout=self.timeout)

            # 1. Flush any unpublished outbound kind:1059 gift wraps from mesh.relay_packets
            for pkt in list(getattr(self.mesh, "relay_packets", [])):
                if isinstance(pkt, dict) and pkt.get("kind") == 1059:
                    gw_id = pkt.get("id", "")
                    key = f"{relay_url}:{gw_id}"
                    if gw_id and key not in self._published_wrap_ids:
                        res = client.publish_event(pkt)
                        if res.get("accepted"):
                            self._published_wrap_ids.add(key)
                            flushed_now += 1

            # 2. Poll incoming kind:1059 gift wraps for every local node
            for node in list(self.mesh.nodes.values()):
                try:
                    wraps = client.query(
                        f"sync-{secrets.token_hex(3)}",
                        {"kinds": [1059], "#p": [node.hal.nostr_pub_hex]},
                    )
                except Exception as exc:
                    errors.append(f"{relay_url}: {exc}")
                    continue

                for gw in wraps:
                    gw_id = gw.get("id", "")
                    if not gw_id or gw_id in node._seen_gift_wrap_ids:
                        continue
                    node._seen_gift_wrap_ids.add(gw_id)
                    try:
                        outcome = node.receive_gift_wrap(gw)
                        if outcome.get("status") == "DELIVERED_TO_INBOX":
                            delivered_now += 1
                        else:
                            blocked_now += 1
                    except Exception as exc:
                        errors.append(f"unwrap {gw_id[:12]}: {exc}")

        with self._lock:
            self.sync_cycles += 1
            self.last_sync_at = int(time.time())
            self.total_delivered += delivered_now
            self.total_blocked += blocked_now
            if errors:
                self.last_errors = (errors + self.last_errors)[:10]

        return {
            "status": "SYNC_CYCLE_OK",
            "sync_cycles": self.sync_cycles,
            "relay_urls": list(self.relay_urls),
            "flushed_outbound": flushed_now,
            "delivered_inbound": delivered_now,
            "blocked_inbound": blocked_now,
            "errors": errors,
        }

    def status_summary(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": bool(self._thread and self._thread.is_alive() and not self._stop_event.is_set()),
                "relay_urls": list(self.relay_urls),
                "interval_sec": self.interval_sec,
                "sync_cycles": self.sync_cycles,
                "last_sync_at": self.last_sync_at,
                "total_policies_published": self.total_policies_published,
                "total_delivered": self.total_delivered,
                "total_blocked": self.total_blocked,
                "last_errors": list(self.last_errors),
            }
