"""Live Nostr relay bridge for Inbox: pull gift-wrapped mail, verify, import; publish threads.

Uses the real NIP-44/NIP-59 crypto in ``postboxd.crypto_hal`` and the stdlib-only
WebSocket relay client in ``postboxd.nostr_ws_client``. Free public relays and a
local ``LocalNostrRelayServer`` (WebSocket upgrade on the same port) both speak
the same NIP-01 frames.

CLI:
    python -m inbox nostr-sync --relays wss://relay.primal.net,wss://relay.ditto.pub \\
        --priv-hex <64 hex> --once

The private key may also come from ``INBOX_NOSTR_PRIV_HEX`` and is never printed.
"""
from __future__ import annotations

import json
import os
import secrets
import sys
import time
from typing import Any

from postboxd.crypto_hal import HardwareEnclaveHAL
from postboxd.nostr_ws_client import PublicNostrWSClient

from .demo import UNVERIFIED_LEGACY, VERIFIED_MACHINE

DEFAULT_RELAYS = ("wss://relay.primal.net", "wss://relay.ditto.pub")
DEFAULT_TRUST_SCORE = 850
LEGACY_TRUST_SCORE = 350


class NostrInboxBridge:
    """Bridges an :class:`InboxStore` to one or more Nostr relays via kind:1059 gift wraps."""

    def __init__(
        self,
        store: Any,
        hal: Any,
        relays: list[str],
        trust_score: int = DEFAULT_TRUST_SCORE,
        timeout: float = 5.0,
    ) -> None:
        self.store = store
        # Accept either a bare HardwareEnclaveHAL or a node wrapper exposing `.hal`.
        self.hal = getattr(hal, "hal", hal)
        self.relays: list[str] = [str(r).strip() for r in (relays or []) if str(r).strip()]
        self.trust_score = int(trust_score)
        self.timeout = float(timeout)
        self._seen_rumor_ids: set[str] = set()
        self._seen_wrap_ids: set[str] = set()

    # ---- inbound ----------------------------------------------------------
    def _store_has_message(self, rumor_id: str) -> bool:
        """True when a message with this rumor id already exists in any thread."""
        lock = getattr(self.store, "_lock", None)
        threads = getattr(self.store, "threads", []) or []
        if lock is not None:
            with lock:
                for t in threads:
                    for m in t.get("messages", []) or []:
                        if str(m.get("id", "")) == rumor_id:
                            return True
            return False
        for t in threads:
            for m in t.get("messages", []) or []:
                if str(m.get("id", "")) == rumor_id:
                    return True
        return False

    def verify_and_import_rumor(self, rumor: dict[str, Any]) -> dict[str, Any]:
        """Verify the rumor's P-256 enclave tag, choose trust, and import it into the store.

        A valid ``p256_sig`` tag yields ``VERIFIED_MACHINE`` at ``self.trust_score``;
        a missing or invalid tag falls back to ``UNVERIFIED_LEGACY`` at 350.
        """
        if not isinstance(rumor, dict) or not rumor.get("id"):
            return {"status": "error", "error": "rumor must be an object with an id"}
        rumor_id = str(rumor["id"])
        if rumor_id in self._seen_rumor_ids or self._store_has_message(rumor_id):
            self._seen_rumor_ids.add(rumor_id)
            return {"status": "skipped", "reason": "duplicate", "rumor_id": rumor_id}

        p256_tags = [
            t for t in (rumor.get("tags") or [])
            if isinstance(t, list) and len(t) >= 1 and t[0] == "p256_sig"
        ]
        verified = bool(p256_tags) and bool(HardwareEnclaveHAL.verify_enclave_tag(rumor_id, p256_tags[0]))
        trust = VERIFIED_MACHINE if verified else UNVERIFIED_LEGACY
        score = self.trust_score if verified else LEGACY_TRUST_SCORE
        try:
            code, payload = self.store.import_mimp_rumor(rumor, trust=trust, trust_score=score)
        except Exception as exc:  # noqa: BLE001 - a bad rumor must not kill the pull loop
            return {"status": "error", "rumor_id": rumor_id, "error": f"{type(exc).__name__}: {exc}"}
        if code != 200:
            return {
                "status": "error",
                "rumor_id": rumor_id,
                "error": str(payload.get("error", "import failed")) if isinstance(payload, dict) else "import failed",
            }
        self._seen_rumor_ids.add(rumor_id)
        thread = payload.get("thread") if isinstance(payload, dict) else None
        return {
            "status": "imported",
            "rumor_id": rumor_id,
            "thread_id": (thread or {}).get("id", ""),
            "trust": trust,
            "trust_score": score,
            "verified": verified,
        }

    def pull_once(self) -> dict[str, Any]:
        """Query every relay for kind:1059 wraps addressed to our pubkey, unwrap and import.

        Never raises on a single relay or wrap failure: each is recorded per relay.
        """
        summary: dict[str, Any] = {
            "status": "PULL_COMPLETE",
            "pubkey": self.hal.nostr_pub_hex,
            "imported": 0,
            "skipped": 0,
            "errors": 0,
            "relays": [],
        }
        for relay_url in self.relays:
            relay_res: dict[str, Any] = {
                "relay": relay_url,
                "ok": True,
                "queried": 0,
                "imported": 0,
                "skipped": 0,
                "errors": 0,
                "error": None,
                "error_details": [],
                "thread_ids": [],
            }
            try:
                client = PublicNostrWSClient(relay_url, timeout=self.timeout)
                wraps = client.query(
                    f"inbox-{secrets.token_hex(4)}",
                    {"kinds": [1059], "#p": [self.hal.nostr_pub_hex], "limit": 50},
                )
            except Exception as exc:  # noqa: BLE001 - unreachable relay is recorded, not raised
                msg = f"{type(exc).__name__}: {exc}"
                relay_res["ok"] = False
                relay_res["error"] = msg
                relay_res["errors"] += 1
                relay_res["error_details"].append(msg)
                summary["errors"] += 1
                summary["relays"].append(relay_res)
                continue

            if not isinstance(wraps, list):
                wraps = []
            relay_res["queried"] = len(wraps)
            for wrap in wraps:
                wrap_id = wrap.get("id", "") if isinstance(wrap, dict) else ""
                if wrap_id and wrap_id in self._seen_wrap_ids:
                    relay_res["skipped"] += 1
                    summary["skipped"] += 1
                    continue
                try:
                    if not isinstance(wrap, dict):
                        raise ValueError("gift wrap is not an object")
                    rumor = self.hal.unwrap_nip59(wrap)
                except Exception as exc:  # noqa: BLE001 - one bad wrap must not abort the relay
                    relay_res["errors"] += 1
                    relay_res["error_details"].append(f"unwrap {str(wrap_id)[:12]}: {exc}")
                    summary["errors"] += 1
                    continue
                if wrap_id:
                    self._seen_wrap_ids.add(wrap_id)
                outcome = self.verify_and_import_rumor(rumor)
                status = outcome.get("status")
                if status == "imported":
                    relay_res["imported"] += 1
                    summary["imported"] += 1
                    tid = outcome.get("thread_id", "")
                    if tid:
                        relay_res["thread_ids"].append(tid)
                elif status == "skipped":
                    relay_res["skipped"] += 1
                    summary["skipped"] += 1
                else:
                    relay_res["errors"] += 1
                    relay_res["error_details"].append(
                        f"import {str(outcome.get('rumor_id', ''))[:12]}: {outcome.get('error', 'failed')}"
                    )
                    summary["errors"] += 1
            summary["relays"].append(relay_res)
        return summary

    # ---- outbound ---------------------------------------------------------
    def publish_thread(
        self,
        thread_id: str,
        recipient_nostr_pub: str,
        to_address: str,
        intent: str = "mail.compose.v1",
    ) -> dict[str, Any]:
        """Wrap the latest message of a stored thread as a NIP-59 gift wrap and publish it."""
        thread = self.store.thread(thread_id)
        if thread is None:
            return {
                "ok": False,
                "status": "THREAD_NOT_FOUND",
                "error": f"thread not found: {thread_id}",
                "thread_id": thread_id,
                "published": 0,
                "failed": 0,
                "relays": [],
            }
        messages = thread.get("messages") or []
        if not messages:
            return {
                "ok": False,
                "status": "EMPTY_THREAD",
                "error": f"thread has no messages: {thread_id}",
                "thread_id": thread_id,
                "published": 0,
                "failed": 0,
                "relays": [],
            }
        latest = messages[-1]
        subject = thread.get("subject") or latest.get("intent") or intent
        human_markdown = latest.get("human_markdown", "") or ""
        typed_intent = latest.get("typed_intent") or {"command": intent, "args": {"to": to_address}}

        try:
            rumor, gift_wrap = self.hal.build_and_wrap_nip59(
                recipient_nostr_pub=recipient_nostr_pub,
                to_address=to_address,
                subject=subject,
                intent=intent,
                human_markdown=human_markdown,
                typed_intent=typed_intent,
                thread_id=thread_id,
            )
        except Exception as exc:  # noqa: BLE001 - report wrap failure as a structured summary
            return {
                "ok": False,
                "status": "WRAP_FAILED",
                "error": f"{type(exc).__name__}: {exc}",
                "thread_id": thread_id,
                "published": 0,
                "failed": len(self.relays),
                "relays": [],
            }

        relay_results: list[dict[str, Any]] = []
        published = 0
        for relay_url in self.relays:
            try:
                res = PublicNostrWSClient(relay_url, timeout=self.timeout).publish_event(gift_wrap)
                accepted = bool(res.get("accepted"))
                entry = {
                    "relay": relay_url,
                    "ok": accepted,
                    "connected": bool(res.get("connected")),
                    "accepted": accepted,
                    "message": str(res.get("message", "")),
                }
            except Exception as exc:  # noqa: BLE001 - publish_event already catches; belt and braces
                accepted = False
                entry = {
                    "relay": relay_url,
                    "ok": False,
                    "connected": False,
                    "accepted": False,
                    "message": f"{type(exc).__name__}: {exc}",
                }
            if accepted:
                published += 1
            relay_results.append(entry)

        failed = len(self.relays) - published
        return {
            "ok": published > 0,
            "status": "PUBLISHED" if published > 0 else "PUBLISH_FAILED",
            "thread_id": thread_id,
            "rumor_id": rumor["id"],
            "wrap_id": gift_wrap["id"],
            "subject": subject,
            "intent": intent,
            "recipient": recipient_nostr_pub,
            "to": to_address,
            "published": published,
            "failed": failed,
            "relays": relay_results,
        }

    def publish_nip17_message(
        self,
        recipient_nostr_pub: str,
        content: str,
        *,
        subject: str = "",
        reply_to: str = "",
        created_at: int | None = None,
        include_sender_copy: bool = True,
    ) -> dict[str, Any]:
        """Build a NIP-17 kind-14 rumor and publish its per-recipient gift wraps."""
        from postboxd.nip17 import build_chat_rumor, wrap_rumor_to_recipients

        try:
            rumor = build_chat_rumor(
                self.hal.nostr_pub_hex,
                [recipient_nostr_pub],
                content,
                created_at=created_at,
                reply_to=reply_to,
                subject=subject,
            )
            wraps = wrap_rumor_to_recipients(
                rumor,
                self.hal._nostr_priv,
                [recipient_nostr_pub],
                include_sender_copy=include_sender_copy,
            )
        except Exception as exc:  # noqa: BLE001 - structured failure summary
            return {
                "ok": False,
                "status": "WRAP_FAILED",
                "error": f"{type(exc).__name__}: {exc}",
                "published": 0,
                "failed": 0,
                "relays": [],
                "wrap_ids": [],
            }

        relay_results: list[dict[str, Any]] = []
        published = 0
        failed = 0
        for wrap in wraps:
            for relay_url in self.relays:
                try:
                    res = PublicNostrWSClient(relay_url, timeout=self.timeout).publish_event(wrap)
                    accepted = bool(res.get("accepted"))
                    entry = {
                        "relay": relay_url,
                        "wrap_id": wrap["id"],
                        "recipient": wrap["tags"][0][1] if wrap.get("tags") else "",
                        "ok": accepted,
                        "connected": bool(res.get("connected")),
                        "accepted": accepted,
                        "message": str(res.get("message", "")),
                    }
                except Exception as exc:  # noqa: BLE001
                    accepted = False
                    entry = {
                        "relay": relay_url,
                        "wrap_id": wrap["id"],
                        "recipient": wrap["tags"][0][1] if wrap.get("tags") else "",
                        "ok": False,
                        "connected": False,
                        "accepted": False,
                        "message": f"{type(exc).__name__}: {exc}",
                    }
                if accepted:
                    published += 1
                else:
                    failed += 1
                relay_results.append(entry)
        return {
            "ok": published > 0 and failed == 0,
            "status": "PUBLISHED" if published > 0 and failed == 0 else (
                "PUBLISH_FAILED" if published == 0 else "PARTIAL"
            ),
            "kind": rumor["kind"],
            "rumor_id": rumor["id"],
            "wrap_ids": [w["id"] for w in wraps],
            "recipient": recipient_nostr_pub,
            "subject": subject,
            "reply_to": reply_to,
            "published": published,
            "failed": failed,
            "relays": relay_results,
        }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _load_priv_hex(cli_value: str | None) -> str:
    """Return a validated 64-hex Nostr private key, or '' when none was supplied.

    Error messages never include the key material.
    """
    raw = (cli_value or os.environ.get("INBOX_NOSTR_PRIV_HEX", "") or "").strip()
    if not raw:
        return ""
    if raw[:2].lower() == "0x":
        raw = raw[2:]
    if len(raw) != 64:
        raise ValueError("Nostr private key must be exactly 64 hex characters")
    try:
        int(raw, 16)
    except ValueError as exc:
        raise ValueError("Nostr private key must be hexadecimal") from exc
    return raw.lower()


def nostr_sync_main(args: Any) -> int:
    """Entry point for `python -m inbox nostr-sync`; returns a process exit code."""
    try:
        priv_hex = _load_priv_hex(getattr(args, "priv_hex", None))
    except ValueError as exc:
        sys.stderr.write(f"nostr-sync: invalid key: {exc}\n")
        return 2
    if not priv_hex:
        sys.stderr.write(
            "nostr-sync: missing Nostr private key. Pass --priv-hex <64 hex> "
            "or set INBOX_NOSTR_PRIV_HEX.\n"
        )
        return 2

    relays_raw = getattr(args, "relays", None)
    if relays_raw is None or str(relays_raw).strip() == "":
        relays_raw = ",".join(DEFAULT_RELAYS)
    relays = [r.strip() for r in str(relays_raw).split(",") if r.strip()]
    if not relays:
        sys.stderr.write("nostr-sync: no relays configured (use --relays wss://host1,wss://host2)\n")
        return 2

    from .store import InboxStore

    hal = HardwareEnclaveHAL(
        handle="inbox",
        enclave_profile="TPM2.0",
        org_domain="dirgha.mail",
        _nostr_priv=priv_hex,
    )
    store = InboxStore(db_path=getattr(args, "db", None))
    bridge = NostrInboxBridge(store, hal, relays)
    once = bool(getattr(args, "once", False))
    interval = max(1.0, float(getattr(args, "interval", 15.0) or 15.0))
    try:
        while True:
            summary = bridge.pull_once()
            print(json.dumps(summary, indent=2, sort_keys=True), flush=True)
            if once:
                return 0
            time.sleep(interval)
    except KeyboardInterrupt:
        return 0
    finally:
        store.close()
