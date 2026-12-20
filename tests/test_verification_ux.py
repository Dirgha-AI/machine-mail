"""Tests for the verification UX: badges, quarantine split view, Autocrypt cross-check e2e."""
from __future__ import annotations

import base64
import json
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from inbox.server import InboxHTTPServer
from inbox.store import InboxStore
from inbox.verification import VerificationCenter, quarantine_view
from postboxd.email_interop import detect_autocrypt
from postboxd.keytransparency import KeyTransparencyLog
from postboxd.verification import (
    BADGE_STATES,
    badge_catalog,
    cross_check_autocrypt,
    normalize_fingerprint,
    verification_badge,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _autocrypt_info(addr: str = "alice@example.org") -> dict:
    """Parse a real (synthetic but well-formed) Autocrypt header via the public parser."""
    packet = b"\xc6\x0a" + bytes([4]) + b"\x00" * 9  # new-format tag 6, 10-byte body
    keydata = base64.b64encode(packet).decode("ascii")
    raw = (
        f"From: {addr}\r\nAutocrypt: addr={addr}; prefer-encrypt=mutual; keydata={keydata}\r\n"
        "Subject: key\r\n\r\nbody"
    ).encode()
    info = detect_autocrypt(raw)
    assert info is not None and info["fingerprint"]
    return info


class TestBadgeSemantics(unittest.TestCase):
    def test_every_state_has_a_word_and_an_icon(self) -> None:
        self.assertEqual(set(BADGE_STATES), {"verified", "failed", "unverified", "stale"})
        for state, spec in BADGE_STATES.items():
            badge = verification_badge(state)
            self.assertEqual(badge["state"], state)
            self.assertTrue(badge["word"], state)
            self.assertTrue(badge["icon"], state)
            self.assertEqual(badge["label"], f"{badge['icon']} {badge['word']}")
            # Never colour-only: the word and icon are text, and the aria label repeats them.
            self.assertIn(badge["word"], badge["aria_label"])
            self.assertEqual(badge["tone"], spec["tone"])
        self.assertEqual(len({b["word"] for b in (verification_badge(s) for s in BADGE_STATES)}), 4)
        self.assertEqual(len({b["icon"] for b in (verification_badge(s) for s in BADGE_STATES)}), 4)

    def test_unknown_state_degrades_to_unverified(self) -> None:
        for bad in ("", "trusted", "VERIFIED", None):
            badge = verification_badge(bad)  # type: ignore[arg-type]
            self.assertEqual(badge["state"], "unverified")
            self.assertEqual(badge["word"], "Unverified")

    def test_detail_and_catalog(self) -> None:
        badge = verification_badge("failed", detail="fingerprint mismatch", source="autocrypt")
        self.assertEqual(badge["detail"], "fingerprint mismatch")
        self.assertEqual(badge["source"], "autocrypt")
        self.assertIn("fingerprint mismatch", badge["aria_label"])
        catalog = badge_catalog()
        self.assertEqual(set(catalog), set(BADGE_STATES))


class TestAutocryptCrossCheck(unittest.TestCase):
    def test_match(self) -> None:
        info = _autocrypt_info()
        entry = {"address": "alice@example.org", "pgp_fingerprint": info["fingerprint"].lower()}
        result = cross_check_autocrypt(info, entry)
        self.assertEqual(result["state"], "verified")
        self.assertTrue(result["matched"])
        self.assertEqual(result["flags"], [])
        self.assertEqual(result["badge"]["word"], "Verified")
        self.assertEqual(result["autocrypt_fingerprint"], info["fingerprint"].upper())

    def test_mismatch(self) -> None:
        info = _autocrypt_info()
        entry = {"address": "alice@example.org", "pgp_fingerprint": "AB" * 20}
        result = cross_check_autocrypt(info, entry)
        self.assertEqual(result["state"], "failed")
        self.assertFalse(result["matched"])
        self.assertIn("AUTOCRYPT_FINGERPRINT_MISMATCH", result["flags"])
        self.assertEqual(result["badge"]["word"], "Failed")

    def test_address_mismatch(self) -> None:
        info = _autocrypt_info()
        entry = {"address": "mallory@example.org", "pgp_fingerprint": info["fingerprint"]}
        result = cross_check_autocrypt(info, entry)
        self.assertEqual(result["state"], "failed")
        self.assertIn("AUTOCRYPT_ADDRESS_MISMATCH", result["flags"])

    def test_unverifiable_inputs(self) -> None:
        info = _autocrypt_info()
        no_header = cross_check_autocrypt(None, {"address": "alice@example.org"})
        self.assertEqual(no_header["state"], "unverified")
        self.assertIn("NO_AUTOCRYPT_HEADER", no_header["flags"])
        no_entry = cross_check_autocrypt(info, None)
        self.assertEqual(no_entry["state"], "unverified")
        self.assertIn("NO_KT_ENTRY", no_entry["flags"])
        no_fp = cross_check_autocrypt(info, {"address": "alice@example.org"})
        self.assertEqual(no_fp["state"], "unverified")
        self.assertIn("NO_KT_FINGERPRINT", no_fp["flags"])
        broken = cross_check_autocrypt({"parse_error": "bad key", "fingerprint": None}, {"pgp_fingerprint": "AB"})
        self.assertEqual(broken["state"], "unverified")
        self.assertIn("AUTOCRYPT_KEY_UNPARSEABLE", broken["flags"])
        revoked = cross_check_autocrypt(info, {"address": "alice@example.org", "op": "revoke", "pgp_fingerprint": info["fingerprint"]})
        self.assertEqual(revoked["state"], "failed")
        self.assertIn("KT_ENTRY_REVOKED", revoked["flags"])

    def test_kt_entry_carries_the_fingerprint(self) -> None:
        info = _autocrypt_info()
        log = KeyTransparencyLog()
        entry = log.append(
            {"address": "alice@example.org", "pgp_fingerprint": ":".join(info["fingerprint"][i:i + 2] for i in range(0, len(info["fingerprint"]), 2)).lower()}
        )
        self.assertEqual(entry["pgp_fingerprint"], info["fingerprint"].upper())
        self.assertEqual(log.lookup("alice@example.org")["pgp_fingerprint"], info["fingerprint"].upper())
        self.assertEqual(cross_check_autocrypt(info, entry)["state"], "verified")
        # Entries without a fingerprint keep the old shape (no key added).
        self.assertNotIn("pgp_fingerprint", log.append({"address": "bob@example.org"}))
        self.assertEqual(normalize_fingerprint("ab:cd 12"), "ABCD12")


class TestQuarantineCenter(unittest.TestCase):
    OLD = "AA" * 20
    NEW = "BB" * 20

    def test_pin_observe_and_decide(self) -> None:
        center = VerificationCenter()
        self.assertIsNone(center.observe("bot@lab.mimp", self.OLD, "old-key", now=100))
        self.assertEqual(center.pins["bot@lab.mimp"]["fingerprint"], self.OLD)
        # Same key: nothing staged.
        self.assertIsNone(center.observe("bot@lab.mimp", self.OLD.lower(), now=101))
        # Different key: staged, never applied silently.
        change = center.observe("bot@lab.mimp", self.NEW, "new-key", reason="key_mismatch", kt_seq=7, now=102)
        assert change is not None
        self.assertEqual(change["state"], "pending")
        self.assertEqual(change["old"]["fingerprint"], self.OLD)
        self.assertEqual(change["new"]["fingerprint"], self.NEW)
        self.assertEqual(change["reason"], "key_mismatch")
        self.assertEqual(change["kt_seq"], 7)
        self.assertEqual(change["badge"]["word"], "Failed")
        self.assertEqual([a["id"] for a in change["actions"]], ["keep", "accept"])
        # Re-observing the same new key does not duplicate the change.
        center.observe("bot@lab.mimp", self.NEW, now=103)
        self.assertEqual(len(center.pending("bot@lab.mimp")), 1)
        self.assertEqual(center.pins["bot@lab.mimp"]["fingerprint"], self.OLD)

        kept = center.decide("bot@lab.mimp", "keep", now=110)
        self.assertEqual(kept["state"], "kept")
        self.assertEqual(kept["badge"]["word"], "Verified")
        self.assertEqual(center.pins["bot@lab.mimp"]["fingerprint"], self.OLD)
        self.assertEqual(center.pending("bot@lab.mimp"), [])

        center.observe("bot@lab.mimp", self.NEW, reason="contact_change", now=111)
        accepted = center.decide("bot@lab.mimp", "accept", now=112)
        self.assertEqual(accepted["state"], "accepted")
        self.assertEqual(center.pins["bot@lab.mimp"]["fingerprint"], self.NEW)
        self.assertEqual(accepted["decided_at"], 112)

    def test_errors_and_views(self) -> None:
        center = VerificationCenter()
        with self.assertRaises(ValueError):
            center.pin("", self.OLD)
        with self.assertRaises(ValueError):
            center.pin("x@y", "")
        with self.assertRaises(ValueError):
            center.observe("", self.OLD)
        center.observe("x@y", self.OLD, now=10)
        with self.assertRaises(KeyError):
            center.decide("x@y", "accept")
        center.observe("x@y", self.NEW, now=11)
        with self.assertRaises(ValueError):
            center.decide("x@y", "explode")
        view = center.view_for("x@y")
        self.assertEqual(view["badge"]["state"], "unverified")  # contact change, not a proven failure
        self.assertEqual(view["pending"]["old"]["short"], f"{self.OLD[:12]}…{self.OLD[-8:]}")
        stale = center.view_for("x@y", stale_after_seconds=0, now=10_000)
        self.assertEqual(stale["badge"]["state"], "unverified")  # pending wins over staleness
        center.decide("x@y", "keep")
        self.assertEqual(center.view_for("x@y", stale_after_seconds=0, now=10_000)["badge"]["state"], "stale")
        unknown = center.view_for("nobody@y")
        self.assertEqual(unknown["badge"]["state"], "unverified")
        self.assertIsNone(unknown["pin"])

    def test_round_trip(self) -> None:
        center = VerificationCenter()
        center.observe("a@b", self.OLD, "k1", now=1)
        center.observe("a@b", self.NEW, "k2", reason="split_view", now=2)
        restored = VerificationCenter.from_dict(json.loads(json.dumps(center.to_dict())))
        self.assertEqual(restored.pins, center.pins)
        self.assertEqual(restored.changes, center.changes)
        self.assertEqual(restored.pending("a@b")[0]["reason"], "split_view")
        self.assertEqual(VerificationCenter.from_dict(None).pins, {})
        self.assertEqual(VerificationCenter.from_dict({"pins": "bad"}).changes, [])

    def test_quarantine_view_defaults(self) -> None:
        view = quarantine_view({"address": "a@b", "reason": "unknown", "state": "pending"})
        self.assertEqual(view["reason"], "contact_change")
        self.assertEqual(view["old"]["short"], "(none)")
        self.assertEqual(len(view["actions"]), 2)
        resolved = quarantine_view({"address": "a@b", "state": "accepted"})
        self.assertEqual(resolved["actions"], [])
        self.assertEqual(resolved["badge"]["state"], "verified")


class TestVerificationHTTPFlow(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.store = InboxStore()
        cls.httpd = InboxHTTPServer(("127.0.0.1", 0), cls.store)
        cls.port = cls.httpd.server_port
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def _url(self, path: str) -> str:
        return f"http://127.0.0.1:{self.port}{path}"

    def _get(self, path: str) -> tuple[int, dict | str]:
        try:
            with urllib.request.urlopen(self._url(path), timeout=5) as response:
                raw = response.read().decode("utf-8")
                return response.status, json.loads(raw) if "json" in response.headers.get("Content-Type", "") else raw
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def _post(self, path: str, body: dict) -> tuple[int, dict]:
        request = urllib.request.Request(
            self._url(path),
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_e2e_quarantine_split_view_flow(self) -> None:
        self._post("/api/reset", {})
        address = "ops-alerts@dirgha.mail"
        old_fp, new_fp = "11" * 20, "22" * 20

        code, payload = self._get("/api/verification")
        self.assertEqual(code, 200)
        self.assertEqual(set(payload["badges"]), {"verified", "failed", "unverified", "stale"})
        self.assertEqual(payload["pending"], [])

        # First key: pinned silently.
        code, payload = self._post("/api/verification/observe", {"address": address, "fingerprint": old_fp, "key": "old"})
        self.assertEqual(code, 200)
        self.assertIsNone(payload["change"])
        self.assertEqual(payload["pending"], [])

        # Changed key: staged for review, the thread shows the split view.
        code, payload = self._post(
            "/api/verification/observe",
            {"address": address, "fingerprint": new_fp, "key": "new", "reason": "key_mismatch", "kt_seq": 3},
        )
        self.assertEqual(code, 200)
        self.assertIsNotNone(payload["change"])
        self.assertEqual(payload["change"]["state"], "pending")
        self.assertEqual(payload["change"]["badge"]["state"], "failed")

        code, thread = self._get("/api/thread/th-001")
        self.assertEqual(code, 200)
        verification = thread["verification"]
        self.assertEqual(verification["badge"]["state"], "failed")
        self.assertEqual(verification["pending"]["old"]["fingerprint"], old_fp)
        self.assertEqual(verification["pending"]["new"]["fingerprint"], new_fp)
        self.assertEqual(thread["task_state"], "input-required")
        code, state = self._get("/api/state")
        row = next(t for t in state["threads"] if t["id"] == "th-001")
        self.assertEqual(row["task_state"], "input-required")

        # Keep the old key: the pin does not move, the queue clears.
        code, payload = self._post("/api/verification/decide", {"address": address, "action": "keep"})
        self.assertEqual(code, 200)
        self.assertEqual(payload["change"]["state"], "kept")
        self.assertEqual(payload["view"]["pin"]["fingerprint"], old_fp)
        code, thread = self._get("/api/thread/th-001")
        self.assertIsNone(thread["verification"]["pending"])
        self.assertEqual(thread["verification"]["badge"]["state"], "verified")

        # A second change accepted moves the pin.
        self._post("/api/verification/observe", {"address": address, "fingerprint": new_fp})
        code, payload = self._post("/api/verification/decide", {"address": address, "action": "accept"})
        self.assertEqual(code, 200)
        self.assertEqual(payload["change"]["state"], "accepted")
        self.assertEqual(payload["view"]["pin"]["fingerprint"], new_fp)
        self.assertEqual(self.store.verification.pins[address]["fingerprint"], new_fp)

        # Re-deciding and bad input are rejected cleanly.
        self.assertEqual(self._post("/api/verification/decide", {"address": address, "action": "accept"})[0], 404)
        self.assertEqual(self._post("/api/verification/decide", {"address": address, "action": "explode"})[0], 400)
        self.assertEqual(self._post("/api/verification/observe", {"address": address, "fingerprint": ""})[0], 400)

    def test_ui_serves_badge_and_split_view(self) -> None:
        code, html = self._get("/")
        self.assertEqual(code, 200)
        assert isinstance(html, str)
        for marker in ("VBADGE", "vBadge", "quarantineHtml", "splitview", "Keep old key", "Accept new key", "aria-label"):
            self.assertIn(marker, html)


class TestRenderFixture(unittest.TestCase):
    """The UI has no browser harness here: a static HTML fixture stands in for screenshots."""

    def test_fixture_covers_badges_and_split_view(self) -> None:
        fixture = REPO_ROOT / "docs" / "screenshots" / "mm8-verification.html"
        self.assertTrue(fixture.exists(), f"missing render fixture {fixture}")
        html = fixture.read_text(encoding="utf-8")
        for state in BADGE_STATES.values():
            self.assertIn(state["word"], html)
            self.assertIn(state["icon"], html)
        for marker in ("Old key", "New key", "Keep old key", "Accept new key", "aria-label", "splitview"):
            self.assertIn(marker, html)
        # The fixture names its rendered captures so the docs cannot drift into fake screenshots.
        self.assertIn("mm8-verification.png", html)
        self.assertIn("mm8-inbox-quarantine.png", html)


if __name__ == "__main__":
    unittest.main()
