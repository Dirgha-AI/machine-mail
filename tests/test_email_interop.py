"""Tests for postboxd.email_interop: MIME build/parse, header minimization, Autocrypt presence."""
from __future__ import annotations

import base64
import email
import email.policy
import unittest

from postboxd.email_interop import (
    build_mime_message,
    detect_autocrypt,
    header_minimization,
    parse_mime_headers,
)


class TestBuildMimeMessage(unittest.TestCase):
    def test_has_required_headers(self) -> None:
        raw = build_mime_message("alice@example.org", "bob@example.net", "Hello", "Body")
        self.assertRegex(raw, r"(?m)^Message-ID: <[0-9a-f]{32}@example\.org>$")
        self.assertRegex(raw, r"(?m)^Date: .+$")
        self.assertRegex(raw, r"(?m)^MIME-Version: 1\.0$")
        self.assertRegex(raw, r'(?m)^Content-Type: text/plain; charset="utf-8"$')
        self.assertNotIn("References:", raw)
        self.assertNotIn("In-Reply-To:", raw)

    def test_message_ids_are_unique(self) -> None:
        a = build_mime_message("a@x.org", "b@y.org", "s", "body")
        b = build_mime_message("a@x.org", "b@y.org", "s", "body")
        self.assertNotEqual(
            parse_mime_headers(a.encode())["message_id"],
            parse_mime_headers(b.encode())["message_id"],
        )

    def test_extra_headers_are_added(self) -> None:
        raw = build_mime_message(
            "a@x.org", "b@y.org", "s", "body", extra_headers={"X-MIMP-Intent": "text.message"}
        )
        self.assertIn("X-MIMP-Intent: text.message", raw)

    def test_extra_headers_cannot_override_managed_headers(self) -> None:
        with self.assertRaises(ValueError):
            build_mime_message(
                "a@x.org", "b@y.org", "s", "body", extra_headers={"Message-ID": "<forged@x>"}
            )

    def test_rejects_invalid_addresses(self) -> None:
        with self.assertRaises(ValueError):
            build_mime_message("not-an-address", "b@y.org", "s", "body")
        with self.assertRaises(ValueError):
            build_mime_message("a@x.org", "", "s", "body")


class TestParseMimeHeaders(unittest.TestCase):
    def test_roundtrip_build_then_parse(self) -> None:
        raw = build_mime_message(
            "alice@example.org", "bob@example.net", "Hello", "Body line one.\nLine two."
        )
        parsed = parse_mime_headers(raw.encode("utf-8"))
        self.assertEqual(parsed["from"], "alice@example.org")
        self.assertEqual(parsed["to"], "bob@example.net")
        self.assertEqual(parsed["subject"], "Hello")
        self.assertTrue(parsed["message_id"].endswith("@example.org"))
        self.assertEqual(parsed["references"], [])
        self.assertIsNone(parsed["in_reply_to"])
        self.assertEqual(parsed["thread_root_id"], parsed["message_id"])
        self.assertEqual(parsed["received"], [])

    def test_non_ascii_subject_and_body(self) -> None:
        subject = "Grüße – naïve café ✓"
        body = "Héllo wörld ✓\nZweite Zeile – ünïcode."
        raw = build_mime_message("alice@example.org", "bob@example.net", subject, body)
        # Subject must be RFC 2047 encoded on the wire, not raw 8-bit.
        self.assertIn("=?utf-8?", raw.lower())
        parsed = parse_mime_headers(raw.encode("utf-8"))
        self.assertEqual(parsed["subject"], subject)
        # set_content() terminates the payload with a newline, per RFC 5322.
        self.assertEqual(
            email.message_from_string(raw, policy=email.policy.default).get_content().rstrip("\n"),
            body,
        )

    def test_explicit_latin1_encoded_word(self) -> None:
        raw = b"Subject: =?iso-8859-1?q?caf=E9?=\r\nFrom: a@b.org\r\n\r\nbody"
        self.assertEqual(parse_mime_headers(raw)["subject"], "café")

    def test_threading_chain(self) -> None:
        root = build_mime_message("a@x.org", "b@y.org", "root", "root body")
        root_id = parse_mime_headers(root.encode())["message_id"]

        reply = build_mime_message(
            "b@y.org", "a@x.org", "Re: root", "reply body",
            thread_root_id=root_id, in_reply_to=root_id,
        )
        parsed_reply = parse_mime_headers(reply.encode())
        reply_id = parsed_reply["message_id"]
        self.assertEqual(parsed_reply["in_reply_to"], root_id)
        self.assertEqual(parsed_reply["references"], [root_id])
        self.assertEqual(parsed_reply["thread_root_id"], root_id)

        second = build_mime_message(
            "a@x.org", "b@y.org", "Re: root", "second reply",
            thread_root_id=root_id, in_reply_to=reply_id,
        )
        parsed_second = parse_mime_headers(second.encode())
        self.assertEqual(parsed_second["in_reply_to"], reply_id)
        self.assertEqual(parsed_second["references"], [root_id, reply_id])
        self.assertEqual(parsed_second["thread_root_id"], root_id)

    def test_in_reply_to_without_thread_root(self) -> None:
        raw = build_mime_message(
            "a@x.org", "b@y.org", "Re: something", "body", in_reply_to="parent@x.org"
        )
        parsed = parse_mime_headers(raw.encode())
        self.assertEqual(parsed["in_reply_to"], "parent@x.org")
        self.assertEqual(parsed["references"], ["parent@x.org"])

    def test_message_id_extraction_and_received_trace(self) -> None:
        raw = (
            b"Message-ID: <abc@example.org>\r\n"
            b"Received: from a.example.org by b.example.net; Fri, 1 Jan 2026 00:00:00 +0000\r\n"
            b"Received: from c.example.org by a.example.org;\r\n"
            b"\tFri, 1 Jan 2026 00:00:01 +0000\r\n"
            b"Subject: trace\r\n\r\nbody"
        )
        parsed = parse_mime_headers(raw)
        self.assertEqual(parsed["message_id"], "abc@example.org")
        self.assertEqual(
            parsed["received"],
            [
                "from a.example.org by b.example.net; Fri, 1 Jan 2026 00:00:00 +0000",
                "from c.example.org by a.example.org; Fri, 1 Jan 2026 00:00:01 +0000",
            ],
        )

    def test_malformed_input_raises_value_error(self) -> None:
        for bad in (b"", b"   \r\n", b"not a header line at all", b"\nbody only\n"):
            with self.assertRaises(ValueError, msg=bad):
                parse_mime_headers(bad)
        with self.assertRaises(ValueError):
            parse_mime_headers(b"Subject: ok\r\nThis line breaks the header block\r\n")


class TestHeaderMinimization(unittest.TestCase):
    RAW = (
        b"From: alice@example.org\r\n"
        b"To: bob@example.net\r\n"
        b"Subject: hi\r\n"
        b"Message-ID: <abc@example.org>\r\n"
        b"References: <root@example.org> <abc@example.org>\r\n"
        b"In-Reply-To: <abc@example.org>\r\n"
        b"DKIM-Signature: v=1; a=ed25519-sha256; d=example.org; s=sel;\r\n"
        b" h=from:to:subject:message-id;\r\n"
        b" b=abc123\r\n"
        b"User-Agent: SomeMail 9.9\r\n"
        b"X-Mailer: FingerprintMail\r\n"
        b"X-Client-Version: 4.2.0\r\n"
        b"X-Originating-IP: [203.0.113.7]\r\n"
        b"X-Delta-Chat-Version: 2.0\r\n"
        b"Received: from relay.example.org by mx.example.net; Fri, 1 Jan 2026 00:00:00 +0000\r\n"
        b"Autocrypt: addr=alice@example.org; keydata=AAAA\r\n"
        b"\r\n"
        b"Body mentions User-Agent: but must not be stripped.\r\n"
    )

    def test_strips_fingerprints_keeps_threading_and_dkim(self) -> None:
        out = header_minimization(self.RAW)
        headers = out.split(b"\r\n\r\n", 1)[0].decode("ascii")
        self.assertNotIn("User-Agent:", headers)
        self.assertNotIn("X-Mailer:", headers)
        self.assertNotIn("X-Client-Version:", headers)
        self.assertNotIn("X-Originating-IP:", headers)
        self.assertNotIn("X-Delta-Chat-Version:", headers)
        for kept in (
            "Message-ID: <abc@example.org>",
            "References: <root@example.org> <abc@example.org>",
            "In-Reply-To: <abc@example.org>",
            "DKIM-Signature:",
            " h=from:to:subject:message-id;",
            "Received: from relay.example.org",
            "Autocrypt: addr=alice@example.org",
        ):
            self.assertIn(kept, headers)

    def test_body_is_untouched_and_line_endings_preserved(self) -> None:
        out = header_minimization(self.RAW)
        self.assertTrue(out.startswith(b"From: alice@example.org\r\n"))
        self.assertTrue(out.endswith(b"Body mentions User-Agent: but must not be stripped.\r\n"))

    def test_stripped_header_drops_its_folded_continuation(self) -> None:
        raw = (
            b"Subject: hi\r\n"
            b"User-Agent: SomeMail\r\n"
            b" (compatible; folded continuation)\r\n"
            b"Message-ID: <keep@example.org>\r\n\r\nbody"
        )
        out = header_minimization(raw)
        self.assertNotIn(b"compatible", out)
        self.assertIn(b"Message-ID: <keep@example.org>", out)

    def test_malformed_input_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            header_minimization(b"")
        with self.assertRaises(ValueError):
            header_minimization(b"Subject: x\r\nbroken line without colon\r\n")


class TestDetectAutocrypt(unittest.TestCase):
    @staticmethod
    def _message_with_autocrypt(value: str) -> bytes:
        return f"From: alice@example.org\r\nAutocrypt: {value}\r\nSubject: key\r\n\r\nbody".encode(
            "utf-8"
        )

    @staticmethod
    def _fake_public_key_packet(version: int) -> bytes:
        # New-format tag 6 packet, 10-byte body: version octet + filler.
        return b"\xc6\x0a" + bytes([version]) + b"\x00" * 9

    def test_absent_header_returns_none(self) -> None:
        self.assertIsNone(detect_autocrypt(b"Subject: no key here\r\n\r\nbody"))

    def test_parses_addr_keydata_and_fingerprint_length(self) -> None:
        keydata = base64.b64encode(self._fake_public_key_packet(4)).decode("ascii")
        raw = self._message_with_autocrypt(
            f"addr=alice@example.org; prefer-encrypt=mutual; keydata={keydata}"
        )
        info = detect_autocrypt(raw)
        assert info is not None
        self.assertEqual(info["addr"], "alice@example.org")
        self.assertEqual(info["prefer_encrypt"], "mutual")
        self.assertEqual(info["keydata"], keydata)
        self.assertEqual(info["keydata_bytes"], 12)
        self.assertEqual(info["key_version"], 4)
        self.assertEqual(info["fingerprint_length"], 20)  # v4 -> SHA-1 fingerprint
        self.assertIsNone(info["parse_error"])

    def test_v6_key_reports_32_byte_fingerprint(self) -> None:
        keydata = base64.b64encode(self._fake_public_key_packet(6)).decode("ascii")
        info = detect_autocrypt(self._message_with_autocrypt(f"keydata={keydata}"))
        assert info is not None
        self.assertEqual(info["key_version"], 6)
        self.assertEqual(info["fingerprint_length"], 32)
        self.assertIsNone(info["addr"])

    def test_critical_attributes_are_listed(self) -> None:
        keydata = base64.b64encode(self._fake_public_key_packet(4)).decode("ascii")
        info = detect_autocrypt(
            self._message_with_autocrypt(f"addr=a@b.org; _custom=1; keydata={keydata}")
        )
        assert info is not None
        self.assertEqual(info["critical_attrs"], ["_custom"])

    def test_bad_keydata_is_reported_not_crashed(self) -> None:
        not_base64 = detect_autocrypt(self._message_with_autocrypt("addr=a@b.org; keydata=!!!bad!!!"))
        assert not_base64 is not None
        self.assertIsNone(not_base64["fingerprint_length"])
        self.assertIsNotNone(not_base64["parse_error"])

        not_a_key = detect_autocrypt(
            self._message_with_autocrypt("addr=a@b.org; keydata=" + base64.b64encode(b"junk").decode())
        )
        assert not_a_key is not None
        self.assertIsNone(not_a_key["key_version"])
        self.assertIsNotNone(not_a_key["parse_error"])

    def test_no_keydata_attribute_is_reported(self) -> None:
        info = detect_autocrypt(self._message_with_autocrypt("addr=a@b.org"))
        assert info is not None
        self.assertIsNone(info["keydata_bytes"])
        self.assertIn("keydata", info["parse_error"])

    def test_malformed_message_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            detect_autocrypt(b"")


if __name__ == "__main__":
    unittest.main()
