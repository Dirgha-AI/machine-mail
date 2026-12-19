"""Tests for OpenPGP armor/packet parsing in postboxd.email_interop.

The embedded key is a PUBLIC test key, fetched from the GnuPG source tree's
sample key directory. It is never a private/secret key block.

Source URL:
https://raw.githubusercontent.com/gpg/gnupg/master/tests/openpgp/samplekeys/eddsa-sample-1-pub.asc
(upstream: https://github.com/gpg/gnupg/blob/master/tests/openpgp/samplekeys/eddsa-sample-1-pub.asc)

The file's own header, kept below, publishes the fingerprint independently of
this test, so the fingerprint assertions cross-check the implementation rather
than restating it:

    pub   ed25519/97965A9A 2014-08-19
          Key fingerprint = C959 BDBA FA32 A2F8 9A15  3B67 8CFD E121 9796 5A9A
          Keygrip = 0DD40284FF992CD24DC4AAC367037E066FCEE26A
    uid       [ unknown] EdDSA sample key 1 (draft-koch-eddsa-for-openpgp-00)
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import unittest

from postboxd.email_interop import (
    armor_decode,
    crc24,
    detect_autocrypt,
    iter_packets,
    parse_public_key,
    self_signatures,
)

EDDSA_SAMPLE_KEY_ARMOR = """-----BEGIN PGP PUBLIC KEY BLOCK-----
Version: GnuPG v2

mDMEU/NfCxYJKwYBBAHaRw8BAQdAPwmJlL3ZFu1AUxl5NOSofIBzOhKA1i+AEJku
Q+47JAa0NEVkRFNBIHNhbXBsZSBrZXkgMSAoZHJhZnQta29jaC1lZGRzYS1mb3It
b3BlbnBncC0wMCmIeQQTFggAIQUCU/NfCwIbAwULCQgHAgYVCAkKCwIEFgIDAQIe
AQIXgAAKCRCM/eEhl5ZamnNOAP9pKn5wz3jPsgy9p65zxz1+xJEr/cczFQx/tYkk
49tkeAD+P9jJE4SFD2lVofxn1e22H7YLvcVyHDOA9gpYWTNXiAU=
=Jbi7
-----END PGP PUBLIC KEY BLOCK-----
"""

# Published in the key file header: C959 BDBA FA32 A2F8 9A15 3B67 8CFD E121 9796 5A9A
EDDSA_SAMPLE_FINGERPRINT = "C959BDBAFA32A2F89A153B678CFDE12197965A9A"
# The header shows the short key ID 97965A9A; the full v4 key ID is the last 8 bytes.
EDDSA_SAMPLE_KEY_ID = EDDSA_SAMPLE_FINGERPRINT[-16:]
EDDSA_SAMPLE_SHORT_KEY_ID = "97965A9A"
# A different public key's fingerprint (taken from a GnuPG sample key filename),
# used as a "not the primary key" issuer.
OTHER_PUBLIC_FINGERPRINT = "E657FB607BB4F21C90BB6651BC067AF28BC90111"

# Armor checksum of the block above, as emitted by GnuPG: "=Jbi7".
EDDSA_ARMOR_CHECKSUM = "Jbi7"


def _sample_key_bytes() -> bytes:
    return armor_decode(EDDSA_SAMPLE_KEY_ARMOR)


class TestArmorDecode(unittest.TestCase):
    def test_decodes_gnupg_armored_public_key(self) -> None:
        data = _sample_key_bytes()
        self.assertEqual(len(data), 230)
        # Old-format tag-6 packet header (0x98 = 10 011 000).
        self.assertEqual(data[0], 0x98)

    def test_crc24_matches_the_armor_checksum(self) -> None:
        data = _sample_key_bytes()
        expected = int.from_bytes(base64.b64decode(EDDSA_ARMOR_CHECKSUM), "big")
        self.assertEqual(crc24(data), expected)
        self.assertEqual(crc24(data), 0x25B8BB)

    def test_crc24_empty_input_is_the_init_value(self) -> None:
        self.assertEqual(crc24(b""), 0xB704CE)

    def test_crlf_and_lf_armor_decode_identically(self) -> None:
        self.assertEqual(
            armor_decode(EDDSA_SAMPLE_KEY_ARMOR.replace("\n", "\r\n")),
            _sample_key_bytes(),
        )

    def test_rejects_bad_crc24_checksum(self) -> None:
        corrupted = EDDSA_SAMPLE_KEY_ARMOR.replace("=Jbi7", "=Jbi8")
        with self.assertRaises(ValueError):
            armor_decode(corrupted)

    def test_rejects_missing_end_line(self) -> None:
        truncated = EDDSA_SAMPLE_KEY_ARMOR.split("-----END")[0]
        with self.assertRaises(ValueError):
            armor_decode(truncated)

    def test_rejects_mismatched_armor_labels(self) -> None:
        with self.assertRaises(ValueError):
            armor_decode(
                EDDSA_SAMPLE_KEY_ARMOR.replace(
                    "-----END PGP PUBLIC KEY BLOCK-----", "-----END PGP PRIVATE KEY BLOCK-----"
                )
            )

    def test_rejects_invalid_base64_body(self) -> None:
        with self.assertRaises(ValueError):
            armor_decode(EDDSA_SAMPLE_KEY_ARMOR.replace("mDMEU/Nf", "!!!!!///"))

    def test_rejects_empty_body(self) -> None:
        with self.assertRaises(ValueError):
            armor_decode("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n-----END PGP PUBLIC KEY BLOCK-----\n")

    def test_rejects_body_after_checksum(self) -> None:
        with self.assertRaises(ValueError):
            armor_decode(EDDSA_SAMPLE_KEY_ARMOR.replace("=Jbi7", "=Jbi7\nmDME"))

    def test_rejects_non_str(self) -> None:
        with self.assertRaises(TypeError):
            armor_decode(_sample_key_bytes())  # type: ignore[arg-type]

    def test_ignores_armor_headers(self) -> None:
        with_extra_headers = EDDSA_SAMPLE_KEY_ARMOR.replace(
            "Version: GnuPG v2", "Version: GnuPG v2\nComment: public test key"
        )
        self.assertEqual(armor_decode(with_extra_headers), _sample_key_bytes())


class TestIterPackets(unittest.TestCase):
    def test_real_key_packet_sequence(self) -> None:
        tags = [tag for tag, _ in iter_packets(_sample_key_bytes())]
        self.assertEqual(tags[0], 6)  # public-key packet
        self.assertIn(13, tags)  # user ID
        self.assertIn(2, tags)  # signature

    def test_new_format_one_octet_length(self) -> None:
        self.assertEqual(list(iter_packets(b"\xc6\x03\x04\x00\x01")), [(6, b"\x04\x00\x01")])

    def test_new_format_two_octet_length(self) -> None:
        # 0xC0 0x00 encodes 192: ((192 - 192) << 8) + 0 + 192.
        packets = list(iter_packets(b"\xc6\xc0\x00" + b"\x00" * 192))
        self.assertEqual(len(packets), 1)
        self.assertEqual(packets[0][0], 6)
        self.assertEqual(len(packets[0][1]), 192)

    def test_new_format_five_octet_length(self) -> None:
        self.assertEqual(
            list(iter_packets(b"\xc6\xff\x00\x00\x00\x03abc")), [(6, b"abc")]
        )

    def test_old_format_lengths(self) -> None:
        self.assertEqual(list(iter_packets(b"\x98\x03abc")), [(6, b"abc")])
        self.assertEqual(list(iter_packets(b"\x99\x00\x03abc")), [(6, b"abc")])
        self.assertEqual(
            list(iter_packets(b"\x9a\x00\x00\x00\x03abc")), [(6, b"abc")]
        )

    def test_old_format_indeterminate_length_runs_to_end(self) -> None:
        self.assertEqual(list(iter_packets(b"\x9babcdef")), [(6, b"abcdef")])

    def test_multiple_packets(self) -> None:
        self.assertEqual(
            list(iter_packets(b"\x98\x01a\xc6\x02bc")), [(6, b"a"), (6, b"bc")]
        )

    def test_empty_input_yields_nothing(self) -> None:
        self.assertEqual(list(iter_packets(b"")), [])

    def test_partial_body_length_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            list(iter_packets(b"\xc6\xe1ab"))  # 0xE1 = partial, 2-octet chunk

    def test_truncated_header_is_rejected(self) -> None:
        for truncated in (b"\xc6", b"\xc6\xc0", b"\xc6\xff\x00\x00", b"\x99\x00"):
            with self.assertRaises(ValueError, msg=truncated):
                list(iter_packets(truncated))

    def test_truncated_body_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            list(iter_packets(b"\xc6\x05abc"))

    def test_non_packet_byte_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            list(iter_packets(b"junk"))

    def test_tag_zero_is_rejected(self) -> None:
        for tag_zero in (b"\xc0\x00", b"\x80"):
            with self.assertRaises(ValueError, msg=tag_zero):
                list(iter_packets(tag_zero))


class TestParsePublicKey(unittest.TestCase):
    def test_real_v4_key_matches_published_fingerprint(self) -> None:
        key = parse_public_key(_sample_key_bytes())
        self.assertEqual(key["version"], 4)
        self.assertEqual(key["fingerprint"], EDDSA_SAMPLE_FINGERPRINT)
        self.assertEqual(key["key_id"], EDDSA_SAMPLE_KEY_ID)
        self.assertTrue(key["key_id"].endswith(EDDSA_SAMPLE_SHORT_KEY_ID))
        self.assertEqual(key["algorithm"], 22)  # EdDSA
        self.assertGreater(key["key_material_length"], 0)
        created = datetime.datetime.fromtimestamp(key["created"], tz=datetime.timezone.utc)
        self.assertEqual(created.date(), datetime.date(2014, 8, 19))  # per the key header

    def test_synthetic_v4_fingerprint(self) -> None:
        body = b"\x04" + (1_700_000_000).to_bytes(4, "big") + b"\x01" + b"\x01\x02\x03"
        packet = b"\xc6" + bytes([len(body)]) + body
        expected = hashlib.sha1(
            b"\x99" + len(body).to_bytes(2, "big") + body
        ).hexdigest().upper()
        key = parse_public_key(packet)
        self.assertEqual(key["version"], 4)
        self.assertEqual(key["fingerprint"], expected)
        self.assertEqual(key["key_id"], expected[-16:])
        self.assertEqual(key["key_material_length"], 3)

    def test_synthetic_v6_fingerprint(self) -> None:
        material = b"\x01\x02\x03"
        body = b"\x06" + (1_700_000_000).to_bytes(4, "big") + b"\x1b" + len(material).to_bytes(4, "big") + material
        packet = b"\xc6" + bytes([len(body)]) + body
        expected = hashlib.sha256(
            b"\x9a" + len(body).to_bytes(8, "big") + body
        ).hexdigest().upper()
        key = parse_public_key(packet)
        self.assertEqual(key["version"], 6)
        self.assertEqual(key["fingerprint"], expected)
        self.assertEqual(key["key_id"], expected[:16])  # v6: high-order 64 bits
        self.assertEqual(key["key_material_length"], 3)

    def test_skips_non_key_packets_before_the_key(self) -> None:
        # A user ID packet (tag 13) followed by the real key packet.
        data = b"\xcd\x02hi" + _sample_key_bytes()
        key = parse_public_key(data)
        self.assertEqual(key["fingerprint"], EDDSA_SAMPLE_FINGERPRINT)

    def test_rejects_stream_without_a_key_packet(self) -> None:
        with self.assertRaises(ValueError):
            parse_public_key(b"\xcb\x03abc")  # literal data packet

    def test_rejects_truncated_key_packet(self) -> None:
        with self.assertRaises(ValueError):
            parse_public_key(b"\xc6\x05\x04\x00")

    def test_rejects_unsupported_key_version(self) -> None:
        with self.assertRaises(ValueError):
            parse_public_key(b"\xc6\x06\x03\x00\x00\x00\x00\x01\x00\x00")

    def test_rejects_v6_material_length_mismatch(self) -> None:
        body = b"\x06" + b"\x00" * 4 + b"\x1b" + (5).to_bytes(4, "big") + b"\x01\x02"
        with self.assertRaises(ValueError):
            parse_public_key(b"\xc6" + bytes([len(body)]) + body)


class TestSelfSignatures(unittest.TestCase):
    def test_real_key_self_signature_is_apparent(self) -> None:
        signatures = self_signatures(_sample_key_bytes(), EDDSA_SAMPLE_FINGERPRINT)
        self.assertEqual(len(signatures), 1)
        signature = signatures[0]
        self.assertEqual(signature["version"], 4)
        self.assertEqual(signature["signature_type"], 0x13)  # positive certification
        self.assertEqual(signature["issuer_key_id"], EDDSA_SAMPLE_KEY_ID)
        self.assertIsNone(signature["issuer_fingerprint"])
        self.assertIs(signature["is_self_signature"], True)

    def test_fingerprint_comparison_is_case_insensitive(self) -> None:
        signatures = self_signatures(
            _sample_key_bytes(), EDDSA_SAMPLE_FINGERPRINT.lower()
        )
        self.assertIs(signatures[0]["is_self_signature"], True)

    def test_different_primary_key_is_not_self(self) -> None:
        signatures = self_signatures(_sample_key_bytes(), OTHER_PUBLIC_FINGERPRINT)
        self.assertIs(signatures[0]["is_self_signature"], False)

    def test_signature_without_issuer_is_unknown(self) -> None:
        body = b"\x04\x13\x16\x08\x00\x00\x00\x00"  # v4, no hashed/unhashed subpackets
        signatures = self_signatures(
            b"\xc2" + bytes([len(body)]) + body, EDDSA_SAMPLE_FINGERPRINT
        )
        self.assertEqual(len(signatures), 1)
        self.assertIsNone(signatures[0]["issuer_key_id"])
        self.assertIsNone(signatures[0]["is_self_signature"])

    def test_v6_signature_with_issuer_fingerprint(self) -> None:
        fingerprint = bytes(range(32))  # synthetic 32-byte v6-shaped fingerprint
        subpacket = bytes([1 + 1 + len(fingerprint), 0x21, 6]) + fingerprint
        # Issuer Fingerprint (33), critical bit clear, key version 6.
        body = (
            b"\x06\x13\x1b\x08"
            + len(subpacket).to_bytes(4, "big")
            + subpacket
            + (0).to_bytes(4, "big")
        )
        signatures = self_signatures(
            b"\xc2" + bytes([len(body)]) + body, fingerprint.hex()
        )
        self.assertEqual(len(signatures), 1)
        self.assertEqual(signatures[0]["issuer_fingerprint"], fingerprint.hex().upper())
        self.assertIs(signatures[0]["is_self_signature"], True)

    def test_rejects_invalid_fingerprints(self) -> None:
        for bad in ("zz", "AABB", ""):
            with self.assertRaises(ValueError, msg=bad):
                self_signatures(b"", bad)
        with self.assertRaises(TypeError):
            self_signatures(b"", b"\x00" * 20)  # type: ignore[arg-type]


class TestDetectAutocryptWithParsedKey(unittest.TestCase):
    @staticmethod
    def _message(keydata: bytes) -> bytes:
        encoded = base64.b64encode(keydata).decode("ascii")
        return (
            f"From: alice@example.org\r\n"
            f"Autocrypt: addr=alice@example.org; prefer-encrypt=mutual; keydata={encoded}\r\n"
            f"Subject: key\r\n\r\nbody"
        ).encode("ascii")

    def test_reports_fingerprint_key_id_algorithm_and_self_signature(self) -> None:
        info = detect_autocrypt(self._message(_sample_key_bytes()))
        assert info is not None
        self.assertIsNone(info["parse_error"])
        self.assertEqual(info["key_version"], 4)
        self.assertEqual(info["fingerprint_length"], 20)
        self.assertEqual(info["fingerprint"], EDDSA_SAMPLE_FINGERPRINT)
        self.assertEqual(info["key_id"], EDDSA_SAMPLE_KEY_ID)
        self.assertEqual(info["algorithm"], 22)
        self.assertIs(info["has_self_signature"], True)
        self.assertEqual(info["addr"], "alice@example.org")

    def test_key_without_signatures_has_no_self_signature(self) -> None:
        body = b"\x04" + b"\x00" * 4 + b"\x01" + b"\x01\x02\x03"
        info = detect_autocrypt(self._message(b"\xc6" + bytes([len(body)]) + body))
        assert info is not None
        self.assertIsNone(info["parse_error"])
        self.assertIsNotNone(info["fingerprint"])
        self.assertIs(info["has_self_signature"], False)

    def test_unparseable_key_is_reported_not_crashed(self) -> None:
        info = detect_autocrypt(self._message(b"\xc6\x05\x04\x00"))
        assert info is not None
        self.assertIsNone(info["fingerprint"])
        self.assertIsNone(info["has_self_signature"])
        self.assertIsNotNone(info["parse_error"])


if __name__ == "__main__":
    unittest.main()
