"""NIP-19 bech32/TLV encoding, decoding and rejection tests."""
from __future__ import annotations

import unittest

from postboxd.nip19 import (
    Nip19Error,
    _bech32_encode,
    _convertbits,
    _encode_raw,
    decode_naddr,
    decode_nevent,
    decode_nip19,
    decode_note,
    decode_npub,
    decode_nprofile,
    decode_nsec,
    encode_naddr,
    encode_nevent,
    encode_note,
    encode_npub,
    encode_nprofile,
    encode_nsec,
)

# Vectors from the NIP-19 specification.
NPUB_VECTOR = "npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w6"
NPUB_HEX = "3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d"
NSEC_VECTOR = "nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5"
NSEC_HEX = "67dea2ed018072d675f5415ecfaed7d2597555e202d85b3d65ea4e58d2d92ffa"
NPROFILE_VECTOR = (
    "nprofile1qqsrhuxx8l9ex335q7he0f09aej04zpazpl0ne2cgukyawd24mayt8g"
    "pp4mhxue69uhhytnc9e3k7mgpz4mhxue69uhkg6nzv9ejuumpv34kytnrdaksjlyr9p"
)


class TestNip19Vectors(unittest.TestCase):
    def test_npub_vector(self) -> None:
        self.assertEqual(decode_npub(NPUB_VECTOR), NPUB_HEX)
        self.assertEqual(encode_npub(NPUB_HEX), NPUB_VECTOR)
        self.assertEqual(decode_nip19(NPUB_VECTOR), {"type": "npub", "pubkey": NPUB_HEX})

    def test_nsec_vector(self) -> None:
        self.assertEqual(decode_nsec(NSEC_VECTOR), NSEC_HEX)
        self.assertEqual(encode_nsec(NSEC_HEX), NSEC_VECTOR)
        self.assertEqual(decode_nip19(NSEC_VECTOR), {"type": "nsec", "privkey": NSEC_HEX})

    def test_nprofile_vector(self) -> None:
        decoded = decode_nprofile(NPROFILE_VECTOR)
        self.assertEqual(decoded["pubkey"], NPUB_HEX)
        self.assertEqual(decoded["relays"], ["wss://r.x.com", "wss://djbas.sadkb.com"])
        self.assertEqual(
            encode_nprofile(NPUB_HEX, ["wss://r.x.com", "wss://djbas.sadkb.com"]),
            NPROFILE_VECTOR,
        )
        self.assertEqual(decode_nip19(NPROFILE_VECTOR), decoded)

    def test_note_roundtrip(self) -> None:
        event_id = "ab" * 32
        encoded = encode_note(event_id)
        self.assertTrue(encoded.startswith("note1"))
        self.assertEqual(decode_note(encoded), event_id)
        self.assertEqual(decode_nip19(encoded), {"type": "note", "id": event_id})

    def test_uppercase_bech32_accepted(self) -> None:
        self.assertEqual(decode_npub(NPUB_VECTOR.upper()), NPUB_HEX)


class TestNip19TlvEntities(unittest.TestCase):
    def test_nevent_roundtrip_with_metadata(self) -> None:
        event_id = "11" * 32
        author = "22" * 32
        encoded = encode_nevent(
            event_id,
            relays=["wss://relay.example", "ws://127.0.0.1:7777"],
            author=author,
            kind=10051,
        )
        self.assertTrue(encoded.startswith("nevent1"))
        decoded = decode_nevent(encoded)
        self.assertEqual(decoded["id"], event_id)
        self.assertEqual(decoded["author"], author)
        self.assertEqual(decoded["kind"], 10051)
        self.assertEqual(decoded["relays"], ["wss://relay.example", "ws://127.0.0.1:7777"])
        self.assertEqual(decode_nip19(encoded), decoded)

    def test_nevent_minimal(self) -> None:
        event_id = "33" * 32
        decoded = decode_nevent(encode_nevent(event_id))
        self.assertEqual(decoded["id"], event_id)
        self.assertIsNone(decoded["author"])
        self.assertIsNone(decoded["kind"])
        self.assertEqual(decoded["relays"], [])

    def test_naddr_roundtrip(self) -> None:
        identifier = "ops-alerts"
        pubkey = "44" * 32
        encoded = encode_naddr(identifier, pubkey, 30023, relays=["wss://relay.example"])
        self.assertTrue(encoded.startswith("naddr1"))
        decoded = decode_naddr(encoded)
        self.assertEqual(decoded["identifier"], identifier)
        self.assertEqual(decoded["pubkey"], pubkey)
        self.assertEqual(decoded["kind"], 30023)
        self.assertEqual(decoded["relays"], ["wss://relay.example"])
        self.assertEqual(decode_nip19(encoded), decoded)

    def test_naddr_empty_identifier_allowed(self) -> None:
        encoded = encode_naddr("", "55" * 32, 10002)
        decoded = decode_naddr(encoded)
        self.assertEqual(decoded["identifier"], "")
        self.assertEqual(decoded["kind"], 10002)

    def test_unknown_tlv_types_are_ignored(self) -> None:
        # type 0 pubkey, type 9 unknown (ignored), type 1 relay
        payload = b"\x00\x20" + bytes.fromhex("66" * 32) + b"\x09\x03abc" + b"\x01\x0d" + b"wss://r.x.com"
        encoded = _encode_raw("nprofile", payload)
        decoded = decode_nprofile(encoded)
        self.assertEqual(decoded["pubkey"], "66" * 32)
        self.assertEqual(decoded["relays"], ["wss://r.x.com"])


class TestNip19Rejections(unittest.TestCase):
    def assertCode(self, code: str, fn, *args) -> None:
        with self.assertRaises(Nip19Error) as ctx:
            fn(*args)
        self.assertEqual(ctx.exception.code, code)

    def test_bad_checksum(self) -> None:
        bad = NPUB_VECTOR[:-1] + ("q" if NPUB_VECTOR[-1] != "q" else "p")
        self.assertCode("BAD_CHECKSUM", decode_npub, bad)

    def test_mixed_case_rejected(self) -> None:
        mixed = "Npub" + NPUB_VECTOR[4:]
        self.assertCode("MIXED_CASE", decode_npub, mixed)

    def test_invalid_character_and_format(self) -> None:
        self.assertCode("INVALID_CHARACTER", decode_npub, "npub1" + "b" * 58)
        self.assertCode("INVALID_FORMAT", decode_npub, "npub")
        self.assertCode("INVALID_FORMAT", decode_npub, "1qqqqqq")
        self.assertCode("EMPTY", decode_npub, "")

    def test_too_long(self) -> None:
        self.assertCode("TOO_LONG", decode_npub, "npub1" + "q" * 5000)

    def test_bech32m_rejected(self) -> None:
        from postboxd.nip19 import _bech32_polymod, _hrp_expand, _CHARSET, _convertbits

        data = _convertbits(bytes.fromhex(NPUB_HEX), 8, 5, pad=True)
        values = _hrp_expand("npub") + data
        polymod = _bech32_polymod(values + [0] * 6) ^ 0x2BC830A3
        checksum = [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]
        bech32m = "npub1" + "".join(_CHARSET[d] for d in data + checksum)
        self.assertCode("BECH32M_NOT_ALLOWED", decode_npub, bech32m)

    def test_wrong_prefix_and_unsupported_prefix(self) -> None:
        self.assertCode("WRONG_PREFIX", decode_npub, NSEC_VECTOR)
        self.assertCode("WRONG_PREFIX", decode_nsec, NPUB_VECTOR)
        self.assertCode("WRONG_PREFIX", decode_note, NPUB_VECTOR)
        unsupported = _bech32_encode("nrelay", _convertbits(b"wss://r.x.com", 8, 5, pad=True))
        self.assertCode("UNSUPPORTED_PREFIX", decode_nip19, unsupported)

    def test_bare_length_and_hex_validation(self) -> None:
        short = _encode_raw("npub", b"\x00" * 31)
        self.assertCode("INVALID_LENGTH", decode_npub, short)
        self.assertCode("INVALID_HEX", encode_npub, "AB" * 32)
        self.assertCode("INVALID_HEX", encode_npub, "zz" * 32)
        self.assertCode("INVALID_HEX", encode_note, "00" * 31)

    def test_tlv_truncation_and_duplicates(self) -> None:
        truncated = _encode_raw("nprofile", b"\x00\x20" + b"\x11" * 10)
        self.assertCode("TRUNCATED_TLV", decode_nprofile, truncated)
        dup = _encode_raw(
            "nprofile",
            b"\x00\x20" + bytes.fromhex("11" * 32) + b"\x00\x20" + bytes.fromhex("22" * 32),
        )
        self.assertCode("DUPLICATE_TLV", decode_nprofile, dup)

    def test_tlv_missing_required_fields(self) -> None:
        no_special = _encode_raw("nprofile", b"\x01\x0d" + b"wss://r.x.com")
        self.assertCode("MISSING_TLV", decode_nprofile, no_special)
        bad_pub_len = _encode_raw("nprofile", b"\x00\x1f" + b"\x11" * 31)
        self.assertCode("INVALID_LENGTH", decode_nprofile, bad_pub_len)
        nevent_no_id = _encode_raw("nevent", b"\x03\x04\x00\x00\x00\x01")
        self.assertCode("MISSING_TLV", decode_nevent, nevent_no_id)
        nevent_bad_kind = _encode_raw(
            "nevent", b"\x00\x20" + bytes.fromhex("11" * 32) + b"\x03\x02\x00\x01"
        )
        self.assertCode("INVALID_LENGTH", decode_nevent, nevent_bad_kind)
        naddr_missing_author = _encode_raw(
            "naddr", b"\x00\x01x" + b"\x03\x04\x00\x00\x00\x01"
        )
        self.assertCode("MISSING_TLV", decode_naddr, naddr_missing_author)
        naddr_bad_kind = _encode_raw(
            "naddr",
            b"\x00\x01x" + b"\x02\x20" + bytes.fromhex("11" * 32) + b"\x03\x02\x00\x01",
        )
        self.assertCode("INVALID_LENGTH", decode_naddr, naddr_bad_kind)

    def test_tlv_invalid_relay_and_identifier(self) -> None:
        bad_relay = _encode_raw(
            "nprofile",
            b"\x00\x20" + bytes.fromhex("11" * 32) + b"\x01\x02\xff\xfe",
        )
        self.assertCode("INVALID_TLV", decode_nprofile, bad_relay)
        bad_utf8 = _encode_raw(
            "naddr",
            b"\x00\x02\xff\xfe"
            + b"\x02\x20"
            + bytes.fromhex("11" * 32)
            + b"\x03\x04\x00\x00\x00\x01",
        )
        self.assertCode("INVALID_TLV", decode_naddr, bad_utf8)

    def test_encoder_bounds(self) -> None:
        self.assertCode("INVALID_KIND", encode_nevent, "11" * 32, (), None, -1)
        self.assertCode("INVALID_KIND", encode_nevent, "11" * 32, (), None, True)
        self.assertCode("INVALID_KIND", encode_naddr, "x", "11" * 32, 2**32)
        self.assertCode("INVALID_RELAY", encode_nprofile, "11" * 32, ["wss://r\u00e9lay.example"])
        self.assertCode("INVALID_TLV_LENGTH", encode_naddr, "x" * 256, "11" * 32, 1)


if __name__ == "__main__":
    unittest.main()
