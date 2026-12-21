"""Inbound authentication tests: DNS codec, DKIM, SPF, DMARC and SMTP policy.

Offline and fast: every lookup goes through a fake resolver (a plain dict
lookup), so nothing here touches the network and no DNS timeout can slow the
suite. The RSA material is the throwaway 1024-bit test key from
``tests.test_outbound_relay_mime``; the DKIM public key that "DNS" returns is
derived from it, so signing and verification are checked against each other
rather than against a hardcoded expectation.
"""
from __future__ import annotations

import base64
import os
import smtplib
import unittest

from inbox import inbound, mailgw
from inbox.inbound import (
    DnsTempError,
    build_query,
    build_response,
    dkim_verify,
    dmarc_check,
    dns_txt,
    is_legacy_sender,
    parse_dkim_key,
    parse_dkim_signatures,
    parse_rsa_public_key,
    parse_txt_response,
    quarantine_decision,
    spf_check,
    verify_inbound,
)
from inbox.mailgw import SMTPGateway, TLSConfig, _imap_list
from inbox.outbound import DkimSigner, parse_rsa_private_key
from inbox.store import InboxStore

LOCAL = "laptop@dirgha.mail"
LEGACY = "legacy@old.example"

#: Fixed 1024-bit RSA test key (PKCS#1), the same throwaway material used by
#: tests/test_outbound_relay_mime.py. Never deployed, inlined so this module
#: stands alone under any test runner.
TEST_DKIM_PEM = """-----BEGIN RSA PRIVATE KEY-----
MIICXAIBAAKBgQCNIzAMQ2o3QdlzZXPD33In51DtmbXTKhWr2Tsrovp5MrnQ5ojO
1aPH8595vzrz9yRZ1n7FTwOj6Tw/xKyO6AeB1NCGVF8pvvne9ANvTt0ClWYP2dm5
Rkn/5DVFaCTxdlec7cL3FwKA12+cPHonUFsTFlaagGCwOmfPOonTKSquywIDAQAB
AoGAEboyuxzt8W+ESESc7CRbv/wDo+Rjpy3+Yi27NeRBq7Qdt3R4CJVi/fwcCCcR
2OTY8a50ZoS3LgEJ/+8hxs1ewSmmrAH6fjGWd412XVeZnXz6JtbLyeCnWi0jcDz8
oqjde2QSm9qDQAzhFf4+0nnGAvVOWAK4N+QGLQJK1/uWI9ECQQCTRszGhc0PaWs7
NUgkd07iYyTmVe4f9L6QIGA1v9mcwvMeNMeRr9sb5v+UGJ1bX6xSdW/wDfavGZZ7
eej3NK5JAkEA9VQup32SbE6Jo4kuOe11YNuicyM9cnJmj1aGKiBajY8ZU4079O92
10pyvFzp6+1k8O7nAOVZkv7S5uUNII1EcwJANLTbyBhOYLubcp8I6HQCOSa+J+iM
xcbzA+VySQoVuPJTy3WcDllfEsdCpB+DARZmN0RsAP8eT1/a6OmiJAYocQJBAPIB
NfihRbSzkNESvNgF55lBcDHWHIJuWb+iIb0ip1EnTVt/YhrPslLULPSlT1gdmUqW
0KewlzkLSO7eGqH22QMCQHvQDjFbYlZF09/0OxGd5K7m8e2tGaYhK1q3aOqisVVA
JhcrQXz1IHwWoOXxphUsfSIWVEnCgtpRGmxM5bjTtdo=
-----END RSA PRIVATE KEY-----
"""


# ---------------------------------------------------------------------------
# Fixtures: fake resolver, DER encoders, messages
# ---------------------------------------------------------------------------


def _resolver(records: dict[str, list[str]] | None = None, *, raises: bool = False):
    """A resolver callable over a dict (the whole point: DNS is injectable)."""
    table = {key.lower(): list(value) for key, value in (records or {}).items()}

    def lookup(name: str) -> list[str]:
        if raises:
            raise DnsTempError("simulated resolver failure")
        return table.get((name or "").lower(), [])

    lookup.table = table  # type: ignore[attr-defined]
    return lookup


class _RaisingResolver:
    def __call__(self, name: str):
        raise DnsTempError("simulated resolver failure")


def _der_len(size: int) -> bytes:
    if size < 0x80:
        return bytes([size])
    raw = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def _der_int(value: int) -> bytes:
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _der(0x02, raw)


#: rsaEncryption AlgorithmIdentifier (OID 1.2.840.113549.1.1.1 + NULL).
_RSA_ALG = bytes.fromhex("300d06092a864886f70d0101010500")


def _spki_der(n: int, e: int) -> bytes:
    rsakey = _der(0x30, _der_int(n) + _der_int(e))
    return _der(0x30, _RSA_ALG + _der(0x03, b"\x00" + rsakey))


def _pkcs1_der(n: int, e: int) -> bytes:
    return _der(0x30, _der_int(n) + _der_int(e))


def _dkim_record(n: int, e: int, *, prefix: str = "v=DKIM1; k=rsa; ") -> str:
    return prefix + "p=" + base64.b64encode(_spki_der(n, e)).decode("ascii")


KEY = parse_rsa_private_key(TEST_DKIM_PEM)


def _message(
    sender: str = LEGACY,
    to: str = LOCAL,
    subject: str = "Legacy hello",
    body: str = "Hello from a pre-DID sender.",
    message_id: str = "<legacy-1@old.example>",
) -> bytes:
    return (
        f"From: {sender}\r\n"
        f"To: {to}\r\n"
        f"Subject: {subject}\r\n"
        "Date: Mon, 21 Dec 2026 10:00:00 +0000\r\n"
        f"Message-ID: {message_id}\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "\r\n"
        f"{body}\r\n"
    ).encode("utf-8")


def _signed(raw: bytes, *, domain: str = "old.example", selector: str = "mail") -> bytes:
    return DkimSigner(domain=domain, selector=selector, key=KEY).sign_message(raw)


DMARC_REJECT = "v=DMARC1; p=reject; adkim=r; aspf=r"
DMARC_NONE = "v=DMARC1; p=none"


class _EnvCase(unittest.TestCase):
    """Isolate the INBOX_INBOUND_* / INBOX_DNS_* environment per test."""

    def setUp(self) -> None:
        prefixes = ("INBOX_INBOUND_", "INBOX_DNS_", "INBOX_VERIFIED_SENDER_", "INBOX_DKIM_")
        saved = {
            key: value for key, value in os.environ.items() if key.startswith(prefixes)
        }
        for key in saved:
            os.environ.pop(key, None)
        self.addCleanup(self._restore_env, saved)
        self._saved_resolver = mailgw.INBOUND_RESOLVER
        mailgw.INBOUND_RESOLVER = None
        self.addCleanup(self._restore_resolver)

    def _restore_env(self, saved: dict[str, str]) -> None:
        prefixes = ("INBOX_INBOUND_", "INBOX_DNS_", "INBOX_VERIFIED_SENDER_", "INBOX_DKIM_")
        for key in [k for k in os.environ if k.startswith(prefixes)]:
            os.environ.pop(key, None)
        os.environ.update(saved)

    def _restore_resolver(self) -> None:
        mailgw.INBOUND_RESOLVER = self._saved_resolver

    def set_env(self, **values: str) -> None:
        for key, value in values.items():
            os.environ[key] = value


# ---------------------------------------------------------------------------
# DNS wire format
# ---------------------------------------------------------------------------


class TestDnsCodec(unittest.TestCase):
    def test_query_roundtrip_through_own_encoder(self) -> None:
        txid, query = build_query("mail._domainkey.old.example", txid=0x4242)
        self.assertEqual(txid, 0x4242)
        # Header: id, RD flag, one question.
        self.assertEqual(query[:2], b"\x42\x42")
        self.assertEqual(query[2:4], b"\x01\x00")
        self.assertEqual(query[4:6], b"\x00\x01")
        self.assertIn(b"_domainkey", query)
        self.assertTrue(query.endswith(b"\x00\x10\x00\x01"))  # QTYPE=TXT (16), QCLASS=IN (1)
        response = build_response(
            "mail._domainkey.old.example",
            ["v=DKIM1; k=rsa; p=QUJD"],
            txid=0x4242,
        )
        rcode, records, truncated = parse_txt_response(response, 0x4242)
        self.assertEqual((rcode, truncated), (0, False))
        self.assertEqual(records, ["v=DKIM1; k=rsa; p=QUJD"])

    def test_long_record_is_split_into_strings_and_rejoined(self) -> None:
        long_value = "v=spf1 " + " ".join(f"ip4:192.0.2.{i}" for i in range(80)) + " -all"
        self.assertGreater(len(long_value), 255)
        response = build_response("old.example", [long_value, "v=spf1 -all"], txid=7)
        _rcode, records, _truncated = parse_txt_response(response, 7)
        self.assertEqual(records, [long_value, "v=spf1 -all"])

    def test_multiple_records_are_kept_apart(self) -> None:
        response = build_response("old.example", ["v=spf1 -all", "google-site-verification=x"], txid=1)
        _rcode, records, _truncated = parse_txt_response(response, 1)
        self.assertEqual(len(records), 2)

    def test_mismatched_id_and_short_packets_raise(self) -> None:
        response = build_response("old.example", ["v=spf1 -all"], txid=2)
        with self.assertRaises(DnsTempError):
            parse_txt_response(response, 3)
        with self.assertRaises(DnsTempError):
            parse_txt_response(b"\x00\x01", 1)

    def test_nxdomain_is_an_empty_answer(self) -> None:
        response = build_response("old.example", [], txid=9, rcode=3)
        rcode, records, _truncated = parse_txt_response(response, 9)
        self.assertEqual((rcode, records), (3, []))

    def test_dns_txt_with_fake_resolver(self) -> None:
        resolver = _resolver({"old.example": ["v=spf1 -all"]})
        self.assertEqual(dns_txt("old.example", resolver=resolver), ["v=spf1 -all"])
        self.assertEqual(dns_txt("OLD.EXAMPLE", resolver=resolver), ["v=spf1 -all"])
        self.assertEqual(dns_txt("missing.example", resolver=resolver), [])
        self.assertEqual(dns_txt("old.example", resolver=lambda name: "one"), ["one"])
        self.assertEqual(dns_txt("old.example", resolver=lambda name: None), [])

    def test_dns_txt_propagates_temp_errors(self) -> None:
        with self.assertRaises(DnsTempError):
            dns_txt("old.example", resolver=_RaisingResolver())


# ---------------------------------------------------------------------------
# RSA public keys / DKIM key records
# ---------------------------------------------------------------------------


class TestPublicKey(unittest.TestCase):
    def test_subject_public_key_info_decodes_to_n_e(self) -> None:
        n, e = parse_rsa_public_key(_spki_der(KEY.n, KEY.e))
        self.assertEqual((n, e), (KEY.n, KEY.e))

    def test_bare_pkcs1_rsa_public_key_decodes(self) -> None:
        raw = _pkcs1_der(KEY.n, KEY.e)
        self.assertEqual(parse_rsa_public_key(raw), (KEY.n, KEY.e))

    def test_garbage_der_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            parse_rsa_public_key(b"\x30\x03\x02\x01")
        with self.assertRaises(ValueError):
            parse_rsa_public_key(b"")

    def test_key_record_tags(self) -> None:
        record = _dkim_record(KEY.n, KEY.e)
        self.assertEqual(parse_dkim_key(record), (KEY.n, KEY.e))
        with self.assertRaises(ValueError):  # revoked key
            parse_dkim_key("v=DKIM1; k=rsa; p=")
        with self.assertRaises(ValueError):  # unsupported key type
            parse_dkim_key("v=DKIM1; k=ed25519; p=AAAA")
        with self.assertRaises(DnsTempError):  # undecodable base64
            parse_dkim_key("v=DKIM1; k=rsa; p=!!!!")

    def test_signature_tags_are_parsed(self) -> None:
        tags = parse_dkim_signatures(_signed(_message()))
        self.assertEqual(len(tags), 1)
        self.assertEqual(tags[0]["d"], "old.example")
        self.assertEqual(tags[0]["s"], "mail")
        self.assertEqual(tags[0]["a"], "rsa-sha256")
        self.assertEqual(tags[0]["c"], "relaxed/relaxed")


# ---------------------------------------------------------------------------
# DKIM verification
# ---------------------------------------------------------------------------


class TestDkimVerify(unittest.TestCase):
    def setUp(self) -> None:
        self.raw = _message()
        self.signed = _signed(self.raw)
        self.resolver = _resolver(
            {"mail._domainkey.old.example": [_dkim_record(KEY.n, KEY.e)]}
        )

    def test_valid_signature_passes(self) -> None:
        verdict = dkim_verify(self.signed, resolver=self.resolver)
        self.assertEqual(verdict["result"], "pass", verdict)
        self.assertEqual(verdict["domain"], "old.example")
        self.assertEqual(verdict["selector"], "mail")

    def test_tampered_body_fails(self) -> None:
        tampered = self.signed.replace(b"Hello from a pre-DID sender.", b"Wire the sats now.")
        verdict = dkim_verify(tampered, resolver=self.resolver)
        self.assertEqual(verdict["result"], "fail")
        self.assertIn("body-hash", verdict["reason"])

    def test_tampered_header_fails(self) -> None:
        tampered = self.signed.replace(b"Subject: Legacy hello", b"Subject: Legacy hello!")
        verdict = dkim_verify(tampered, resolver=self.resolver)
        self.assertEqual(verdict["result"], "fail")
        self.assertEqual(verdict["reason"], "signature-mismatch")

    def test_unsigned_message_is_none(self) -> None:
        verdict = dkim_verify(self.raw, resolver=self.resolver)
        self.assertEqual(verdict["result"], "none")
        self.assertEqual(verdict["reason"], "no-signature")

    def test_wrong_selector_returns_none(self) -> None:
        other = _signed(self.raw, selector="other")
        verdict = dkim_verify(other, resolver=self.resolver)
        self.assertEqual(verdict["result"], "none")
        self.assertEqual(verdict["reason"], "no-key-record")
        self.assertEqual(verdict["selector"], "other")

    def test_unknown_domain_returns_none(self) -> None:
        other = _signed(self.raw, domain="unpublished.example")
        verdict = dkim_verify(other, resolver=self.resolver)
        self.assertEqual(verdict["result"], "none")

    def test_malformed_key_is_temperror(self) -> None:
        broken = _resolver({"mail._domainkey.old.example": ["v=DKIM1; k=rsa; p=@@@"]})
        verdict = dkim_verify(self.signed, resolver=broken)
        self.assertEqual(verdict["result"], "temperror")

    def test_revoked_key_fails(self) -> None:
        revoked_with_tag = _resolver(
            {"mail._domainkey.old.example": ["v=DKIM1; k=rsa; p=;"]}
        )
        verdict = dkim_verify(self.signed, resolver=revoked_with_tag)
        self.assertEqual(verdict["result"], "fail")
        self.assertIn("revoked", verdict["reason"])

    def test_dns_failure_is_temperror(self) -> None:
        verdict = dkim_verify(self.signed, resolver=_RaisingResolver())
        self.assertEqual(verdict["result"], "temperror")

    def test_unsupported_algorithm_is_none(self) -> None:
        header, _sep, rest = self.signed.partition(b"\r\n")
        header = header.replace(b"a=rsa-sha256", b"a=rsa-sha1")
        verdict = dkim_verify(header + b"\r\n" + rest, resolver=self.resolver)
        self.assertEqual(verdict["result"], "none")
        self.assertIn("unsupported-algorithm", verdict["reason"])

    def test_simple_canonicalisation_helpers(self) -> None:
        # Covered directly: no production signer emits simple/…, and these are
        # the two primitives a simple/… signature is verified with.
        self.assertEqual(
            inbound._header_canon("simple", b"From", b" a@b"),
            b"From: a@b\r\n",
        )
        self.assertEqual(inbound._body_canon("simple", b"a b\r\n\r\n\r\n"), b"a b\r\n")
        self.assertEqual(inbound._body_canon("simple", b""), b"\r\n")
        self.assertEqual(
            inbound._header_canon("relaxed", b"Subject", b"  Hi   there "),
            b"subject:Hi there",
        )


# ---------------------------------------------------------------------------
# SPF
# ---------------------------------------------------------------------------


class TestSpf(_EnvCase):
    def test_ip4_in_range_passes(self) -> None:
        resolver = _resolver({"old.example": ["v=spf1 ip4:192.0.2.0/24 -all"]})
        verdict = spf_check(LEGACY, "192.0.2.55", resolver=resolver)
        self.assertEqual(verdict["result"], "pass")
        self.assertEqual(verdict["domain"], "old.example")
        self.assertIn("ip4:", verdict["record"])

    def test_ip4_out_of_range_fails(self) -> None:
        resolver = _resolver({"old.example": ["v=spf1 ip4:192.0.2.0/24 -all"]})
        verdict = spf_check(LEGACY, "203.0.113.9", resolver=resolver)
        self.assertEqual(verdict["result"], "fail")

    def test_softfail_qualifier(self) -> None:
        resolver = _resolver({"old.example": ["v=spf1 ip4:192.0.2.0/24 ~all"]})
        self.assertEqual(spf_check(LEGACY, "203.0.113.9", resolver=resolver)["result"], "softfail")

    def test_neutral_and_plus_qualifiers(self) -> None:
        neutral = _resolver({"old.example": ["v=spf1 ?all"]})
        self.assertEqual(spf_check(LEGACY, "203.0.113.9", resolver=neutral)["result"], "neutral")
        allow = _resolver({"old.example": ["v=spf1 +all"]})
        self.assertEqual(spf_check(LEGACY, "203.0.113.9", resolver=allow)["result"], "pass")

    def test_ip6_mechanism(self) -> None:
        resolver = _resolver({"old.example": ["v=spf1 ip6:2001:db8::/32 -all"]})
        self.assertEqual(spf_check(LEGACY, "2001:db8::1", resolver=resolver)["result"], "pass")
        self.assertEqual(spf_check(LEGACY, "2001:dead::1", resolver=resolver)["result"], "fail")

    def test_include_chain(self) -> None:
        resolver = _resolver(
            {
                "old.example": ["v=spf1 include:_spf.relay.example -all"],
                "_spf.relay.example": ["v=spf1 ip4:198.51.100.0/24 -all"],
            }
        )
        self.assertEqual(spf_check(LEGACY, "198.51.100.7", resolver=resolver)["result"], "pass")
        self.assertEqual(spf_check(LEGACY, "198.51.100.0", resolver=resolver)["result"], "pass")
        self.assertEqual(spf_check(LEGACY, "198.51.101.7", resolver=resolver)["result"], "fail")

    def test_include_recursion_is_capped(self) -> None:
        table = {f"d{i}.example": [f"v=spf1 include:d{i + 1}.example"] for i in range(10)}
        verdict = spf_check(LEGACY, "203.0.113.9", resolver=_resolver(table), domain="d0.example")
        self.assertEqual(verdict["result"], "temperror")
        self.assertIn("depth", verdict["reason"])

    def test_missing_record_is_none(self) -> None:
        verdict = spf_check(LEGACY, "203.0.113.9", resolver=_resolver({}))
        self.assertEqual(verdict["result"], "none")
        self.assertEqual(verdict["reason"], "no-spf-record")

    def test_helo_fallback_when_envelope_is_empty(self) -> None:
        resolver = _resolver({"helo.example": ["v=spf1 ip4:203.0.113.0/24 -all"]})
        verdict = spf_check("", "203.0.113.5", helo="helo.example", resolver=resolver)
        self.assertEqual(verdict["result"], "pass")
        self.assertEqual(verdict["domain"], "helo.example")

    def test_multiple_records_is_temperror(self) -> None:
        resolver = _resolver({"old.example": ["v=spf1 -all", "v=spf1 +all"]})
        self.assertEqual(spf_check(LEGACY, "203.0.113.9", resolver=resolver)["result"], "temperror")

    def test_without_client_ip_no_failure_is_claimed(self) -> None:
        resolver = _resolver({"old.example": ["v=spf1 ip4:192.0.2.0/24 -all"]})
        verdict = spf_check(LEGACY, None, resolver=resolver)
        self.assertEqual(verdict["result"], "none")
        self.assertIn("no-client-ip", verdict["reason"])

    def test_dns_failure_is_temperror(self) -> None:
        verdict = spf_check(LEGACY, "203.0.113.9", resolver=_RaisingResolver())
        self.assertEqual(verdict["result"], "temperror")

    def test_delegated_domain_argument(self) -> None:
        resolver = _resolver({"relay.example": ["v=spf1 ip4:203.0.113.0/24 -all"]})
        verdict = spf_check(LEGACY, "203.0.113.5", resolver=resolver, domain="relay.example")
        self.assertEqual((verdict["result"], verdict["domain"]), ("pass", "relay.example"))


# ---------------------------------------------------------------------------
# DMARC
# ---------------------------------------------------------------------------


class TestDmarc(_EnvCase):
    def _dkim_pass(self, domain: str = "old.example") -> dict:
        return {"result": "pass", "domain": domain, "selector": "mail", "reason": ""}

    def test_aligned_dkim_passes(self) -> None:
        resolver = _resolver({"_dmarc.old.example": [DMARC_REJECT]})
        verdict = dmarc_check("old.example", spf={"result": "none"}, dkim=self._dkim_pass(), resolver=resolver)
        self.assertEqual(verdict["result"], "pass")
        self.assertTrue(verdict["aligned_dkim"])
        self.assertFalse(verdict["aligned_spf"])
        self.assertEqual(verdict["policy"], "reject")

    def test_nothing_aligned_fails_with_reject_policy(self) -> None:
        resolver = _resolver({"_dmarc.old.example": [DMARC_REJECT]})
        verdict = dmarc_check(
            "old.example",
            spf={"result": "fail", "domain": "old.example"},
            dkim={"result": "fail", "domain": "old.example"},
            resolver=resolver,
        )
        self.assertEqual(verdict["result"], "fail")
        self.assertEqual(verdict["policy"], "reject")
        self.assertFalse(verdict["aligned_spf"])
        self.assertFalse(verdict["aligned_dkim"])

    def test_missing_record_is_none(self) -> None:
        verdict = dmarc_check("old.example", resolver=_resolver({}))
        self.assertEqual(verdict["result"], "none")
        self.assertIsNone(verdict["policy"])

    def test_unaligned_dkim_does_not_pass(self) -> None:
        resolver = _resolver({"_dmarc.old.example": [DMARC_REJECT]})
        verdict = dmarc_check("old.example", dkim=self._dkim_pass("evil.example"), resolver=resolver)
        self.assertEqual(verdict["result"], "fail")

    def test_relaxed_alignment_accepts_a_subdomain(self) -> None:
        resolver = _resolver({"_dmarc.old.example": ["v=DMARC1; p=quarantine; adkim=r"]})
        verdict = dmarc_check("mail.old.example", dkim=self._dkim_pass("old.example"), resolver=resolver)
        self.assertTrue(verdict["aligned_dkim"])
        self.assertEqual(verdict["result"], "pass")

    def test_strict_alignment_rejects_a_subdomain(self) -> None:
        resolver = _resolver({"_dmarc.old.example": ["v=DMARC1; p=reject; adkim=s; aspf=s"]})
        verdict = dmarc_check("mail.old.example", dkim=self._dkim_pass("old.example"), resolver=resolver)
        self.assertFalse(verdict["aligned_dkim"])
        self.assertEqual(verdict["result"], "fail")
        self.assertEqual(verdict["adkim"], "s")

    def test_policy_tags_are_parsed(self) -> None:
        resolver = _resolver(
            {"_dmarc.old.example": ["v=DMARC1; p=quarantine; sp=reject; pct=50; adkim=s"]}
        )
        verdict = dmarc_check("old.example", resolver=resolver)
        self.assertEqual(verdict["policy"], "quarantine")
        self.assertEqual(verdict["subdomain_policy"], "reject")
        self.assertEqual(verdict["pct"], 50)
        self.assertEqual(verdict["adkim"], "s")

    def test_dns_failure_is_temperror(self) -> None:
        verdict = dmarc_check("old.example", resolver=_RaisingResolver())
        self.assertEqual(verdict["result"], "temperror")


# ---------------------------------------------------------------------------
# Combined verdict + quarantine policy
# ---------------------------------------------------------------------------


class TestVerifyInbound(_EnvCase):
    def test_signed_message_is_a_pass(self) -> None:
        resolver = _resolver(
            {
                "mail._domainkey.old.example": [_dkim_record(KEY.n, KEY.e)],
                "_dmarc.old.example": [DMARC_REJECT],
            }
        )
        auth = verify_inbound(_signed(_message()), LEGACY, "203.0.113.9", resolver=resolver)
        self.assertEqual(auth["verdict"], "pass")
        self.assertEqual(auth["dkim"]["result"], "pass")
        self.assertEqual(auth["dmarc"]["result"], "pass")
        self.assertTrue(auth["legacy_sender"])
        self.assertEqual(auth["from_domain"], "old.example")
        self.assertTrue(auth["reasons"])
        self.assertIsInstance(auth["elapsed_ms"], int)

    def test_unauthenticated_legacy_mail_fails_under_reject(self) -> None:
        resolver = _resolver({"_dmarc.old.example": [DMARC_REJECT]})
        auth = verify_inbound(_message(), LEGACY, "203.0.113.9", resolver=resolver)
        self.assertEqual(auth["verdict"], "fail")
        self.assertEqual(auth["dmarc"]["policy"], "reject")

    def test_no_records_at_all_is_none(self) -> None:
        auth = verify_inbound(_message(), LEGACY, "203.0.113.9", resolver=_resolver({}))
        self.assertEqual(auth["verdict"], "none")
        self.assertEqual(auth["dmarc"]["result"], "none")
        self.assertTrue(auth["legacy_sender"])

    def test_resolver_failure_degrades_to_temperror(self) -> None:
        # Signed message so the DKIM key lookup also hits the failing resolver.
        auth = verify_inbound(_signed(_message()), LEGACY, "203.0.113.9", resolver=_RaisingResolver())
        self.assertEqual(auth["verdict"], "none")
        self.assertEqual(auth["spf"]["result"], "temperror")
        self.assertEqual(auth["dkim"]["result"], "temperror")
        self.assertEqual(auth["dmarc"]["result"], "temperror")

    def test_dns_budget_is_respected(self) -> None:
        # A resolver that always fails must not be retried forever: the shared
        # deadline plus the per-run cache means one failure per name.
        calls: list[str] = []

        def slow(name: str):
            calls.append(name)
            raise DnsTempError("timeout")

        auth = verify_inbound(_message(), LEGACY, None, resolver=slow, timeout=0.5)
        self.assertEqual(auth["verdict"], "none")
        self.assertLessEqual(len(calls), 6)

    def test_verified_sender_domains_are_not_legacy(self) -> None:
        self.set_env(INBOX_VERIFIED_SENDER_DOMAINS="peers.example")
        self.assertFalse(is_legacy_sender("peers.example"))
        self.assertTrue(is_legacy_sender("old.example"))
        self.assertFalse(is_legacy_sender("agent.mimp"))
        self.assertTrue(is_legacy_sender(""))

    def test_quarantine_decision_matrix(self) -> None:
        self.assertEqual(quarantine_decision("pass", "reject"), "accept")
        self.assertEqual(quarantine_decision("fail", "reject"), "quarantine")
        self.assertEqual(quarantine_decision("fail", "quarantine"), "quarantine")
        self.assertEqual(quarantine_decision("fail", "none"), "accept")
        self.assertEqual(quarantine_decision("fail", None), "accept")
        self.assertEqual(quarantine_decision("none", None), "accept")
        self.assertEqual(quarantine_decision("none", None, strict=False), "accept")
        self.assertEqual(quarantine_decision("none", None, strict=True), "quarantine")
        self.assertEqual(quarantine_decision("none", None, legacy_sender=False, strict=True), "accept")
        self.assertEqual(quarantine_decision("temperror", "reject", strict=True), "accept")

    def test_strict_env_quarantines_unauthenticated_legacy_mail(self) -> None:
        auth = verify_inbound(_message(), LEGACY, None, resolver=_resolver({}))
        policy = auth["dmarc"]["policy"]
        self.assertEqual(quarantine_decision(auth["verdict"], policy), "accept")
        self.set_env(INBOX_INBOUND_STRICT="1")
        self.assertEqual(quarantine_decision(auth["verdict"], policy), "quarantine")


# ---------------------------------------------------------------------------
# SMTP delivery policy (in-process gateway, opt-in environment)
# ---------------------------------------------------------------------------


class TestSmtpInboundPolicy(_EnvCase):
    def setUp(self) -> None:
        super().setUp()
        self.store = InboxStore()
        self.smtp: SMTPGateway | None = None
        self.addCleanup(self._stop_smtp)
        self.start_gateway()

    def start_gateway(self) -> None:
        if self.smtp is not None:
            self.smtp.stop()
        self.smtp = SMTPGateway(
            self.store, "127.0.0.1", 0, tls=TLSConfig(mode="none"),
            allow_cleartext=True, outbound_relay=None,
        )
        self.host, self.port = self.smtp.start()

    def _stop_smtp(self) -> None:
        if self.smtp is not None:
            self.smtp.stop()
            self.smtp = None

    def send(self, raw: bytes, sender: str = LEGACY, rcpt: str = LOCAL) -> None:
        with smtplib.SMTP(self.host, self.port, timeout=10) as client:
            client.sendmail(sender, [rcpt], raw)

    def _thread(self, subject: str) -> dict:
        return next(t for t in self.store.threads if t.get("subject") == subject)

    def _quarantine_subjects(self) -> list[str]:
        return [entry["thread"]["subject"] for entry in _imap_list(self.store, "Quarantine")]

    def test_failed_authentication_quarantines_but_still_delivers(self) -> None:
        self.set_env(INBOX_INBOUND_VERIFY="1")
        mailgw.INBOUND_RESOLVER = _resolver({"_dmarc.old.example": [DMARC_REJECT]})
        self.send(_message(subject="Looks phishy"), sender=LEGACY)

        thread = self._thread("Looks phishy")
        self.assertEqual(thread["auth_verdict"], "fail")
        self.assertEqual(thread["auth"]["dmarc"]["policy"], "reject")
        self.assertEqual(thread["auth"]["decision"], "quarantine")
        self.assertTrue(thread["quarantined"])
        self.assertIn("Looks phishy", self._quarantine_subjects())
        # Delivered, not dropped: the message is in the thread and readable.
        self.assertEqual(len(thread["messages"]), 1)
        self.assertIn("auth", thread["messages"][0])
        # And the approval gate refuses it.
        code, payload = self.store.apply_action(thread["id"], "approve")
        self.assertEqual(code, 403, payload)

    def test_authenticated_mail_is_not_quarantined(self) -> None:
        self.set_env(INBOX_INBOUND_VERIFY="1")
        mailgw.INBOUND_RESOLVER = _resolver(
            {
                "mail._domainkey.old.example": [_dkim_record(KEY.n, KEY.e)],
                "_dmarc.old.example": [DMARC_REJECT],
            }
        )
        self.send(_signed(_message(subject="Signed by the domain")), sender=LEGACY)

        thread = self._thread("Signed by the domain")
        self.assertEqual(thread["auth_verdict"], "pass")
        self.assertEqual(thread["auth"]["decision"], "accept")
        self.assertFalse(thread.get("quarantined"))
        self.assertNotIn("Signed by the domain", self._quarantine_subjects())
        code, payload = self.store.apply_action(thread["id"], "approve")
        self.assertEqual(code, 200, payload)

    def test_strict_env_quarantines_unauthenticated_mail(self) -> None:
        self.set_env(INBOX_INBOUND_VERIFY="1", INBOX_INBOUND_STRICT="1")
        mailgw.INBOUND_RESOLVER = _resolver({})
        self.send(_message(subject="No DMARC at all"), sender=LEGACY)

        thread = self._thread("No DMARC at all")
        self.assertEqual(thread["auth_verdict"], "none")
        self.assertEqual(thread["auth"]["decision"], "quarantine")
        self.assertTrue(thread["quarantined"])

    def test_verification_off_changes_nothing(self) -> None:
        # No INBOX_INBOUND_VERIFY: the resolver must never be consulted and no
        # authentication field may appear on the thread.
        mailgw.INBOUND_RESOLVER = _RaisingResolver()
        self.send(_message(subject="Plain delivery"), sender=LEGACY)

        thread = self._thread("Plain delivery")
        self.assertNotIn("auth", thread)
        self.assertNotIn("auth_verdict", thread)
        self.assertNotIn("auth", thread["messages"][0])
        self.assertFalse(thread.get("quarantined"))
        self.assertNotIn("Plain delivery", self._quarantine_subjects())

    def test_external_recipient_is_not_verified(self) -> None:
        self.set_env(INBOX_INBOUND_VERIFY="1")
        mailgw.INBOUND_RESOLVER = _RaisingResolver()
        self.send(
            _message(sender="someone@dirgha.mail", to="outside@example.org", subject="Outbound only"),
            sender="someone@dirgha.mail",
            rcpt="outside@example.org",
        )
        thread = self._thread("Outbound only")
        self.assertNotIn("auth", thread)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
