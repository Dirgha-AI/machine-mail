#!/usr/bin/env python3
"""Offline NIP-44/NIP-59/NIP-17 wire-interop check.

This script contains an independent, stdlib-only NIP-44 v2 reference
implementation (secp256k1 ECDH, HKDF-SHA256, padding, ChaCha20, HMAC-SHA256,
base64) and uses it to prove two directions without any network access:

1. MM -> reference: Machine Mail NIP-59/NIP-17 wraps have bare NIP-44 content
   that the reference implementation decrypts directly to the Seal/rumor JSON.
2. Reference -> MM: a standard NIP-59 gift wrap built with the reference
   NIP-44 payloads unwraps through Machine Mail's verifier.

The committed fixture includes the published NIP-59 spec example and pinned
deterministic NIP-17 kind-14/kind-15 vectors. Event signatures use the repo's
BIP-340 helper because this script's independent surface is the NIP-44 wire
payload; canonical event ids are recomputed independently with hashlib/json.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import struct
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from postboxd.crypto_hal import (  # noqa: E402 - event signing helper only
    HardwareEnclaveHAL,
    compute_event_id,
    schnorr_derive_pubkey,
    schnorr_sign,
    unwrap_nip59_layers,
)

FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "nip59_nip17_interop.json"

# ---------------------------------------------------------------------------
# Independent NIP-44 v2 reference implementation (stdlib only)
# ---------------------------------------------------------------------------

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


def _jac_double(pt: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = pt
    if y1 == 0 or z1 == 0:
        return (0, 1, 0)
    y1sq = y1 * y1 % P
    s = 4 * x1 * y1sq % P
    m = 3 * x1 * x1 % P
    x3 = (m * m - 2 * s) % P
    y3 = (m * (s - x3) - 8 * y1sq * y1sq) % P
    z3 = 2 * y1 * z1 % P
    return (x3, y3, z3)


def _jac_add(p1: tuple[int, int, int], p2: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    z1sq, z2sq = z1 * z1 % P, z2 * z2 % P
    u1, u2 = x1 * z2sq % P, x2 * z1sq % P
    s1 = y1 * z2 * z2sq % P
    s2 = y2 * z1 * z1sq % P
    if u1 == u2:
        if s1 != s2:
            return (0, 1, 0)
        return _jac_double(p1)
    h = (u2 - u1) % P
    r = (s2 - s1) % P
    hsq = h * h % P
    hcu = h * hsq % P
    u1hsq = u1 * hsq % P
    x3 = (r * r - hcu - 2 * u1hsq) % P
    y3 = (r * (u1hsq - x3) - s1 * hcu) % P
    z3 = h * z1 * z2 % P
    return (x3, y3, z3)


def _ec_mul(k: int, point: tuple[int, int]) -> tuple[int, int] | None:
    k %= N
    result = (0, 1, 0)
    addend = (point[0], point[1], 1)
    while k:
        if k & 1:
            result = _jac_add(result, addend)
        addend = _jac_double(addend)
        k >>= 1
    if result[2] == 0:
        return None
    zinv = pow(result[2], P - 2, P)
    zinv2 = zinv * zinv % P
    return (result[0] * zinv2 % P, result[1] * zinv2 * zinv % P)


def ref_pubkey(priv_hex: str) -> str:
    pt = _ec_mul(int(priv_hex, 16), (GX, GY))
    assert pt is not None
    return pt[0].to_bytes(32, "big").hex()


def ref_ecdh_x(priv_hex: str, pub_x_hex: str) -> bytes:
    x = int(pub_x_hex, 16)
    y2 = (pow(x, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    if y * y % P != y2:
        raise ValueError("invalid secp256k1 x-only public key")
    if y & 1:
        y = P - y
    pt = _ec_mul(int(priv_hex, 16), (x, y))
    assert pt is not None
    return pt[0].to_bytes(32, "big")


def ref_hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    if not salt:
        salt = b"\x00" * 32
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def ref_hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


def ref_conv_key(priv_hex: str, pub_x_hex: str) -> bytes:
    return ref_hkdf_extract(b"nip44-v2", ref_ecdh_x(priv_hex, pub_x_hex))


def ref_calc_padded_len(n: int) -> int:
    if n <= 32:
        return 32
    next_power = 1 << ((n - 1).bit_length())
    chunk = 32 if next_power <= 256 else next_power // 8
    return chunk * ((n - 1) // chunk + 1)


def ref_pad(raw: bytes) -> bytes:
    n = len(raw)
    prefix = struct.pack(">H", n) if n < 65536 else b"\x00\x00" + struct.pack(">I", n)
    return prefix + raw + b"\x00" * (ref_calc_padded_len(n) - n)


def ref_unpad(padded: bytes) -> bytes:
    first = struct.unpack(">H", padded[:2])[0]
    if first == 0:
        n = struct.unpack(">I", padded[2:6])[0]
        prefix_len = 6
    else:
        n = first
        prefix_len = 2
    raw = padded[prefix_len : prefix_len + n]
    if n == 0 or len(raw) != n or len(padded) != prefix_len + ref_calc_padded_len(n):
        raise ValueError("invalid NIP-44 padding")
    return raw


def _rotl(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _qr(a: int, b: int, c: int, d: int) -> tuple[int, int, int, int]:
    a = (a + b) & 0xFFFFFFFF; d ^= a; d = _rotl(d, 16)
    c = (c + d) & 0xFFFFFFFF; b ^= c; b = _rotl(b, 12)
    a = (a + b) & 0xFFFFFFFF; d ^= a; d = _rotl(d, 8)
    c = (c + d) & 0xFFFFFFFF; b ^= c; b = _rotl(b, 7)
    return a, b, c, d


def ref_chacha20(key: bytes, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    for off in range(0, len(data), 64):
        counter = off // 64
        state = list(struct.unpack("<4I", b"expand 32-byte k"))
        state += list(struct.unpack("<8I", key))
        state += [counter] + list(struct.unpack("<3I", nonce))
        w = state[:]
        for _ in range(10):
            w[0], w[4], w[8], w[12] = _qr(w[0], w[4], w[8], w[12])
            w[1], w[5], w[9], w[13] = _qr(w[1], w[5], w[9], w[13])
            w[2], w[6], w[10], w[14] = _qr(w[2], w[6], w[10], w[14])
            w[3], w[7], w[11], w[15] = _qr(w[3], w[7], w[11], w[15])
            w[0], w[5], w[10], w[15] = _qr(w[0], w[5], w[10], w[15])
            w[1], w[6], w[11], w[12] = _qr(w[1], w[6], w[11], w[12])
            w[2], w[7], w[8], w[13] = _qr(w[2], w[7], w[8], w[13])
            w[3], w[4], w[9], w[14] = _qr(w[3], w[4], w[9], w[14])
        stream = struct.pack("<16I", *((w[i] + state[i]) & 0xFFFFFFFF for i in range(16)))
        chunk = data[off : off + 64]
        out[off : off + len(chunk)] = bytes(a ^ b for a, b in zip(chunk, stream))
    return bytes(out)


def _ref_msg_keys(conv_key: bytes, nonce: bytes) -> tuple[bytes, bytes, bytes]:
    keys = ref_hkdf_expand(conv_key, nonce, 76)
    return keys[:32], keys[32:44], keys[44:76]


def ref_nip44_encrypt(conv_key: bytes, plaintext: str | bytes, nonce: bytes) -> str:
    raw = plaintext.encode("utf-8") if isinstance(plaintext, str) else plaintext
    chacha_key, chacha_nonce, hmac_key = _ref_msg_keys(conv_key, nonce)
    ct = ref_chacha20(chacha_key, chacha_nonce, ref_pad(raw))
    mac = hmac.new(hmac_key, nonce + ct, hashlib.sha256).digest()
    return base64.b64encode(b"\x02" + nonce + ct + mac).decode("ascii")


def ref_nip44_decrypt(conv_key: bytes, payload: str) -> bytes:
    if not payload or payload[0] == "#" or len(payload) < 132:
        raise ValueError("invalid NIP-44 payload")
    data = base64.b64decode(payload, validate=True)
    if len(data) < 99 or data[0] != 2:
        raise ValueError("unknown NIP-44 version")
    nonce, ct, mac = data[1:33], data[33:-32], data[-32:]
    chacha_key, chacha_nonce, hmac_key = _ref_msg_keys(conv_key, nonce)
    expected = hmac.new(hmac_key, nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, mac):
        raise ValueError("NIP-44 MAC mismatch")
    return ref_unpad(ref_chacha20(chacha_key, chacha_nonce, ct))


def canonical_event_id(ev: dict[str, Any]) -> str:
    body = json.dumps(
        [0, ev["pubkey"], ev["created_at"], ev["kind"], ev["tags"], ev["content"]],
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def ref_open_wrap(wrap: dict[str, Any], recipient_priv: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Decrypt a gift wrap using only the reference NIP-44 implementation."""
    if canonical_event_id(wrap) != wrap["id"]:
        raise ValueError("wrap id mismatch")
    seal = json.loads(
        ref_nip44_decrypt(ref_conv_key(recipient_priv, wrap["pubkey"]), wrap["content"])
    )
    if canonical_event_id(seal) != seal["id"] or seal["kind"] != 13 or seal["tags"] != []:
        raise ValueError("seal id/kind/tags mismatch")
    rumor = json.loads(
        ref_nip44_decrypt(ref_conv_key(recipient_priv, seal["pubkey"]), seal["content"])
    )
    tags = rumor.get("tags") or []
    if any(isinstance(t, list) and t and t[0] == "p256_sig" for t in tags):
        base_tags = [t for t in tags if not (isinstance(t, list) and t and t[0] == "p256_sig")]
        expected_id = canonical_event_id({**rumor, "tags": base_tags})
    else:
        expected_id = canonical_event_id(rumor)
    if expected_id != rumor["id"]:
        raise ValueError("rumor id mismatch")
    if rumor["pubkey"] != seal["pubkey"]:
        raise ValueError("seal pubkey does not match rumor pubkey")
    return rumor, seal


def ref_build_wrap(
    rumor: dict[str, Any],
    sender_priv: str,
    recipient_pub: str,
    ephemeral_priv: str,
    *,
    seal_nonce: bytes,
    wrap_nonce: bytes,
    seal_created_at: int,
    wrap_created_at: int,
) -> dict[str, Any]:
    """Build a standard NIP-59 gift wrap with reference NIP-44 ciphertexts."""
    sender_pub = schnorr_derive_pubkey(sender_priv)
    if rumor["pubkey"] != sender_pub:
        raise ValueError("sender key mismatch")
    seal_content = ref_nip44_encrypt(
        ref_conv_key(sender_priv, recipient_pub),
        json.dumps(rumor, separators=(",", ":"), ensure_ascii=False),
        seal_nonce,
    )
    seal = {
        "pubkey": sender_pub,
        "created_at": seal_created_at,
        "kind": 13,
        "tags": [],
        "content": seal_content,
    }
    seal["id"] = canonical_event_id(seal)
    seal["sig"] = schnorr_sign(sender_priv, seal["id"])
    eph_pub = schnorr_derive_pubkey(ephemeral_priv)
    wrap_content = ref_nip44_encrypt(
        ref_conv_key(ephemeral_priv, recipient_pub),
        json.dumps(seal, separators=(",", ":"), ensure_ascii=False),
        wrap_nonce,
    )
    wrap = {
        "pubkey": eph_pub,
        "created_at": wrap_created_at,
        "kind": 1059,
        "tags": [["p", recipient_pub]],
        "content": wrap_content,
    }
    wrap["id"] = canonical_event_id(wrap)
    wrap["sig"] = schnorr_sign(ephemeral_priv, wrap["id"])
    return wrap


def main() -> int:
    fixture = json.loads(FIXTURE_PATH.read_text())
    checks: list[str] = []

    # 1. Reference implementation matches the published NIP-44 vector.
    vec = fixture["nip44_published_vector"]
    conv = ref_conv_key(vec["sec1"], ref_pubkey(vec["sec2"]))
    if conv.hex() != vec["conversation_key"]:
        raise AssertionError("reference conversation key mismatch")
    if ref_nip44_encrypt(conv, vec["plaintext"], bytes.fromhex(vec["nonce"])) != vec["payload"]:
        raise AssertionError("reference NIP-44 encrypt mismatch")
    if ref_nip44_decrypt(conv, vec["payload"]) != vec["plaintext"].encode():
        raise AssertionError("reference NIP-44 decrypt mismatch")
    checks.append("reference_nip44_published_vector")

    # 2. Published NIP-59 example decrypts with the reference implementation.
    spec = fixture["nip59_official_example"]
    rumor, seal = ref_open_wrap(spec["gift_wrap"], spec["recipient_priv"])
    if rumor != spec["expected_rumor"]:
        raise AssertionError("official NIP-59 example rumor mismatch")
    checks.append("official_nip59_example_reference_decrypt")

    # 3. Deterministic NIP-17 kind-14/15 fixtures decrypt with the reference.
    for key in ("nip17_kind14", "nip17_kind15"):
        case = fixture[key]
        rumor, seal = ref_open_wrap(case["gift_wrap"], case["recipient_priv"])
        if rumor != case["rumor"] or seal != case["seal"]:
            raise AssertionError(f"{key} fixture mismatch")
        checks.append(f"{key}_reference_decrypt")

    # 4. MM -> reference: fresh MM wraps decrypt with the reference implementation.
    alice = HardwareEnclaveHAL(handle="alice-interop")
    bob = HardwareEnclaveHAL(handle="bob-interop")
    chat_rumor, chat_wrap = alice.build_nip17_chat_wrap(
        bob.nostr_pub_hex,
        "MM to reference hello",
        subject="Interop",
        created_at=1_700_000_500,
        seal_created_at=1_700_000_400,
        wrap_created_at=1_700_000_300,
        wrap_priv_hex="45" * 32,
        seal_nonce=bytes.fromhex("46" * 32),
        wrap_nonce=bytes.fromhex("47" * 32),
    )
    got_rumor, _ = ref_open_wrap(chat_wrap, bob._nostr_priv)
    if got_rumor != chat_rumor:
        raise AssertionError("MM NIP-17 wrap failed reference decrypt")
    checks.append("mm_nip17_wrap_reference_decrypt")

    mimp_rumor, mimp_wrap = alice.build_and_wrap_nip59(
        recipient_nostr_pub=bob.nostr_pub_hex,
        to_address=bob.address,
        subject="MM interop",
        intent="mail.compose.v1",
        human_markdown="MM to reference MIMP",
        typed_intent={"ok": True},
        thread_id="th-interop",
        created_at=1_700_000_600,
        seal_created_at=1_700_000_550,
        wrap_created_at=1_700_000_500,
        ephemeral_priv="48" * 32,
        seal_nonce=bytes.fromhex("49" * 32),
        wrap_nonce=bytes.fromhex("4a" * 32),
    )
    ref_rumor, ref_seal = ref_open_wrap(mimp_wrap, bob._nostr_priv)
    if ref_rumor != mimp_rumor:
        raise AssertionError("MM MIMP wrap failed reference decrypt")
    checks.append("mm_mimp_wrap_reference_decrypt")

    # 5. Reference -> MM: standard reference NIP-59 wrap unwraps in MM.
    ref_rumor_id = canonical_event_id(
        {
            "pubkey": alice.nostr_pub_hex,
            "created_at": 1_700_000_700,
            "kind": 14,
            "tags": [["p", bob.nostr_pub_hex], ["subject", "Reference to MM"]],
            "content": "reference to MM hello",
        }
    )
    ref_rumor_in = {
        "id": ref_rumor_id,
        "pubkey": alice.nostr_pub_hex,
        "created_at": 1_700_000_700,
        "kind": 14,
        "tags": [["p", bob.nostr_pub_hex], ["subject", "Reference to MM"]],
        "content": "reference to MM hello",
    }
    ref_wrap = ref_build_wrap(
        ref_rumor_in,
        alice._nostr_priv,
        bob.nostr_pub_hex,
        "4b" * 32,
        seal_nonce=bytes.fromhex("4c" * 32),
        wrap_nonce=bytes.fromhex("4d" * 32),
        seal_created_at=1_700_000_650,
        wrap_created_at=1_700_000_600,
    )
    mm_rumor, _ = unwrap_nip59_layers(ref_wrap, bob._nostr_priv, require_p256_kinds=())
    if mm_rumor != ref_rumor_in:
        raise AssertionError("reference wrap failed MM unwrap")
    checks.append("reference_wrap_mm_decrypt")

    # 6. The published NIP-59 example also unwraps through MM's verifier.
    spec_rumor, _ = unwrap_nip59_layers(spec["gift_wrap"], spec["recipient_priv"], require_p256_kinds=())
    if spec_rumor != spec["expected_rumor"]:
        raise AssertionError("official NIP-59 example failed MM unwrap")
    checks.append("official_nip59_example_mm_unwrap")

    print(json.dumps({"ok": True, "checks": checks, "count": len(checks)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
