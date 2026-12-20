"""
QR Code & One-Time Cryptographic Invite Token Onboarding (`postboxd/qr_onboarding.py`)
======================================================================================
Provides:
  1. `generate_qr_svg(text)`: Pure-Python, zero-dependency ISO/IEC 18004 QR Code SVG generator
     (Byte mode, ECC Level L, Reed-Solomon GF(256) error correction, versions 1..10) so any
     iOS or Android camera can scan the LAN onboarding URL offline without third-party packages.
  2. `detect_lan_ipv4()`: Detects the machine's active LAN IPv4 address (e.g. `192.168.1.x`) so
     phones on the same Wi-Fi can reach `http://<lan_ip>:8080/join?t=<token>`.
  3. `InviteTokenManager`: Issues single-use, time-limited, hardware-signed organization invite
     tokens, renders the `/join?t=<token>` mobile onboarding page (with WebCrypto P-256 keygen),
     enforces single-use redemption (blocking replay attacks), enrolls the device into `@<org>.mimp`,
     and sends an automated hardware-signed Welcome Email.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import socket
import time
from dataclasses import dataclass, field
from typing import Any

from .teams import PostboxNode, ServerlessOrgMesh


def detect_lan_ipv4() -> str:
    """Detects the host's primary LAN IPv4 address without sending any packets."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
    except Exception:
        pass
    return "127.0.0.1"


# ---------------------------------------------------------------------------
# 1. Pure-Python ISO/IEC 18004 QR Code SVG Generator (Versions 1..6, ECC L)
# ---------------------------------------------------------------------------

# Version capacities for ECC Level L:
# (total_codewords, ec_codewords_per_block, data_codeword_lengths_per_block)
_QR_VERSION_L_PARAMS: dict[int, tuple[int, int, list[int]]] = {
    1: (26, 7, [19]),
    2: (44, 10, [34]),
    3: (70, 15, [55]),
    4: (100, 20, [80]),
    5: (134, 26, [108]),
    6: (172, 18, [68, 68]),
    7: (196, 20, [78, 78]),
    8: (242, 24, [97, 97]),
    9: (292, 30, [116, 116]),
    10: (346, 18, [68, 68, 69, 69]),
    11: (404, 20, [81, 81, 81, 81]),
    12: (466, 24, [92, 92, 93, 93]),
}

_ALIGNMENT_POS: dict[int, list[int]] = {
    1: [],
    2: [6, 18],
    3: [6, 22],
    4: [6, 26],
    5: [6, 30],
    6: [6, 34],
    7: [6, 22, 38],
    8: [6, 24, 42],
    9: [6, 26, 46],
    10: [6, 28, 50],
    11: [6, 30, 54, 78],
    12: [6, 32, 58, 84],
}


def _qr_version_info_bits(version: int) -> int:
    """18-bit BCH(18,6) version information for QR versions 7..10."""
    rem = version << 12
    for i in range(17, 11, -1):
        if rem & (1 << i):
            rem ^= 0x1F25 << (i - 12)
    return (version << 12) | rem


def _gf256_init() -> tuple[list[int], list[int]]:
    exp = [0] * 512
    log = [0] * 256
    val = 1
    for i in range(255):
        exp[i] = val
        log[val] = i
        val <<= 1
        if val & 0x100:
            val ^= 0x11D
    for i in range(255, 512):
        exp[i] = exp[i - 255]
    return exp, log


_GF_EXP, _GF_LOG = _gf256_init()


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator_poly(degree: int) -> list[int]:
    poly = [1]
    for i in range(degree):
        next_poly = [0] * (len(poly) + 1)
        root = _GF_EXP[i]
        for j, coeff in enumerate(poly):
            next_poly[j] ^= coeff
            next_poly[j + 1] ^= _gf_mul(coeff, root)
        poly = next_poly
    return poly


def _rs_encode(data_bytes: list[int], ec_len: int) -> list[int]:
    gen = _rs_generator_poly(ec_len)
    rem = [0] * ec_len
    for b in data_bytes:
        factor = b ^ rem[0]
        rem = rem[1:] + [0]
        if factor != 0:
            for j in range(ec_len):
                rem[j] ^= _gf_mul(gen[j + 1], factor)
    return rem


def _bch_format_bits(ec_level_bits: int, mask_pattern: int) -> int:
    data = ((ec_level_bits << 3) | mask_pattern) << 10
    rem = data
    for i in range(14, 9, -1):
        if rem & (1 << i):
            rem ^= 0x537 << (i - 10)
    return (((ec_level_bits << 3) | mask_pattern) << 10 | rem) ^ 0x5412


def generate_qr_svg(payload_text: str, module_px: int = 5, border: int = 3) -> str:
    """
    Generates an ISO/IEC 18004 QR Code as an inline `<svg>` string.
    Byte mode, ECC Level L, Mask Pattern 0, versions 1..12 (up to 367 bytes).
    Raises ValueError instead of silently truncating oversized payloads.
    """
    raw = payload_text.encode("utf-8")
    n_bytes = len(raw)

    version = None
    for v, (tot_cw, ec_cw, block_lens) in _QR_VERSION_L_PARAMS.items():
        data_cw = tot_cw - ec_cw * len(block_lens)
        count_bits = 16 if v >= 10 else 8
        overhead_bits = 4 + count_bits
        max_bytes = (data_cw * 8 - overhead_bits) // 8
        if n_bytes <= max_bytes:
            version = v
            break
    if version is None:
        raise ValueError(
            f"payload is too long for QR versions 1..12 ECC L: {n_bytes} bytes (max 367)"
        )

    tot_cw, ec_cw, block_lens = _QR_VERSION_L_PARAMS[version]
    data_cw = tot_cw - ec_cw * len(block_lens)

    # Build bit stream: Byte mode (0100) + count indicator + bytes + terminator (0000)
    count_bits = 16 if version >= 10 else 8
    bits: list[int] = [0, 1, 0, 0]
    for i in range(count_bits - 1, -1, -1):
        bits.append((n_bytes >> i) & 1)
    for b in raw:
        for i in range(7, -1, -1):
            bits.append((b >> i) & 1)
    for _ in range(min(4, data_cw * 8 - len(bits))):
        bits.append(0)
    while len(bits) % 8 != 0:
        bits.append(0)

    codewords: list[int] = []
    for i in range(0, len(bits), 8):
        val = 0
        for b in bits[i : i + 8]:
            val = (val << 1) | b
        codewords.append(val)

    pad_seq = [0xEC, 0x11]
    pad_idx = 0
    while len(codewords) < data_cw:
        codewords.append(pad_seq[pad_idx % 2])
        pad_idx += 1

    # Split into blocks, compute Reed-Solomon EC, then interleave data and EC codewords.
    blocks_data: list[list[int]] = []
    offset = 0
    for length in block_lens:
        blocks_data.append(codewords[offset : offset + length])
        offset += length
    blocks_ec = [_rs_encode(block, ec_cw) for block in blocks_data]
    final_cw: list[int] = []
    for i in range(max(block_lens)):
        for block in blocks_data:
            if i < len(block):
                final_cw.append(block[i])
    for i in range(ec_cw):
        for ec_block in blocks_ec:
            final_cw.append(ec_block[i])

    size = 17 + 4 * version
    grid: list[list[int | None]] = [[None] * size for _ in range(size)]
    is_func: list[list[bool]] = [[False] * size for _ in range(size)]

    def set_func(r: int, c: int, val: int) -> None:
        if 0 <= r < size and 0 <= c < size:
            grid[r][c] = val
            is_func[r][c] = True

    def place_finder(top: int, left: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = top + dr, left + dc
                if 0 <= r < size and 0 <= c < size:
                    in_outer = 0 <= dr <= 6 and 0 <= dc <= 6 and (dr in (0, 6) or dc in (0, 6))
                    in_inner = 2 <= dr <= 4 and 2 <= dc <= 4
                    set_func(r, c, 1 if (in_outer or in_inner) else 0)

    place_finder(0, 0)
    place_finder(0, size - 7)
    place_finder(size - 7, 0)

    # Timing patterns
    for i in range(8, size - 8):
        set_func(6, i, 1 if i % 2 == 0 else 0)
        set_func(i, 6, 1 if i % 2 == 0 else 0)

    # Alignment patterns
    centers = _ALIGNMENT_POS[version]
    for ar in centers:
        for ac in centers:
            if (ar < 9 and ac < 9) or (ar < 9 and ac > size - 10) or (ar > size - 10 and ac < 9):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    val = 1 if (abs(dr) == 2 or abs(dc) == 2 or (dr == 0 and dc == 0)) else 0
                    set_func(ar + dr, ac + dc, val)

    # Reserve format info modules & dark module
    for i in range(9):
        if not is_func[8][i]:
            set_func(8, i, 0)
        if not is_func[i][8]:
            set_func(i, 8, 0)
    for i in range(8):
        if not is_func[8][size - 1 - i]:
            set_func(8, size - 1 - i, 0)
        if not is_func[size - 1 - i][8]:
            set_func(size - 1 - i, 8, 0)
    set_func(size - 8, 8, 1)

    # Version information blocks (versions 7 and above)
    if version >= 7:
        vi = _qr_version_info_bits(version)
        for i in range(18):
            bit = (vi >> i) & 1
            set_func(size - 11 + (i % 3), i // 3, bit)
            set_func(i // 3, size - 11 + (i % 3), bit)

    # Place data bits upward/downward in 2-column strips + apply Mask 0 ((r + c) % 2 == 0)
    all_bits: list[int] = []
    for cw in final_cw:
        for i in range(7, -1, -1):
            all_bits.append((cw >> i) & 1)

    bit_idx = 0
    col = size - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for dc in (0, -1):
                c = col + dc
                if not is_func[r][c]:
                    b = all_bits[bit_idx] if bit_idx < len(all_bits) else 0
                    bit_idx += 1
                    if (r + c) % 2 == 0:
                        b ^= 1
                    grid[r][c] = b
        upward = not upward
        col -= 2

    # Write Format Information for ECC Level L (01) and Mask 0 (000)
    fmt = _bch_format_bits(0b01, 0)
    fmt_coords_1 = [(8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8),
                    (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8)]
    fmt_coords_2 = [(size - 1, 8), (size - 2, 8), (size - 3, 8), (size - 4, 8),
                    (size - 5, 8), (size - 6, 8), (size - 7, 8),
                    (8, size - 8), (8, size - 7), (8, size - 6), (8, size - 5),
                    (8, size - 4), (8, size - 3), (8, size - 2), (8, size - 1)]
    for i in range(15):
        bit = (fmt >> i) & 1
        r1, c1 = fmt_coords_1[i]
        r2, c2 = fmt_coords_2[i]
        grid[r1][c1] = bit
        grid[r2][c2] = bit

    total_dim = (size + 2 * border) * module_px
    rects: list[str] = []
    for r in range(size):
        for c in range(size):
            if grid[r][c] == 1:
                x = (c + border) * module_px
                y = (r + border) * module_px
                rects.append(f'<rect x="{x}" y="{y}" width="{module_px}" height="{module_px}" fill="#0f172a"/>')

    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total_dim} {total_dim}" '
        f'width="{total_dim}" height="{total_dim}">'
        f'<rect width="100%" height="100%" fill="#ffffff" rx="8"/>'
        + "".join(rects)
        + "</svg>"
    )


# ---------------------------------------------------------------------------
# 2. One-Time Cryptographic Invite Token Manager
# ---------------------------------------------------------------------------

@dataclass
class InviteTokenManager:
    mesh: ServerlessOrgMesh
    http_port: int = 8080
    lan_ip: str = field(default_factory=detect_lan_ipv4)
    tokens: dict[str, dict[str, Any]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if getattr(self.mesh, "persisted_invite_tokens", None):
            self.tokens.update(self.mesh.persisted_invite_tokens)

    def create_invite(
        self,
        suggested_handle: str,
        role: str = "admin",
        enclave: str = "AndroidStrongBox",
        ttl_seconds: int = 600,
        issuer_addr: str | None = None,
    ) -> dict[str, Any]:
        token_id = "inv_" + secrets.token_hex(8)
        issuer = self.mesh.resolve_address(issuer_addr) if issuer_addr else next(iter(self.mesh.nodes.values()))
        exp = int(time.time()) + ttl_seconds

        statement = f"{token_id}:{self.mesh.org_domain}:{suggested_handle}:{role}:{enclave}:{exp}"
        sig_tag = issuer.hal.sign_rumor_with_enclave(hashlib.sha256(statement.encode("utf-8")).hexdigest())

        join_url_lan = f"http://{self.lan_ip}:{self.http_port}/join?t={token_id}"
        join_url_local = f"http://127.0.0.1:{self.http_port}/join?t={token_id}"
        qr_svg = generate_qr_svg(join_url_lan)

        record = {
            "token_id": token_id,
            "org_domain": self.mesh.org_domain,
            "suggested_handle": suggested_handle,
            "role": role,
            "enclave": enclave,
            "issuer_address": issuer.address,
            "issuer_did": issuer.did_key,
            "issuer_p256_sig": sig_tag[1],
            "expires_at": exp,
            "status": "PENDING",
            "redeemed_by": None,
            "join_url_lan": join_url_lan,
            "join_url_local": join_url_local,
            "cli_join_command": f"postbox join {join_url_lan}",
            "qr_svg": qr_svg,
        }
        self.tokens[token_id] = record
        self.mesh.persisted_invite_tokens = dict(self.tokens)
        self.mesh.save_to_disk()
        return record

    def redeem_invite(
        self,
        token_id: str,
        handle_override: str | None = None,
        enclave_override: str | None = None,
        client_webcrypto_p256_pub: str | None = None,
    ) -> dict[str, Any]:
        if token_id not in self.tokens:
            raise KeyError(f"Unknown invite token: {token_id}")
        rec = self.tokens[token_id]
        if rec["status"] != "PENDING":
            raise PermissionError(f"Invite token {token_id} already redeemed by {rec['redeemed_by']} (replay blocked)")
        if int(time.time()) > int(rec["expires_at"]):
            rec["status"] = "EXPIRED"
            raise PermissionError(f"Invite token {token_id} has expired")

        handle = (handle_override or rec["suggested_handle"]).strip()
        enclave = (enclave_override or rec["enclave"]).strip()
        role = rec["role"]

        new_node = PostboxNode(
            handle=handle,
            org_domain=self.mesh.org_domain,
            enclave_profile=enclave,
            role=role,
        )
        self.mesh.persisted_invite_tokens = dict(self.tokens)
        self.mesh.register_node(new_node)  # persists state, including the redeemed token

        # Enroll into #ops-alerts@<org> team broadcast group automatically
        ops_team_addr = f"ops-alerts@{self.mesh.org_domain}"
        if ops_team_addr in self.mesh.teams:
            team = self.mesh.teams[ops_team_addr]
            if new_node.address not in team.members:
                team.members.append(new_node.address)
                new_node.group_epoch_keys[ops_team_addr] = team.epoch_key

        rec["status"] = "REDEEMED"
        rec["redeemed_by"] = new_node.address
        rec["redeemed_at"] = int(time.time())
        rec["client_webcrypto_p256_pub"] = client_webcrypto_p256_pub or new_node.hal.p256_pub_hex

        # Send automated hardware-signed Welcome Email from issuer to the newly onboarded device!
        self.mesh.dispatch_email(
            sender_addr=rec["issuer_address"],
            to_addr=new_node.address,
            subject=f"Welcome to @{self.mesh.org_domain} — Silicon Identity & Org UCAN Provisioned",
            intent="org.onboarding.welcome.v1",
            human_markdown=(
                f"Device `{new_node.address}` successfully onboarded via one-time token `{token_id}`.\n"
                f"- Hardware Enclave : {enclave}\n"
                f"- Self-Certifying DID : {new_node.did_key}\n"
                f"- Subscribed Team Group : {ops_team_addr}\n"
                f"Your Org Membership UCAN certificate is active."
            ),
            typed_intent={
                "schema": "mimp.org.welcome.v1",
                "token_id": token_id,
                "device_address": new_node.address,
                "did_key": new_node.did_key,
                "enclave": enclave,
            },
        )

        return {
            "status": "ONBOARDED",
            "token_id": token_id,
            "address": new_node.address,
            "did_key": new_node.did_key,
            "enclave": enclave,
            "role": role,
            "redirect_url": f"/?account={new_node.address}",
        }

    def render_join_page_html(self, token_id: str) -> str:
        rec = self.tokens.get(token_id)
        if not rec:
            return "<html><body style='font-family:sans-serif;background:#0b0f17;color:#f8fafc;padding:24px;'><h2>Invalid or Unknown Invite Token</h2></body></html>"

        is_pending = rec["status"] == "PENDING"
        status_badge = (
            "<span style='background:#065f46;color:#34d399;padding:3px 8px;border-radius:4px;font-family:monospace;font-size:12px;'>VALID ONE-TIME INVITE</span>"
            if is_pending
            else f"<span style='background:#7f1d1d;color:#fca5a5;padding:3px 8px;border-radius:4px;font-family:monospace;font-size:12px;'>TOKEN {rec['status']}</span>"
        )

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Join @{rec['org_domain']} — Postboxd Silicon Onboarding</title>
  <style>
    *, *::before, *::after {{ box-sizing: border-box; }}
    body {{
      margin: 0; padding: 20px; font-family: system-ui, -apple-system, sans-serif;
      background: #0b0f17; color: #f8fafc; display: flex; justify-content: center;
    }}
    .card {{
      width: 100%; max-width: 460px; background: #111827; border: 1px solid #334155;
      border-radius: 12px; padding: 22px; display: flex; flex-direction: column; gap: 14px;
    }}
    h1 {{ margin: 0; font-size: 19px; }}
    p {{ margin: 0; color: #94a3b8; font-size: 13.5px; line-height: 1.5; }}
    .field {{ display: flex; flex-direction: column; gap: 5px; }}
    label {{ font-size: 12px; color: #cbd5e1; font-weight: 600; }}
    input, select {{
      background: #0b0f17; color: #f8fafc; border: 1px solid #334155;
      border-radius: 6px; padding: 9px 11px; font-size: 14px;
    }}
    button {{
      background: #3b82f6; color: #fff; border: none; border-radius: 8px;
      padding: 11px 16px; font-size: 14px; font-weight: 600; cursor: pointer;
    }}
    button:disabled {{ opacity: 0.5; cursor: not-allowed; }}
    pre {{
      margin: 0; padding: 10px; background: #0b0f17; border: 1px solid #334155;
      border-radius: 6px; font-family: monospace; font-size: 11.5px; overflow-x: auto; color: #cbd5e1;
    }}
  </style>
</head>
<body>
  <div class="card">
    <div style="display:flex;justify-content:space-between;align-items:center;">
      <span style="font-family:monospace;font-size:12px;color:#94a3b8;">@{rec['org_domain']}</span>
      {status_badge}
    </div>
    <h1>Provision Hardware Inbox on This Device</h1>
    <p>Invited by <strong>{rec['issuer_address']}</strong>. Completing onboarding generates a non-exportable <code>P-256</code> keypair on this device, issues your Org UCAN capability certificate, and opens your inbox.</p>

    <div class="field">
      <label for="j-handle">Device Handle (becomes &lt;handle&gt;@{rec['org_domain']})</label>
      <input id="j-handle" value="{rec['suggested_handle']}" />
    </div>
    <div class="field">
      <label for="j-enclave">Hardware Security Enclave</label>
      <select id="j-enclave">
        <option value="{rec['enclave']}">{rec['enclave']} (Recommended)</option>
        <option value="AndroidStrongBox">Android Keystore StrongBox (P-256)</option>
        <option value="AppleSecureEnclave">Apple Secure Enclave / Passkey (P-256)</option>
        <option value="WindowsCNG-ECDSA-P256">Windows Hello TPM 2.0 (P-256)</option>
      </select>
    </div>

    <button id="join-btn" onclick="redeemInvite()" {"" if is_pending else "disabled"}>
      Complete Hardware Birth &amp; Join @{rec['org_domain']}
    </button>
    <pre id="join-result">Token ID: {rec['token_id']}\nIssuer P-256 Sig: {rec['issuer_p256_sig'][:36]}...</pre>
  </div>

  <script>
    async function generateWebCryptoP256Pub() {{
      try {{
        if (window.crypto && window.crypto.subtle) {{
          const kp = await window.crypto.subtle.generateKey(
            {{ name: "ECDSA", namedCurve: "P-256" }}, false, ["sign", "verify"]
          );
          const raw = await window.crypto.subtle.exportKey("raw", kp.publicKey);
          return Array.from(new Uint8Array(raw)).map(b => b.toString(16).padStart(2, "0")).join("");
        }}
      }} catch (e) {{}}
      return "webcrypto-p256-fallback";
    }}

    async function redeemInvite() {{
      const btn = document.getElementById("join-btn");
      btn.disabled = true;
      btn.textContent = "Generating Silicon P-256 Key & Enrolling...";
      const webPub = await generateWebCryptoP256Pub();
      const r = await fetch("/api/v1/invite/redeem", {{
        method: "POST",
        headers: {{"Content-Type": "application/json"}},
        body: JSON.stringify({{
          token_id: "{rec['token_id']}",
          handle: document.getElementById("j-handle").value,
          enclave: document.getElementById("j-enclave").value,
          client_webcrypto_p256_pub: webPub
        }})
      }});
      const res = await r.json();
      document.getElementById("join-result").textContent = JSON.stringify(res, null, 2);
      if (res.status === "ONBOARDED") {{
        btn.textContent = "Onboarded! Opening Inbox...";
        setTimeout(() => {{ window.location.href = res.redirect_url; }}, 900);
      }} else {{
        btn.textContent = "Redemption Failed";
      }}
    }}
  </script>
</body>
</html>"""
