#!/usr/bin/env python3
"""Cashu interoperability check for postboxd refundable-bond conditions.

postboxd's core is stdlib-only, so this script is too: ``--self-check`` runs
anywhere the repo is importable, prints the serialized NUT-10 secret and exits.
The cashu-dependent modes only run where the ``cashu`` package (Nutshell, the
reference Python implementation) is installed::

    python scripts/cashu_mint_check.py --self-check      # stdlib only
    python scripts/cashu_mint_check.py --library         # cashu package
    python scripts/cashu_mint_check.py --mint-roundtrip  # cashu + live mint

``--mint-roundtrip`` starts a throwaway Nutshell mint (FakeWallet lightning
backend) bound to 127.0.0.1, mints proofs whose secret is our bond condition,
and proves the mint actually enforces the tree:

* a locked proof is ``UNSPENT`` in ``/v1/checkstate``;
* the sender's refund signature is rejected before locktime;
* the recipient's signature spends it, and checkstate flips to ``SPENT``;
* after locktime, the sender's refund signature spends a second locked proof.

The mint is only as strong as its NUT-10/11 support: condition-leaf support is
per-mint, which is the whole point of testing against a real one.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from postboxd.postage import (  # noqa: E402
    RefundableBondEngine,
    build_spending_conditions,
    parse_spending_conditions,
)

# Deterministic, clearly-fake compressed secp256k1 keys for --self-check.
SELF_CHECK_RECIPIENT = "02" + "11" * 32
SELF_CHECK_SENDER = "03" + "22" * 32
SELF_CHECK_NONCE = "00112233445566778899aabbccddeeff"


def serialize_bond_secret(
    recipient_pubkey: str,
    sender_pubkey: str,
    locktime: int,
    *,
    nonce: str | None = None,
    refund_tag: bool = False,
) -> list[Any]:
    """Serialize the bond's two-leaf tree as a NUT-10/11 P2PK secret.

    ``["P2PK", {"nonce": ..., "data": <recipient>, "tags": [...]}]`` where the
    tags carry the refund leaf's absolute unix ``locktime`` and
    ``sigflag=SIG_INPUTS`` (each input signs its own secret).

    With ``refund_tag=True`` an extra ``["refund", <sender>]`` tag is added.
    That is how NUT-11 expresses "after locktime, only this key may spend":
    without it a Nutshell mint treats the post-locktime token as
    anyone-can-spend, so a production bond should always include it.
    """
    tree = build_spending_conditions(recipient_pubkey, sender_pubkey, locktime)
    parsed = parse_spending_conditions(tree)
    tags = [
        ["locktime", str(parsed.locktime)],
        ["sigflag", "SIG_INPUTS"],
    ]
    if refund_tag:
        tags.append(["refund", parsed.sender_pubkey])
    return [
        "P2PK",
        {
            "nonce": nonce or secrets.token_hex(16),
            "data": parsed.recipient_pubkey,
            "tags": tags,
        },
    ]


def _self_check() -> int:
    engine = RefundableBondEngine()
    bond = engine.bond(
        sender_pubkey=SELF_CHECK_SENDER,
        recipient_pubkey=SELF_CHECK_RECIPIENT,
        amount_sats=64,
        mint_url="https://mint.example",
        locktime=3600,
        locked_at=1_700_000_000,
        bond_id="bond_selfcheck",
    )
    secret = serialize_bond_secret(
        bond.recipient_pubkey,
        bond.sender_pubkey,
        int(bond.refundable_at),
        nonce=SELF_CHECK_NONCE,
    )
    reparsed = parse_spending_conditions(
        build_spending_conditions(
            bond.recipient_pubkey, bond.sender_pubkey, int(bond.refundable_at)
        )
    )
    assert reparsed.recipient_pubkey == bond.recipient_pubkey
    assert reparsed.sender_pubkey == bond.sender_pubkey
    assert reparsed.locktime == int(bond.refundable_at)
    print(f"bond: {bond.bond_id} {bond.amount_sats} sat {bond.state.value}")
    print(f"secret: {json.dumps(secret, separators=(',', ':'))}")
    print("self-check OK")
    return 0


def _library_check() -> int:
    try:
        from cashu.core.secret import Secret
    except ImportError:
        print("cashu is not installed; --library needs the cashu package", file=sys.stderr)
        return 2

    nonce = secrets.token_hex(16)
    locktime = int(time.time()) + 3600
    secret_json = json.dumps(
        serialize_bond_secret(
            SELF_CHECK_RECIPIENT,
            SELF_CHECK_SENDER,
            locktime,
            nonce=nonce,
            refund_tag=True,
        )
    )
    parsed = Secret.deserialize(secret_json)
    assert parsed.kind == "P2PK", parsed.kind
    assert parsed.data == SELF_CHECK_RECIPIENT, parsed.data
    assert parsed.nonce == nonce, parsed.nonce
    assert parsed.tags.get_tag("locktime") == str(locktime)
    assert parsed.tags.get_tag("sigflag") == "SIG_INPUTS"
    assert parsed.tags.get_tag("refund") == SELF_CHECK_SENDER

    again = Secret.deserialize(parsed.serialize())
    assert again.kind == parsed.kind
    assert again.data == parsed.data
    assert again.tags.root == parsed.tags.root
    print(f"cashu Secret parse OK: kind={parsed.kind} data={parsed.data[:16]}…")
    print(f"tags: {json.dumps(parsed.tags.root)}")
    return 0


# --------------------------------------------------------------------------
# Live mint roundtrip (needs the cashu package)
# --------------------------------------------------------------------------


def _http(
    base: str, path: str, payload: Any | None = None, timeout: float = 15
) -> tuple[int, Any]:
    data = None if payload is None else json.dumps(payload).encode()
    request = urllib.request.Request(
        base + path,
        data=data,
        headers={"Content-Type": "application/json"},
        method="GET" if payload is None else "POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, json.loads(response.read().decode())
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode(errors="replace")


def _wait_mint(base: str, log_path: str, proc: subprocess.Popen, seconds: float = 40):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        try:
            status, info = _http(base, "/v1/info", timeout=2)
            if status == 200:
                return info
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            pass
        time.sleep(0.5)
    tail = Path(log_path).read_text(errors="replace")[-3000:]
    proc.terminate()
    raise RuntimeError(f"mint did not come up on {base}; log tail:\n{tail}")


def _mint_keyset(base: str) -> tuple[str, dict[str, str]]:
    status, keysets = _http(base, "/v1/keysets")
    assert status == 200, keysets
    active = [k for k in keysets["keysets"] if k["unit"] == "sat" and k["active"]]
    keyset_id = active[0]["id"]
    status, keys = _http(base, "/v1/keys")
    assert status == 200, keys
    entry = [k for k in keys["keysets"] if k["id"] == keyset_id][0]
    return keyset_id, entry["keys"]


def _mint_locked(
    base: str, keyset_id: str, keys: dict[str, str], secret_json: str
) -> dict[str, Any]:
    """Mint one 64-sat proof whose secret is our P2PK condition."""
    from cashu.core.crypto.b_dhke import step1_alice, step3_alice
    from cashu.core.crypto.secp import PublicKey

    status, quote = _http(base, "/v1/mint/quote/bolt11", {"amount": 64, "unit": "sat"})
    assert status == 200, quote
    quote_id = quote["quote"]
    deadline = time.time() + 30
    state = quote["state"]
    while state != "PAID" and time.time() < deadline:
        time.sleep(0.5)
        status, quote = _http(base, f"/v1/mint/quote/bolt11/{quote_id}")
        assert status == 200, quote
        state = quote["state"]
    assert state == "PAID", f"mint quote never paid: {quote}"

    blinded, blinding = step1_alice(secret_json)
    status, response = _http(
        base,
        "/v1/mint/bolt11",
        {
            "quote": quote_id,
            "outputs": [
                {"amount": 64, "id": keyset_id, "B_": blinded.format().hex()}
            ],
        },
    )
    assert status == 200, response
    signature = response["signatures"][0]
    mint_key = PublicKey(bytes.fromhex(keys["64"]))
    unblinded = step3_alice(
        PublicKey(bytes.fromhex(signature["C_"])), blinding, mint_key
    )
    return {
        "amount": 64,
        "id": keyset_id,
        "secret": secret_json,
        "C": unblinded.format().hex(),
    }


def _spend(
    base: str, keyset_id: str, proof: dict[str, Any], signing_key
) -> tuple[int, Any]:
    """Try to swap the locked proof, signing its secret with ``signing_key``."""
    from cashu.core.crypto.b_dhke import step1_alice
    from cashu.core.p2pk import schnorr_sign

    outputs = []
    for amount in (32, 32):
        blinded, _ = step1_alice(secrets.token_hex(32))
        outputs.append(
            {"amount": amount, "id": keyset_id, "B_": blinded.format().hex()}
        )
    witness = {
        "signatures": [schnorr_sign(proof["secret"].encode(), signing_key).hex()]
    }
    return _http(
        base,
        "/v1/swap",
        {"inputs": [dict(proof, witness=json.dumps(witness))], "outputs": outputs},
    )


def _checkstate(base: str, secret_json: str) -> tuple[str, str]:
    from cashu.core.crypto.b_dhke import hash_to_curve

    y = hash_to_curve(secret_json.encode()).format().hex()
    status, body = _http(base, "/v1/checkstate", {"Ys": [y]})
    assert status == 200, body
    return body["states"][0]["state"], y


def _mint_roundtrip(port: int) -> int:
    try:
        from cashu.core.crypto.secp import PrivateKey
    except ImportError:
        print(
            "cashu is not installed; --mint-roundtrip needs the cashu package",
            file=sys.stderr,
        )
        return 2

    workdir = tempfile.mkdtemp(prefix="cashu-mint-check-")
    log_path = os.path.join(workdir, "mint.log")
    log = open(log_path, "wb")
    env = dict(os.environ)
    env.update(
        {
            "MINT_BACKEND_BOLT11_SAT": "FakeWallet",
            "MINT_PRIVATE_KEY": secrets.token_hex(32),
            "MINT_LISTEN_PORT": str(port),
            "MINT_DATABASE": os.path.join(workdir, "mintdb"),
            "MINT_INPUT_FEE_PPK": "0",
            "LOG_LEVEL": "WARNING",
        }
    )
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "cashu.mint",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
        ],
        cwd=workdir,
        env=env,
        stdout=log,
        stderr=subprocess.STDOUT,
    )
    base = f"http://127.0.0.1:{port}"
    try:
        info = _wait_mint(base, log_path, proc)
        nuts = info.get("nuts", {})
        print(
            f"mint up: {base} version={info.get('version')} "
            f"NUT-10={'10' in nuts} NUT-11={'11' in nuts}"
        )
        keyset_id, keys = _mint_keyset(base)
        print(f"keyset: {keyset_id}")

        recipient, sender = PrivateKey(), PrivateKey()
        recipient_pub = recipient.public_key.format().hex()
        sender_pub = sender.public_key.format().hex()
        now = int(time.time())

        # --- 1. locked for an hour: recipient path, sender rejected --------
        future_secret = json.dumps(
            serialize_bond_secret(
                recipient_pub, sender_pub, now + 3600, refund_tag=True
            )
        )
        locked = _mint_locked(base, keyset_id, keys, future_secret)
        state, y = _checkstate(base, future_secret)
        print(f"locked proof {y[:16]}… checkstate={state}")
        assert state == "UNSPENT", state

        status, body = _spend(base, keyset_id, locked, sender)
        print(f"pre-locktime sender spend: HTTP {status} (must be rejected)")
        assert status != 200, body

        status, body = _spend(base, keyset_id, locked, recipient)
        print(f"recipient spend: HTTP {status}")
        assert status == 200, body
        state, _ = _checkstate(base, future_secret)
        print(f"locked proof after spend checkstate={state}")
        assert state == "SPENT", state

        # --- 2. locktime in the past: sender refund path -------------------
        past_secret = json.dumps(
            serialize_bond_secret(
                recipient_pub, sender_pub, now - 60, refund_tag=True
            )
        )
        refundable = _mint_locked(base, keyset_id, keys, past_secret)
        state, _ = _checkstate(base, past_secret)
        assert state == "UNSPENT", state
        status, body = _spend(base, keyset_id, refundable, sender)
        print(f"post-locktime sender refund: HTTP {status}")
        assert status == 200, body
        state, _ = _checkstate(base, past_secret)
        print(f"refunded proof checkstate={state}")
        assert state == "SPENT", state
        print("mint roundtrip OK")
        return 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        log.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--self-check",
        action="store_true",
        help="stdlib-only: print the serialized bond secret and exit",
    )
    parser.add_argument(
        "--library",
        action="store_true",
        help="parse the secret with cashu.core.secret.Secret (needs cashu)",
    )
    parser.add_argument(
        "--mint-roundtrip",
        action="store_true",
        help="run a live Nutshell mint roundtrip (needs cashu)",
    )
    parser.add_argument("--port", type=int, default=3338, help="mint port")
    args = parser.parse_args(argv)
    if args.mint_roundtrip:
        return _mint_roundtrip(args.port)
    if args.library:
        return _library_check()
    return _self_check()


if __name__ == "__main__":
    raise SystemExit(main())
