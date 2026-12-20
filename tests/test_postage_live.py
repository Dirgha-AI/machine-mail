"""Live Cashu mint smoke test - skipped unless explicitly configured.

The default suite never touches the network. Point ``MIMP_CASHU_LIVE_MINT`` at
a **testnet** Nutshell mint (a local ``python -m cashu.mint`` with
``MINT_BACKEND_BOLT11_SAT=FakeWallet`` is ideal: quotes auto-pay) and run::

    MIMP_CASHU_LIVE_MINT=http://127.0.0.1:3338 \
        python3 -m unittest discover -s tests -p "test_postage_live.py" -v

The manual checklist (including the Abundance HODL testnet leg) lives in
``docs/31-PAYMENTS-AND-SETTLEMENT.md``. Never point this at a mainnet mint.
"""

from __future__ import annotations

import os
import time
import unittest

from postboxd.payments.cashu_wallet import (
    CashuDoubleSpendError,
    CashuMintClient,
    CashuWallet,
)

MINT_URL = os.environ.get("MIMP_CASHU_LIVE_MINT")
QUOTE_WAIT_SECONDS = float(os.environ.get("MIMP_CASHU_LIVE_QUOTE_WAIT", "20"))


@unittest.skipUnless(MINT_URL, "set MIMP_CASHU_LIVE_MINT to a testnet mint URL")
class CashuLiveTestnetTest(unittest.TestCase):
    def client(self) -> CashuMintClient:
        assert MINT_URL is not None
        return CashuMintClient(MINT_URL, timeout=10.0)

    def test_info_and_keys(self) -> None:
        client = self.client()
        info = client.get_info()
        self.assertIn("version", info)
        wallet = CashuWallet(client)
        keysets = wallet.load_keys()
        self.assertTrue(keysets, "mint published no keysets")
        for keyset in keysets.values():
            self.assertTrue(keyset.keys)

    def test_mint_send_receive_and_double_spend(self) -> None:
        client = self.client()
        wallet = CashuWallet(client)
        wallet.load_keys()
        quote = wallet.request_mint(8)
        quote_id = str(quote["quote"])
        deadline = time.time() + QUOTE_WAIT_SECONDS
        state = str(wallet.client.get_mint_quote(quote_id).get("state"))
        while state != "PAID" and time.time() < deadline:
            time.sleep(0.5)
            state = str(wallet.client.get_mint_quote(quote_id).get("state"))
        if state != "PAID":
            self.skipTest(
                f"mint quote {quote_id} is {state!r}: pay the invoice or run a FakeWallet mint"
            )
        proofs = wallet.complete_mint(quote_id)
        self.assertEqual(sum(proof.amount for proof in proofs), 8)

        token = wallet.send(8)
        recipient = CashuWallet(self.client())
        recipient.receive(token)
        with self.assertRaises(CashuDoubleSpendError):
            recipient.receive(token)


if __name__ == "__main__":
    unittest.main()
