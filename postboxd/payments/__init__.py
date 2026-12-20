"""Payments: Cashu wallet client, Abundance HODL settlement and signed receipts.

Stdlib-only (the repository has zero runtime dependencies). Every network
surface is behind an injectable HTTP transport or backend so tests and
``--dry-run`` never open a socket.
"""

from .cashu_wallet import (
    CashuDoubleSpendError,
    CashuError,
    CashuHttpError,
    CashuMintClient,
    CashuPendingError,
    CashuProtocolError,
    CashuToken,
    CashuTokenError,
    CashuUnsupportedTokenError,
    CashuWallet,
    DryRunMintTransport,
    MintKeyset,
    Proof,
    TokenVerification,
    UrllibHttpTransport,
)
from .ed25519 import generate_seed, public_key, sign, verify
from .settlement import (
    AbundanceHodlBackend,
    AbundanceSettlement,
    DryRunBackend,
    MainnetRefused,
    SettlementConflict,
    SettlementReceipt,
    SignedSettlementReceipt,
    sign_receipt,
    verify_receipt,
)

__all__ = [
    "AbundanceHodlBackend",
    "AbundanceSettlement",
    "CashuDoubleSpendError",
    "CashuError",
    "CashuHttpError",
    "CashuMintClient",
    "CashuPendingError",
    "CashuProtocolError",
    "CashuToken",
    "CashuTokenError",
    "CashuUnsupportedTokenError",
    "CashuWallet",
    "DryRunBackend",
    "DryRunMintTransport",
    "MainnetRefused",
    "MintKeyset",
    "Proof",
    "SettlementConflict",
    "SettlementReceipt",
    "SignedSettlementReceipt",
    "TokenVerification",
    "UrllibHttpTransport",
    "generate_seed",
    "public_key",
    "sign",
    "sign_receipt",
    "verify",
    "verify_receipt",
]
