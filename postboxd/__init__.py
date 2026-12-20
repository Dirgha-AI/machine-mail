"""
Postboxd (MIMP v1.0.0) — Hardware-Rooted Loopback Email, Multi-Bearer Mesh & TrustGrid Daemon

Core exports are the daemon, transports and trust/safety primitives.
The commercial clearinghouse (`commercial_cloud`) and machine-economy/RWA
reference engine (`machine_economy_depin`) are **optional add-ons**, loaded
lazily (PEP 562): the token-free core daemon must not depend on them, and
`import postboxd` alone does not pull them in.
"""

from typing import Any

from .agent_email_sdk import AgentEmailClient, AttachmentStructuredExtractor, WebhookRegistry, build_agent_identity_card
from .bitchat_ble_bridge import BitchatBLEMeshTopology, BitchatBLENodeAdapter
from .reputation_ledger import GmailSecurityGuard, KeyTransparencyDirectory, ProtonPrivacyShield, PublicTrustGridLedger

__version__ = "0.1.1"

_LAZY_EXPORTS = {
    "AbundanceBackend": ".abundance_backend",
    "CommercialTrustGridCloud": ".commercial_cloud",
    "MachineEconomyDePINEngine": ".machine_economy_depin",
    "MachineRWAVault": ".machine_economy_depin",
    "RWAShareCertificate": ".machine_economy_depin",
}


def __getattr__(name: str) -> Any:
    if name in _LAZY_EXPORTS:
        from importlib import import_module

        module = import_module(_LAZY_EXPORTS[name], __package__)
        return getattr(module, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "__version__",
    "AbundanceBackend",
    "AgentEmailClient",
    "AttachmentStructuredExtractor",
    "WebhookRegistry",
    "build_agent_identity_card",
    "BitchatBLEMeshTopology",
    "BitchatBLENodeAdapter",
    "CommercialTrustGridCloud",
    "MachineEconomyDePINEngine",
    "MachineRWAVault",
    "RWAShareCertificate",
    "GmailSecurityGuard",
    "KeyTransparencyDirectory",
    "ProtonPrivacyShield",
    "PublicTrustGridLedger",
]
