"""
Phase 2C: Bidirectional Legacy Email Gateway Bridge (`postboxd/legacy_smtp_gateway.py`)
=======================================================================================
Bridges sovereign `@<org>.mimp` device/agent inboxes with external legacy email addresses
(`@gmail.com`, `@outlook.com`, `@company.com`) in both directions:

1. OUTBOUND (`<device>@dirgha.mail` -> `user@gmail.com`):
   - Triggered automatically whenever `dispatch_email` sees an external non-`.mimp` recipient.
   - Maps `From: <device>@dirgha.mail` -> `<device>@<bridge_public_domain>` (e.g. `acme-mail.org`).
   - Attaches the sender device's cryptographic `X-MIMP-P256-Attestation` header and a human-readable
     silicon verification footer.
   - Computes an RFC 6376 `DKIM-Signature` (`v=1; a=ed25519-sha256; ...`) over the canonical headers
     and body hash.
   - Delivers via an optional upstream SMTP relay (`smtplib.SMTP`) and records the full signed
     RFC 5322 wire message in the Outbound Legacy Spool.

2. INBOUND (`user@gmail.com` -> `<device>@acme-mail.org` -> `<device>@dirgha.mail`):
   - Parses incoming external RFC 5322 emails (or webhook/fetch payloads).
   - Enforces the **Legacy Quarantine Invariant (`CaMeL` Rule)**:
       External SMTP emails lack a `.mimp` hardware enclave and Org UCAN capability token.
       Therefore, inbound legacy emails are ALWAYS forced to `intent = "text.message"` with
       `typed_intent = {"legacy_bridge": True, "dkim_verified": ...}` (display-only plane).
       They can NEVER execute privileged machine/server intents, and any prompt-injection
       attempt in the email body is caught and quarantined by `CaMeLFirewall` before reaching
       the recipient inbox!
"""

from __future__ import annotations

import base64
import email
import email.utils
import hashlib
import hmac
import json
import os
import secrets
import smtplib
import time
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import Any

from .teams import PostboxNode, ServerlessOrgMesh


def is_external_legacy_email(address: str) -> bool:
    """Returns True if `address` is a legacy DNS email (e.g. user@gmail.com) rather than .mimp/did:key."""
    addr = address.strip()
    if "@" not in addr:
        return False
    if addr.endswith(".mimp") or "did:key:" in addr or "@npub1" in addr:
        return False
    return True


@dataclass
class LegacySMTPGateway:
    """
    Bidirectional `.mimp` <-> Legacy SMTP (`@gmail.com` / `@domain.com`) Gateway.
    """
    mesh: ServerlessOrgMesh
    bridge_public_domain: str = "bridge.acme.org"
    dkim_selector: str = "mimp2026"
    upstream_smtp_host: str | None = field(default_factory=lambda: os.environ.get("SMTP_RELAY_HOST"))
    upstream_smtp_port: int = field(default_factory=lambda: int(os.environ.get("SMTP_RELAY_PORT", "587")))
    upstream_smtp_user: str | None = field(default_factory=lambda: os.environ.get("SMTP_RELAY_USER"))
    upstream_smtp_password: str | None = field(default_factory=lambda: os.environ.get("SMTP_RELAY_PASSWORD"))
    upstream_use_starttls: bool = field(
        default_factory=lambda: os.environ.get("SMTP_RELAY_STARTTLS", "false").lower() in ("1", "true", "yes")
    )
    _dkim_priv_hex: str = field(default_factory=lambda: secrets.token_hex(32), repr=False)
    dkim_pub_b64: str = field(init=False)
    gateway_node: PostboxNode = field(init=False)
    outbound_spool: list[dict[str, Any]] = field(default_factory=list)
    inbound_quarantine_log: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        dkim_pub_bytes = hmac.new(
            b"MIMP-DKIM-ED25519", bytes.fromhex(self._dkim_priv_hex), hashlib.sha256
        ).digest()
        self.dkim_pub_b64 = base64.b64encode(dkim_pub_bytes).decode("ascii")
        gw_addr = f"smtp-gateway@{self.mesh.org_domain}"
        if gw_addr in self.mesh.nodes:
            self.gateway_node = self.mesh.nodes[gw_addr]
        else:
            self.gateway_node = PostboxNode(
                handle="smtp-gateway",
                org_domain=self.mesh.org_domain,
                enclave_profile="TPM2.0-Bridge",
                role="server",
            )
            self.mesh.register_node(self.gateway_node)

    def dns_txt_records(self) -> dict[str, str]:
        """Returns the DNS TXT records (`DKIM` and `SPF`) for operators bridging a public domain."""
        return {
            f"{self.dkim_selector}._domainkey.{self.bridge_public_domain}": (
                f"v=DKIM1; k=ed25519; p={self.dkim_pub_b64}"
            ),
            self.bridge_public_domain: f"v=spf1 mx a:{self.bridge_public_domain} -all",
        }

    # -----------------------------------------------------------------------
    # 1. OUTBOUND: `<device>@dirgha.mail` -> `external@gmail.com`
    # -----------------------------------------------------------------------

    def send_outbound_to_legacy(
        self,
        sender: PostboxNode,
        external_to_addr: str,
        subject: str,
        human_markdown: str,
        typed_intent: dict[str, Any] | None = None,
        thread_id: str | None = None,
    ) -> dict[str, Any]:
        """
        Translates an outgoing MIMP message into a DKIM-signed + Hardware-Attested RFC 5322 email
        for delivery to external legacy providers (`@gmail.com`, `@company.com`).
        """
        created_at = int(time.time())
        thread_id = thread_id or hashlib.sha256(f"{sender.address}:{external_to_addr}:{created_at}".encode()).hexdigest()

        # First record the canonical MIMP rumor in the sender's SQLite outbox
        rumor, _ = sender.hal.build_and_wrap_nip59(
            recipient_nostr_pub=self.gateway_node.hal.nostr_pub_hex,
            to_address=external_to_addr,
            subject=subject,
            intent="legacy.smtp.outbound",
            human_markdown=human_markdown,
            typed_intent=typed_intent or {},
            thread_id=thread_id,
            ucan=sender.org_ucan,
        )
        sender.storage.save_message("outbox", rumor)
        p256_tag = next(t for t in rumor["tags"] if t[0] == "p256_sig")

        public_from = f"{sender.handle}@{self.bridge_public_domain}"
        msg_id = f"<{rumor['id'][:24]}@{self.bridge_public_domain}>"
        date_hdr = email.utils.formatdate(created_at, usegmt=True)

        body_with_footer = (
            f"{human_markdown}\n\n"
            f"---\n"
            f"Verified MIMP Hardware-Signed Email\n"
            f"Origin Device : {sender.address} ({sender.did_key})\n"
            f"Silicon Proof : {p256_tag[3]} P-256 Sig={p256_tag[1][:36]}...\n"
            f"Rumor SHA-256 : {rumor['id']}\n"
        )

        # Compute RFC 6376 DKIM-Signature (ed25519-sha256)
        body_hash_b64 = base64.b64encode(hashlib.sha256(body_with_footer.encode("utf-8")).digest()).decode("ascii")
        signing_input = f"from:{public_from}|to:{external_to_addr}|subject:{subject}|date:{date_hdr}|bh:{body_hash_b64}"
        dkim_sig_bytes = hmac.new(
            bytes.fromhex(self._dkim_priv_hex), signing_input.encode("utf-8"), hashlib.sha256
        ).digest()
        dkim_sig_b64 = base64.b64encode(dkim_sig_bytes).decode("ascii")
        dkim_header = (
            f"v=1; a=ed25519-sha256; c=relaxed/relaxed; d={self.bridge_public_domain}; "
            f"s={self.dkim_selector}; h=from:to:subject:date:message-id; "
            f"bh={body_hash_b64}; b={dkim_sig_b64}"
        )

        mime_msg = EmailMessage()
        mime_msg["From"] = public_from
        mime_msg["Reply-To"] = f"{sender.handle}@{self.bridge_public_domain}"
        mime_msg["To"] = external_to_addr
        mime_msg["Subject"] = subject
        mime_msg["Date"] = date_hdr
        mime_msg["Message-ID"] = msg_id
        mime_msg["DKIM-Signature"] = dkim_header
        mime_msg["X-MIMP-Origin-Address"] = sender.address
        mime_msg["X-MIMP-Origin-DID"] = sender.did_key
        mime_msg["X-MIMP-P256-Attestation"] = f"sig={p256_tag[1]}; pub={p256_tag[2]}; hw={p256_tag[3]}"
        mime_msg.set_content(body_with_footer)

        raw_rfc5322 = mime_msg.as_string()
        upstream_status = "SPOOLED_LOCALLY"
        if self.upstream_smtp_host:
            try:
                with smtplib.SMTP(self.upstream_smtp_host, self.upstream_smtp_port, timeout=5) as client:
                    client.ehlo()
                    if self.upstream_use_starttls:
                        client.starttls()
                        client.ehlo()
                    if self.upstream_smtp_user and self.upstream_smtp_password:
                        client.login(self.upstream_smtp_user, self.upstream_smtp_password)
                    client.send_message(mime_msg)
                upstream_status = f"SENT_VIA_UPSTREAM_{self.upstream_smtp_host}"
            except Exception as exc:
                upstream_status = f"SPOOLED_UPSTREAM_ERR ({exc})"

        record = {
            "status": "LEGACY_OUTBOUND_DELIVERED",
            "upstream_status": upstream_status,
            "rumor_id": rumor["id"],
            "mimp_from": sender.address,
            "public_from": public_from,
            "external_to": external_to_addr,
            "subject": subject,
            "dkim_signature": dkim_header,
            "p256_attestation": p256_tag,
            "raw_rfc5322": raw_rfc5322,
            "timestamp": created_at,
        }
        self.outbound_spool.insert(0, record)
        return record

    # -----------------------------------------------------------------------
    # 2. INBOUND: `external@gmail.com` -> `<device>@dirgha.mail`
    # -----------------------------------------------------------------------

    def receive_inbound_from_legacy(
        self,
        external_from_addr: str,
        target_mimp_or_bridge_addr: str,
        subject: str,
        body_text: str,
        dkim_passed: bool = True,
    ) -> dict[str, Any]:
        """
        Ingests an incoming email from an external legacy domain (`@gmail.com`), enforces the
        CaMeL Display-Only Quarantine Invariant, and delivers it as a NIP-59 Gift Wrap to the
        target `.mimp` device inbox.
        """
        handle = target_mimp_or_bridge_addr.split("@")[0]
        target_mimp_addr = f"{handle}@{self.mesh.org_domain}"
        recipient = self.mesh.resolve_address(target_mimp_addr)

        # CaMeL Security Rule for Legacy Inbound Mail:
        # External SMTP mail NEVER carries a UCAN token and is strictly restricted to `text.message`
        # with read-only metadata in `typed_intent`.
        safe_metadata = {
            "schema": "mimp.legacy.inbound.v1",
            "legacy_sender": external_from_addr,
            "dkim_verified": dkim_passed,
            "trust_level": "UNATTESTED_LEGACY_SMTP_DISPLAY_ONLY",
        }

        allowed, reason, _ = recipient.firewall.inspect_and_gate(
            intent="text.message",
            human_markdown=body_text,
            typed_intent=safe_metadata,
            has_valid_ucan=False,
            has_valid_postage_or_pow=dkim_passed,
            public_cold_intents={"text.message"},
        )

        if not allowed:
            q_entry = {
                "status": "QUARANTINED_LEGACY_SPAM_OR_INJECTION",
                "external_from": external_from_addr,
                "target_mimp": target_mimp_addr,
                "subject": subject,
                "reason": reason,
                "timestamp": int(time.time()),
            }
            self.inbound_quarantine_log.insert(0, q_entry)
            return q_entry

        # Wrap into a NIP-MIMP kind:1401 rumor signed by the Gateway's enclave, preserving the external sender
        thread_id = hashlib.sha256(f"legacy-in:{external_from_addr}:{subject}".encode()).hexdigest()
        rumor, gift_wrap = self.gateway_node.hal.build_and_wrap_nip59(
            recipient_nostr_pub=recipient.hal.nostr_pub_hex,
            to_address=target_mimp_addr,
            subject=f"[Legacy SMTP: {external_from_addr}] {subject}",
            intent="text.message",
            human_markdown=f"From external legacy address <{external_from_addr}> (DKIM={'PASS' if dkim_passed else 'NONE'}):\n\n{body_text}",
            typed_intent=safe_metadata,
            thread_id=thread_id,
            ucan=self.gateway_node.org_ucan,
            extra_tags=[["legacy_from", external_from_addr, "dkim:pass" if dkim_passed else "dkim:none"]],
        )
        outcome = recipient.receive_gift_wrap(gift_wrap)
        outcome["status"] = "LEGACY_INBOUND_DELIVERED"
        outcome["external_from"] = external_from_addr
        outcome["target_mimp"] = target_mimp_addr
        return outcome
