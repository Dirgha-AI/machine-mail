#!/usr/bin/env python3
"""
Postboxd CLI (`postbox`) — Command-Line Interface for the Zero-Middleman Email Daemon
======================================================================================
Commands:
  - `postbox init`  : Provision a new hardware-bound device email identity (`did:key` + `P-256`).
  - `postbox status`: Report the factory-CA trust state and the platform ×
                      hardware-backend capability matrix.
  - `postbox serve` : Start the local loopback email servers (`127.0.0.1:1025` SMTP,
                      `127.0.0.1:1143` IMAP4rev1, `127.0.0.1:8080` Webmail/JMAP, and
                      `127.0.0.1:7777` local NIP-01 Nostr relay).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from postboxd.abundance_escrow import AbundanceEscrowEngine
from postboxd.address_book import AddressBook
from postboxd.bridges import LoopbackIMAPServer, LoopbackJMAPServer, LoopbackSMTPServer
from postboxd.ca import DemoCAError, FactoryCA
from postboxd.crypto_hal import HardwareEnclaveHAL
from postboxd.discovery import validate_relay_url
from postboxd.enclave import format_matrix_text, host_platform, probe_matrix
from postboxd.legacy_smtp_gateway import LegacySMTPGateway
from postboxd.nip19 import encode_npub
from postboxd.nostr_relay import LocalNostrRelayServer
from postboxd.nostr_ws_client import RelaySyncDaemon
from postboxd.onboarding import (
    encode_onboarding_uri,
    parse_onboarding_uri,
    payload_from_node,
    render_onboarding_qr,
)
from postboxd.qr_onboarding import InviteTokenManager
from postboxd.teams import PostboxNode, ServerlessOrgMesh
from postboxd.win_tpm_enclave import detect_native_hardware_enclave


def init_production_node(
    handle: str = "node-01",
    org: str = "local.mimp",
    enclave: str = "TPM2.0",
    role: str = "admin",
    db_dir: str | Path | None = None,
) -> dict[str, Any]:
    """
    Provisions a clean production single-node device inbox (no demo accounts or seeded emails)
    and optionally persists it to `db_dir`.
    """
    if db_dir is not None:
        mesh = ServerlessOrgMesh(org_domain=org, db_dir=db_dir)
        node = PostboxNode(handle=handle, org_domain=org, enclave_profile=enclave, role=role)
        mesh.register_node(node)
        if f"ops-alerts@{org}" not in mesh.teams:
            mesh.create_team(f"ops-alerts@{org}", mode="BROADCAST", member_addresses=[node.address])
        if f"work-queue@{org}" not in mesh.teams:
            mesh.create_team(f"work-queue@{org}", mode="ANYCAST_QUEUE", member_addresses=[node.address])
        mesh.save_to_disk()
        hal = node.hal
    else:
        hal = HardwareEnclaveHAL(handle=handle, enclave_profile=enclave, org_domain=org)

    return {
        "mode": "PRODUCTION_NODE",
        "address": hal.address,
        "did_key": hal.did_key,
        "npub_fallback": f"{hal.handle}@{hal.npub}.mimp",
        "p256_enclave_pubkey": hal.p256_pub_hex,
        "enclave_profile": hal.enclave_profile,
        "x509_silicon_cert": hal.x509_silicon_cert,
        "db_dir": str(db_dir) if db_dir else None,
        "os_enclave_probe": detect_native_hardware_enclave(),
    }


def build_production_mesh(
    org: str = "dirgha.mail",
    db_dir: str | Path | None = None,
    default_handle: str = "local-node",
    default_enclave: str = "TPM2.0",
    default_role: str = "admin",
) -> ServerlessOrgMesh:
    """
    Builds a clean production `ServerlessOrgMesh` containing ONLY the provisioned local device
    identity (or previously persisted real devices in `db_dir`) without the 7 demo showcase accounts.
    """
    mesh = ServerlessOrgMesh(org_domain=org, db_dir=db_dir)
    if len(mesh.nodes) == 0:
        node = PostboxNode(
            handle=default_handle,
            org_domain=org,
            enclave_profile=default_enclave,
            role=default_role,
        )
        mesh.register_node(node)
        mesh.create_team(f"ops-alerts@{org}", mode="BROADCAST", member_addresses=[node.address])
        mesh.create_team(f"work-queue@{org}", mode="ANYCAST_QUEUE", member_addresses=[node.address])

    mesh.abundance_escrow = AbundanceEscrowEngine(mesh=mesh)
    mesh.invite_manager = InviteTokenManager(mesh=mesh)
    mesh.save_to_disk()
    return mesh


def generate_service_manifests(
    org: str = "dirgha.mail",
    db_dir: str | Path = "./.postboxd_data",
    out_dir: str | Path | None = None,
    http_port: int = 8080,
    smtp_port: int = 1025,
    imap_port: int = 1143,
    relay_port: int = 7777,
) -> dict[str, Any]:
    """
    Generates cross-platform background daemon service manifests:
      - `postboxd.service` (Linux systemd user/system unit)
      - `org.mimp.postboxd.plist` (macOS launchd agent)
      - `install_windows_service.ps1` (Windows Scheduled Task background daemon)
    """
    db_path = Path(db_dir).resolve()
    target_dir = Path(out_dir).resolve() if out_dir else (db_path / "service")
    target_dir.mkdir(parents=True, exist_ok=True)
    py_exe = sys.executable
    cli_script = Path(__file__).resolve()

    systemd_unit = f"""[Unit]
Description=Postboxd (MIMP v1.0) Zero-Middleman Silicon-Rooted Email Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory={ROOT_DIR}
ExecStart="{py_exe}" "{cli_script}" serve --org {org} --db-dir "{db_path}" --http-port {http_port} --smtp-port {smtp_port} --imap-port {imap_port} --relay-port {relay_port}
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
"""
    systemd_path = target_dir / "postboxd.service"
    systemd_path.write_text(systemd_unit, encoding="utf-8")

    launchd_plist = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>org.mimp.postboxd</string>
  <key>ProgramArguments</key>
  <array>
    <string>{py_exe}</string>
    <string>{cli_script}</string>
    <string>serve</string>
    <string>--org</string>
    <string>{org}</string>
    <string>--db-dir</string>
    <string>{db_path}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
</dict>
</plist>
"""
    plist_path = target_dir / "org.mimp.postboxd.plist"
    plist_path.write_text(launchd_plist, encoding="utf-8")

    win_ps1 = f"""# Windows Background Service / Scheduled Task Installer for Postboxd (MIMP v1.0)
$Action = New-ScheduledTaskAction -Execute "{py_exe}" -Argument '"{cli_script}" serve --org {org} --db-dir "{db_path}" --http-port {http_port} --smtp-port {smtp_port} --imap-port {imap_port} --relay-port {relay_port}' -WorkingDirectory "{ROOT_DIR}"
$Trigger = New-ScheduledTaskTrigger -AtLogOn
Register-ScheduledTask -TaskName "PostboxdMIMP" -Action $Action -Trigger $Trigger -Description "Postboxd Zero-Middleman Email Daemon" -Force
"""
    win_path = target_dir / "install_windows_service.ps1"
    win_path.write_text(win_ps1, encoding="utf-8")

    return {
        "status": "SERVICE_MANIFESTS_GENERATED",
        "out_dir": str(target_dir),
        "systemd_unit": str(systemd_path),
        "launchd_plist": str(plist_path),
        "windows_ps1": str(win_path),
        "os_enclave_probe": detect_native_hardware_enclave(),
    }


def build_default_seeded_mesh(
    org: str = "dirgha.mail",
    db_dir: str | Path | None = None,
) -> ServerlessOrgMesh:
    mesh = ServerlessOrgMesh(org_domain=org, db_dir=db_dir)
    already_persisted = len(mesh.nodes) > 0
    mesh.legacy_gateway = LegacySMTPGateway(mesh=mesh, bridge_public_domain="bridge.acme.org")
    mesh.abundance_escrow = AbundanceEscrowEngine(mesh=mesh)

    # If durable disk state already existed in db_dir, return restored mesh without re-seeding
    if already_persisted:
        mesh.invite_manager = InviteTokenManager(mesh=mesh)
        return mesh

    nodes = [
        PostboxNode("salik-laptop", org, "WindowsCNG-ECDSA-P256", role="admin"),
        PostboxNode("salik-phone", org, "AndroidStrongBox", role="admin"),
        PostboxNode("db-prod-01", org, "TPM2.0", role="server"),
        PostboxNode("inbox-agent-01", org, "TPM2.0", role="agent"),
        PostboxNode("worker-01", org, "TPM2.0", role="worker_machine", busy_pct=78),
        PostboxNode("worker-02", org, "TPM2.0", role="worker_machine", busy_pct=12),
    ]
    for n in nodes:
        mesh.register_node(n)

    mesh.create_team(
        f"ops-alerts@{org}",
        mode="BROADCAST",
        member_addresses=[
            f"salik-laptop@{org}",
            f"salik-phone@{org}",
            f"db-prod-01@{org}",
            f"inbox-agent-01@{org}",
        ],
    )
    mesh.create_team(
        f"work-queue@{org}",
        mode="ANYCAST_QUEUE",
        member_addresses=[
            f"salik-laptop@{org}",
            f"worker-01@{org}",
            f"worker-02@{org}",
        ],
    )
    mesh.create_team(
        f"release-gate@{org}",
        mode="QUORUM_GATE",
        member_addresses=[
            f"salik-laptop@{org}",
            f"salik-phone@{org}",
            f"worker-01@{org}",
            f"worker-02@{org}",
        ],
        quorum_required=2,
    )

    # Seed realistic initial hardware-signed email threads (including an encrypted Iroh blob attachment)
    scrub_att_tag = mesh.upload_encrypted_blob(
        sender_addr=f"db-prod-01@{org}",
        raw_bytes=(
            b"ZFS_POOL=tank-01\nSTATE=ONLINE\nSCRUB_REPAIRED=0B\nSCRUB_ERRORS=0\n"
            b"NVME_DEVS=8x_RAIDZ2\nATTESTATION=TPM2.0_P256_VERIFIED\n"
        ),
        mime_type="text/plain",
        filename="tank01_scrub_telemetry.log",
    )
    mesh.dispatch_email(
        sender_addr=f"db-prod-01@{org}",
        to_addr=f"ops-alerts@{org}",
        subject="[ZFS SCRUB OK] Pool tank-01 completed nightly verification (0 errors)",
        intent="server.health.ping",
        human_markdown=(
            "Automated nightly ZFS scrub on db-prod-01 completed in 38m14s.\n"
            "- Pool: tank-01 (8x NVMe RAIDZ2)\n"
            "- Repaired bytes: 0B\n"
            "- Hardware Enclave Attestation: Linux TPM 2.0 (/dev/tpmrm0)\n"
            "- Attached Encrypted Iroh Telemetry Log: tank01_scrub_telemetry.log"
        ),
        typed_intent={"schema": "mimp.server.health.v1", "pool": "tank-01", "scrub_errors": 0, "temp_c": 37.5},
        extra_tags=[scrub_att_tag],
    )

    mesh.dispatch_email(
        sender_addr=f"inbox-agent-01@{org}",
        to_addr=f"salik-laptop@{org}",
        subject="[AGENT DIGEST] 3 Server Heartbeats Verified • 0 Prompt Injections Blocked",
        intent="text.message",
        human_markdown=(
            "Morning digest from inbox-agent-01:\n"
            "1. All 6 enrolled @dirgha.mail devices verified their X.509 P-256 silicon certificates.\n"
            "2. CaMeL Dual-Plane Firewall active on all incoming external NIP-59 Gift Wraps.\n"
            "3. Local loopback SMTP (:1025), IMAP (:1143), and JMAP (:8080) bridges healthy."
        ),
        typed_intent={"schema": "mimp.agent.digest.v1", "verified_nodes": 6, "blocked_spam": 0},
    )

    mesh.dispatch_email(
        sender_addr=f"salik-phone@{org}",
        to_addr=f"salik-laptop@{org}",
        subject="Synced SSH & UCAN Capability Keys from Android StrongBox",
        intent="text.message",
        human_markdown=(
            "Sent directly peer-to-peer from salik-phone@dirgha.mail.\n"
            "Co-signed by Android Keystore StrongBox P-256 hardware key."
        ),
        typed_intent={"schema": "mimp.key.sync.v1", "device": "Pixel-9-Pro", "enclave": "AndroidStrongBox"},
    )

    mesh.dispatch_email(
        sender_addr=f"salik-laptop@{org}",
        to_addr=f"work-queue@{org}",
        subject="Job #801: Compress & Archive Weekly Audit Logs to Iroh Blob Store",
        intent="task.anycast.v1",
        human_markdown="Dispatched to work-queue@dirgha.mail. Fastest idle worker node claims the lock.",
        typed_intent={"job_id": "JOB-801", "task": "archive_logs", "compression": "zstd"},
    )

    # Seed bidirectional Legacy SMTP Gateway examples (@dirgha.mail <-> @gmail.com)
    mesh.dispatch_email(
        sender_addr=f"salik-laptop@{org}",
        to_addr="partner@gmail.com",
        subject="Hardware-Attested Architecture Brief from salik-laptop@dirgha.mail",
        intent="text.message",
        human_markdown="Outbound email from a .mimp device to Gmail with RFC 6376 DKIM + P-256 silicon footer.",
        typed_intent={},
    )
    mesh.legacy_gateway.receive_inbound_from_legacy(
        external_from_addr="founder@gmail.com",
        target_mimp_or_bridge_addr=f"salik-laptop@{org}",
        subject="Re: Hardware-Attested Architecture Brief",
        body_text="Received your DKIM + P-256 signed email in Gmail! Replying back into your .mimp inbox.",
        dkim_passed=True,
    )

    # Seed an initial Abundance Protocol Lightning HODL Escrow job & settle it (70/20/10 split)
    ab_job = mesh.abundance_escrow.create_hodl_job(
        requester_addr=f"salik-laptop@{org}",
        target_addr=f"work-queue@{org}",
        subject="[ABUNDANCE HODL] Nightly Security & Dependency Audit on Repo",
        task_type="code_review",
        amount_sats=1000,
    )
    mesh.abundance_escrow.settle_hodl_job(
        task_id=ab_job["task_id"],
        result_summary="Completed zero-dependency audit (BIP-340 + P-256 verified).",
    )

    mesh.invite_manager = InviteTokenManager(mesh=mesh)
    mesh.save_to_disk()
    return mesh


def run_cli_join(
    invite_url_or_token: str,
    server_url: str = "http://127.0.0.1:8080",
    handle: str | None = None,
    enclave: str | None = None,
) -> dict[str, Any]:
    """
    Redeems a one-time organization invite URL or token ID from a headless server/laptop CLI:
      e.g. `postbox join http://192.168.1.25:8080/join?t=inv_1a2b3c4d --handle edge-srv-01 --enclave TPM2.0`
    """
    raw = invite_url_or_token.strip()
    if raw.startswith("http://") or raw.startswith("https://"):
        parsed = urlparse(raw)
        base_server = f"{parsed.scheme}://{parsed.netloc}"
        qs = parse_qs(parsed.query)
        token_id = qs.get("t", qs.get("token", [""]))[0]
        if not token_id:
            token_id = parsed.path.rstrip("/").split("/")[-1]
    else:
        base_server = server_url.rstrip("/")
        token_id = raw

    local_hal = HardwareEnclaveHAL(
        handle=handle or "headless-node",
        enclave_profile=enclave or "TPM2.0",
    )
    payload: dict[str, Any] = {
        "token_id": token_id,
        "client_webcrypto_p256_pub": local_hal.p256_pub_hex,
    }
    if handle:
        payload["handle"] = handle
    if enclave:
        payload["enclave"] = enclave

    req = urllib.request.Request(
        f"{base_server}/api/v1/invite/redeem",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        # Onboarding generates a hardware-attested keypair server-side: allow 30 s.
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        try:
            return json.loads(err_body)
        except Exception:
            return {"status": "REJECTED", "code": exc.code, "error": err_body}


def _parse_relay_override(relays: str | list[str] | tuple[str, ...] | None) -> list[str] | None:
    if relays is None:
        return None
    if isinstance(relays, str):
        items = [r.strip() for r in relays.split(",") if r.strip()]
    else:
        items = [str(r).strip() for r in relays if str(r).strip()]
    out: list[str] = []
    for url in items:
        try:
            validate_relay_url(url)
        except ValueError as exc:
            raise ValueError(f"invalid relay URL {url!r}: {exc}") from exc
        if url not in out:
            out.append(url)
    return out


def _close_mesh_readonly(mesh: ServerlessOrgMesh) -> None:
    """Close SQLite handles without writing state (status must not mutate the db dir)."""
    for node in mesh.nodes.values():
        try:
            node.storage.close()
        except Exception:
            pass
    try:
        mesh.audit_storage.close()
    except Exception:
        pass


def _load_status_mesh(
    db_dir: str | Path | None,
    org: str,
    handle: str | None = None,
) -> tuple[ServerlessOrgMesh | None, PostboxNode | None, Path | None, str | None]:
    db_path = Path(db_dir).expanduser() if db_dir else None
    if db_path is None or not (db_path / "mesh_state.json").exists():
        return None, None, db_path, None
    try:
        mesh = ServerlessOrgMesh(org_domain=org, db_dir=db_path)
    except Exception as exc:
        return None, None, db_path, str(exc)
    nodes = list(mesh.nodes.values())
    node = None
    if handle is not None:
        node = mesh.nodes.get(f"{handle}@{mesh.org_domain}")
        if node is None:
            node = next((n for n in nodes if n.handle == handle), None)
    if node is None and nodes:
        node = nodes[0]
    return mesh, node, db_path, None


def build_status(
    db_dir: str | Path | None = "./.postboxd_data",
    org: str = "dirgha.mail",
    handle: str | None = None,
    relays: str | list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Build an honest local status snapshot: DIDs, relays, contacts, limits."""
    override_relays = _parse_relay_override(relays)
    mesh, node, db_path, error = _load_status_mesh(db_dir, org, handle)
    identities: list[dict[str, Any]] = []
    try:
        if mesh is not None:
            for n in mesh.nodes.values():
                identities.append(
                    {
                        "handle": n.handle,
                        "address": n.address,
                        "role": n.role,
                        "enclave_profile": n.hal.enclave_profile,
                        "did_key": n.hal.did_key,
                        "did_p256": n.hal.p256_did_key,
                        "nostr_pubkey_hex": n.hal.nostr_pub_hex,
                        "npub": encode_npub(n.hal.nostr_pub_hex),
                    }
                )
            selected_identity = next(
                (
                    ident
                    for ident in identities
                    if node is not None and ident["address"] == node.address
                ),
                identities[0] if identities else None,
            )
            effective_org = mesh.org_domain
        else:
            selected_identity = None
            effective_org = org
    finally:
        if mesh is not None:
            _close_mesh_readonly(mesh)

    contacts: list[dict[str, Any]] = []
    self_relays: tuple[str, ...] = ()
    if db_path is not None:
        ab_path = db_path / "address_book.sqlite3"
        if ab_path.exists():
            ab = AddressBook(ab_path)
            try:
                contacts = [c.to_dict() for c in ab.list_contacts()]
                self_relays = ab.get_self_relays()
            finally:
                ab.close()

    if override_relays is not None:
        configured_relays = override_relays
        relay_source = "cli-override"
    elif self_relays:
        configured_relays = list(self_relays)
        relay_source = "address-book"
    else:
        configured_relays = []
        relay_source = "unset"

    if error:
        state = "ERROR"
    elif identities:
        state = "OK"
    else:
        state = "NO_STATE"

    return {
        "status": state,
        "org": effective_org,
        "db_dir": str(db_path) if db_path is not None else None,
        "state_loaded": bool(identities),
        "state_error": error,
        "identity": selected_identity,
        "identities": identities,
        "identity_note": (
            None
            if selected_identity is not None
            else f"no persisted node state at {db_path}; run `postbox init --db-dir ...` or `postbox serve`"
        ),
        "nip05": {
            "configured": None,
            "status": "not configured (NIP-05 resolver available; status performs no network lookup)",
        },
        "did_web": {
            "configured": None,
            "status": "not configured (did:web resolver available; status performs no network lookup)",
        },
        "relays": {
            "source": relay_source,
            "configured": configured_relays,
            "read": configured_relays,
            "write": configured_relays,
            "bridge": "kind:10051 <-> NIP-65 (kind:10002) offline bridge available; not auto-published",
        },
        "contacts": {
            "count": len(contacts),
            "items": contacts,
        },
        "capabilities": {
            "nip05_resolver": True,
            "did_web_resolver": True,
            "nip19_bech32": True,
            "relay_list_bridge": True,
            "qr_onboarding_payload": True,
            "address_book_sqlite": True,
        },
        "honest_limits": [
            "NIP-05 and did:web resolve only when explicitly invoked; status never performs network I/O.",
            "did:web key extraction validates encoding/shape, not curve arithmetic or trust.",
            "Relay list bridge is offline; publishing kind:10051/kind:10002 events requires a relay client.",
            "QR onboarding payloads are unencrypted; share only over trusted channels.",
        ],
    }


def format_status_text(status: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append(f"Postboxd status: {status.get('status')}")
    lines.append(f"  Org            : {status.get('org')}")
    lines.append(f"  DB dir         : {status.get('db_dir')}")
    if status.get("state_error"):
        lines.append(f"  State error    : {status['state_error']}")
    identity = status.get("identity")
    if identity:
        lines.append(f"  Address        : {identity['address']}")
        lines.append(f"  did:key        : {identity['did_key']}")
        lines.append(f"  did:key (P256) : {identity['did_p256']}")
        lines.append(f"  npub (NIP-19)  : {identity['npub']}")
    else:
        lines.append(f"  Identity       : {status.get('identity_note')}")
    lines.append(f"  NIP-05         : {status['nip05']['status']}")
    lines.append(f"  did:web        : {status['did_web']['status']}")
    relays = status["relays"]
    relay_text = ", ".join(relays["configured"]) if relays["configured"] else "none configured"
    lines.append(f"  Relays ({relays['source']}): {relay_text}")
    lines.append(f"  Relay bridge   : {relays['bridge']}")
    contacts = status["contacts"]
    lines.append(f"  Contacts       : {contacts['count']}")
    for item in contacts["items"]:
        ident = item.get("pubkey") or item.get("did") or item.get("key")
        lines.append(
            f"    - {ident} | did={item.get('did') or '-'} | "
            f"relays={','.join(item.get('relays') or []) or '-'} | "
            f"labels={','.join(item.get('labels') or []) or '-'}"
        )
    lines.append("  Honest limits  :")
    for limit in status.get("honest_limits", []):
        lines.append(f"    - {limit}")
    return "\n".join(lines)


def build_onboarding_info(
    db_dir: str | Path | None = "./.postboxd_data",
    org: str = "dirgha.mail",
    handle: str | None = None,
    relays: str | list[str] | tuple[str, ...] | None = None,
    nip05: str | None = None,
    invite: str | None = None,
    label: str | None = None,
) -> dict[str, Any]:
    override_relays = _parse_relay_override(relays)
    mesh, node, db_path, error = _load_status_mesh(db_dir, org, handle)
    if error:
        raise ValueError(f"failed to load local state: {error}")
    if mesh is None or node is None:
        raise ValueError(
            f"no persisted local identity at {db_path}; run `postbox init --db-dir ...` or `postbox serve`"
        )
    try:
        self_relays: tuple[str, ...] = ()
        if db_path is not None and (db_path / "address_book.sqlite3").exists():
            ab = AddressBook(db_path / "address_book.sqlite3")
            try:
                self_relays = ab.get_self_relays()
            finally:
                ab.close()
        relay_list = override_relays if override_relays is not None else list(self_relays)
        payload = payload_from_node(
            node,
            relays=relay_list,
            nip05=nip05,
            invite=invite,
            label=label or node.handle,
        )
        uri = encode_onboarding_uri(payload)
        qr_svg = render_onboarding_qr(payload)
        # Verify our own output round-trips before returning it.
        reparsed = parse_onboarding_uri(uri)
        return {
            "status": "OK",
            "address": node.address,
            "uri": uri,
            "qr_svg": qr_svg,
            "payload": reparsed.to_dict(),
        }
    finally:
        _close_mesh_readonly(mesh)


def require_factory_ca(dev: bool) -> FactoryCA:
    """Resolve the factory CA or exit with a clear fail-closed error."""
    try:
        return FactoryCA.from_environment(dev=dev)
    except (DemoCAError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr, flush=True)
        raise SystemExit(2) from exc


def build_status_report(
    dev: bool = False,
    backends: Any = None,
    host: str | None = None,
) -> dict[str, Any]:
    """Capability report: factory-CA trust state + platform x backend matrix."""
    from postboxd.crypto_hal import FACTORY_CA_IS_DEMO, FACTORY_CA_PUB_HEX

    host_name = host or host_platform()
    demo_opt_in = bool(dev or os.environ.get("MIMP_DEV_DEMO_CA") == "1")
    rows = probe_matrix(backends=backends, host=host_name)
    return {
        "factory_ca": {
            "mode": "demo" if FACTORY_CA_IS_DEMO else "production",
            "is_demo": FACTORY_CA_IS_DEMO,
            "dev_opt_in": demo_opt_in,
            "usable": (not FACTORY_CA_IS_DEMO) or demo_opt_in,
            "public_key": FACTORY_CA_PUB_HEX,
            "note": (
                "built-in demo CA: attestations prove internal consistency only, never real hardware"
                if FACTORY_CA_IS_DEMO
                else "factory CA loaded from MIMP_FACTORY_CA_SECRET_HEX"
            ),
        },
        "host_platform": host_name,
        "enclave_backends": rows,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="postbox",
        description="Postboxd (MIMP v1.0) Zero-Middleman Device & Agent Email Daemon",
    )
    sub = parser.add_subparsers(dest="cmd")

    p_init = sub.add_parser("init", help="Provision a new hardware-bound device inbox")
    p_init.add_argument("--handle", default="node-01")
    p_init.add_argument("--org", default="local.mimp")
    p_init.add_argument("--enclave", default="TPM2.0")
    p_init.add_argument("--role", default="admin")
    p_init.add_argument("--db-dir", default=None, help="Persist the provisioned production node to this directory")
    p_init.add_argument(
        "--dev",
        action="store_true",
        help="Allow the built-in demo factory CA (local development only; never for attestations you trust)",
    )

    p_serve = sub.add_parser("serve", help="Run local SMTP, IMAP, JMAP/Webmail & Nostr Relay servers")
    p_serve.add_argument("--org", default="dirgha.mail")
    p_serve.add_argument("--db-dir", default=None, help="Directory for durable SQLite & team epoch state persistence")
    p_serve.add_argument("--demo", action="store_true", help="Seed the 7-device showcase org instead of clean production mode")
    p_serve.add_argument("--handle", default="local-node", help="Local device handle when initializing clean production mode")
    p_serve.add_argument("--enclave", default="TPM2.0", help="Hardware enclave profile for clean production mode")
    p_serve.add_argument("--relays", default="", help="Comma-separated ws://, wss://, or tcp:// Nostr relay URLs for background sync")
    p_serve.add_argument("--sync-interval", type=float, default=3.0, help="Background relay sync poll interval in seconds")
    p_serve.add_argument("--host", default="127.0.0.1", help="Bind host for all loopback servers (default 127.0.0.1; pass 0.0.0.0 only on trusted LANs)")
    p_serve.add_argument("--smtp-port", type=int, default=1025)
    p_serve.add_argument("--imap-port", type=int, default=1143)
    p_serve.add_argument("--http-port", type=int, default=8080)
    p_serve.add_argument("--relay-port", type=int, default=7777)
    p_serve.add_argument("--relay-db", default=None, help="Optional SQLite path for persistent relay events and deletion tombstones (default in-memory)")
    p_serve.add_argument(
        "--dev",
        action="store_true",
        help="Allow the built-in demo factory CA (local development only)",
    )

    p_join = sub.add_parser("join", help="Redeem a one-time invite URL or token from a headless machine")
    p_join.add_argument("invite", help="Invite URL (http://<host>:8080/join?t=inv_...) or token ID (inv_...)")
    p_join.add_argument("--server", default="http://127.0.0.1:8080", help="Server URL when passing a bare token ID")
    p_join.add_argument("--handle", default=None, help="Override device handle (e.g. nas-02, edge-gpu-01)")
    p_join.add_argument("--enclave", default=None, help="Override hardware enclave profile (e.g. TPM2.0)")
    p_join.add_argument(
        "--dev",
        action="store_true",
        help="Allow the built-in demo factory CA (local development only)",
    )

    p_status = sub.add_parser("status", help="Show local DIDs, npub, relays, contacts, factory-CA state and hardware-backend capability matrix")
    p_status.add_argument("--org", default="dirgha.mail")
    p_status.add_argument("--db-dir", default="./.postboxd_data")
    p_status.add_argument("--handle", default=None)
    p_status.add_argument("--relays", default="", help="Comma-separated relay URLs to display (does not persist)")
    p_status.add_argument("--dev", action="store_true", help="Report the demo CA as opted in")
    p_status.add_argument("--json", action="store_true", help="Print JSON (default is human-readable text)")
    p_status.add_argument("--format", choices=["json", "text"], default="text")

    p_service = sub.add_parser("service", help="Generate OS background service manifests (systemd, launchd, Windows Task)")
    p_service.add_argument("action", nargs="?", default="install", choices=["install", "status"])
    p_service.add_argument("--org", default="dirgha.mail")
    p_service.add_argument("--db-dir", default="./.postboxd_data")
    p_service.add_argument("--out-dir", default=None)

    p_transports = sub.add_parser(
        "transports", help="Show the transport capability matrix (availability + honesty labels)"
    )
    p_transports.add_argument("--json", action="store_true", help="Machine-readable output")
    p_transports.add_argument(
        "--blossom-url",
        default=os.environ.get("BLOSSOM_SERVER_URL", ""),
        help="Blossom server URL to probe (defaults to BLOSSOM_SERVER_URL)",
    )

    p_onboard = sub.add_parser("onboard", help="Emit a QR onboarding payload URI and SVG for the local identity")
    p_onboard.add_argument("--org", default="dirgha.mail")
    p_onboard.add_argument("--db-dir", default="./.postboxd_data")
    p_onboard.add_argument("--handle", default=None)
    p_onboard.add_argument("--relays", default="", help="Comma-separated relay hints for the payload")
    p_onboard.add_argument("--nip05", default=None, help="Optional NIP-05 identifier to include")
    p_onboard.add_argument("--invite", default=None, help="Optional invite token/URL to include")
    p_onboard.add_argument("--label", default=None, help="Optional label (defaults to device handle)")

    args = parser.parse_args()
    if args.cmd == "init":
        require_factory_ca(args.dev)
        info = init_production_node(
            handle=args.handle,
            org=args.org,
            enclave=args.enclave,
            role=args.role,
            db_dir=args.db_dir,
        )
        print(json.dumps(info, indent=2), flush=True)
    elif args.cmd == "status":
        report = build_status_report(dev=args.dev)
        try:
            identity = build_status(
                db_dir=args.db_dir,
                org=args.org,
                handle=args.handle,
                relays=args.relays or None,
            )
        except ValueError as exc:
            print(json.dumps({"status": "ERROR", "error": str(exc)}, indent=2), flush=True)
            sys.exit(1)
        merged = dict(identity)
        merged["factory_ca"] = report["factory_ca"]
        merged["host_platform"] = report["host_platform"]
        merged["enclave_backends"] = report["enclave_backends"]
        if args.json or args.format == "json":
            print(json.dumps(merged, indent=2, sort_keys=True), flush=True)
        else:
            ca = report["factory_ca"]
            print(
                f"factory CA: {ca['mode']} (dev opt-in: {ca['dev_opt_in']}, usable: {ca['usable']}) - {ca['note']}",
                flush=True,
            )
            print(f"host: {report['host_platform']}", flush=True)
            print(format_matrix_text(report["enclave_backends"]), flush=True)
            print(format_status_text(identity), flush=True)
    elif args.cmd == "service":
        res = generate_service_manifests(
            org=args.org,
            db_dir=args.db_dir,
            out_dir=args.out_dir,
        )
        print(json.dumps(res, indent=2), flush=True)
    elif args.cmd == "transports":
        from postboxd.transport_registry import build_transport_registry

        registry = build_transport_registry(blossom_url=args.blossom_url or None)
        if args.json:
            print(json.dumps(registry.to_dict(), indent=2), flush=True)
        else:
            for line in registry.render_lines():
                print(line, flush=True)
    elif args.cmd == "join":
        require_factory_ca(args.dev)
        res = run_cli_join(
            invite_url_or_token=args.invite,
            server_url=args.server,
            handle=args.handle,
            enclave=args.enclave,
        )
        print(json.dumps(res, indent=2), flush=True)
        if res.get("status") != "ONBOARDED":
            sys.exit(1)
    elif args.cmd == "onboard":
        try:
            info = build_onboarding_info(
                db_dir=args.db_dir,
                org=args.org,
                handle=args.handle,
                relays=args.relays or None,
                nip05=args.nip05,
                invite=args.invite,
                label=args.label,
            )
        except ValueError as exc:
            print(json.dumps({"status": "ERROR", "error": str(exc)}, indent=2), flush=True)
            sys.exit(1)
        print(json.dumps(info, indent=2), flush=True)
    elif args.cmd == "serve":
        require_factory_ca(args.dev)
        if args.db_dir and not os.environ.get("MIMP_STATE_KEY"):
            print(
                "NOTE: node private keys are stored unencrypted in the db dir. "
                "Set MIMP_STATE_KEY to encrypt secrets at rest.",
                flush=True,
            )
        if args.demo or (args.db_dir and Path(args.db_dir, "mesh_state.json").exists()):
            mesh = build_default_seeded_mesh(args.org, db_dir=args.db_dir)
        else:
            mesh = build_production_mesh(
                org=args.org,
                db_dir=args.db_dir,
                default_handle=args.handle,
                default_enclave=args.enclave,
            )
        if args.host not in ("127.0.0.1", "localhost", "::1"):
            print(f"WARNING: binding all servers to {args.host} (non-loopback). The webmail/API has no auth beyond loopback assumptions — only do this on a trusted network.", flush=True)
        smtp_Host, smtp_p = LoopbackSMTPServer(mesh, args.host, args.smtp_port).start()
        imap_Host, imap_p = LoopbackIMAPServer(mesh, args.host, args.imap_port).start()
        http_Host, http_p = LoopbackJMAPServer(mesh, args.host, args.http_port).start()
        rel_Host, rel_p = LocalNostrRelayServer(
            args.host,
            args.relay_port,
            db_path=args.relay_db or None,
            admin_token=os.environ.get("MIMP_RELAY_ADMIN_TOKEN") or None,
        ).start()

        relay_list = [r.strip() for r in args.relays.split(",") if r.strip()]
        if not relay_list:
            relay_list = [f"ws://{rel_Host}:{rel_p}"]
        mesh.relay_daemon = RelaySyncDaemon(
            mesh=mesh,
            relay_urls=relay_list,
            interval_sec=args.sync_interval,
        ).start()

        print(
            f"Postboxd (MIMP v1.0) running for @{args.org} "
            f"({len(mesh.nodes)} devices, {len(mesh.teams)} team queues, db_dir={args.db_dir or ':memory:'}):",
            flush=True,
        )
        print(f"  - Webmail & JMAP UI   : http://{http_Host}:{http_p}/", flush=True)
        print(f"  - SMTP Loopback       : {smtp_Host}:{smtp_p}", flush=True)
        print(f"  - IMAP4rev1 Loopback  : {imap_Host}:{imap_p}", flush=True)
        print(f"  - Local Nostr Relay   : ws://{rel_Host}:{rel_p} (TCP & RFC 6455 WebSocket)", flush=True)
        print(f"  - Relay Sync Daemon   : active ({', '.join(relay_list)}, interval={args.sync_interval}s)", flush=True)
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            mesh.close()
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
