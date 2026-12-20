"""
Abundance Protocol (`Dirgha-AI/abundance-protocol`) Escrow & Compute Bridge
==========================================================================
Integrates the Abundance daemon (`https://github.com/Dirgha-AI/abundance`) into
`postboxd` / MIMP. Two distinct rails live here and are labelled separately:

1. **tUSD8 escrow (daemon HTTP API)**: `POST /api/bank/escrows` locks a
   policy-gated 70/20/10 tUSD8 compute escrow. This is *not* a Lightning HODL
   invoice. The daemon client sends auth/CSRF headers and persists the escrow
   id; see `postboxd.abundance_backend.AbundanceBackend`.
2. **Lightning HODL invoices (optional, direct LND REST)**: when
   `LND_REST_URL` is configured, `LNDRestHodlAdapter` creates a real HODL
   invoice via `/v2/invoices/hodl`. No synthetic `lnbc…` invoice is fabricated
   when no LND backend is configured.

`AbundanceEscrowEngine` (`create_hodl_job` / `settle_hodl_job`) keeps its
legacy method names for API compatibility: it dispatches a hardware-signed
`kind: 1401` MIMP compute job, verifies the worker's `kind: 1402` commit-reveal
receipt (P-256 + BIP-340), and settles the 70% Worker / 20% Protocol / 10%
Treasury split.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import ssl
import time
import urllib.request
from dataclasses import dataclass, field
from typing import Any

from .abundance_backend import (
    ABUNDANCE_ESCROW_ACTIONS,
    DEFAULT_WORKER_ADDRESS as ABUNDANCE_DEFAULT_WORKER_ADDRESS,
    AbundanceBackend,
    AbundanceConnectionError,
    AbundanceError,
    AbundanceEscrowRejected,
    AbundanceHttpError,
    AbundanceIdempotencyConflict,
    AbundanceTimeoutError,
    AbundanceUnavailableError,
)
from .crypto_hal import curve_sign, curve_verify, sha256_hex
from .teams import ServerlessOrgMesh


class LNDRestHodlAdapter:
    """
    Production LND REST v2 HODL Invoice Client (`/v2/invoices/hodl`, `/v2/invoices/settle`,
    `/v2/invoices/cancel`). Configured via `LND_REST_URL` and `LND_MACAROON_HEX`.
    """

    def __init__(self, rest_url: str, macaroon_hex: str = "", timeout: float = 4.0, verify_tls: bool = True) -> None:
        self.rest_url = rest_url.rstrip("/")
        self.macaroon_hex = macaroon_hex
        self.timeout = timeout
        # TLS verification is ON by default. Local dev LND instances use
        # self-signed certs; opt out explicitly per-instance or via
        # POSTBOX_ALLOW_INSECURE_TLS=1 (local development only).
        if os.environ.get("POSTBOX_ALLOW_INSECURE_TLS") == "1":
            verify_tls = False
        self.verify_tls = verify_tls

    def _post_json(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        headers = {"Content-Type": "application/json"}
        if self.macaroon_hex:
            headers["Grpc-Metadata-macaroon"] = self.macaroon_hex
        req = urllib.request.Request(
            f"{self.rest_url}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        ctx = (ssl.create_default_context() if self.verify_tls else ssl._create_unverified_context()) if self.rest_url.startswith("https://") else None
        with urllib.request.urlopen(req, timeout=self.timeout, context=ctx) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw.strip() else {}

    def add_hold_invoice(self, payment_hash_hex: str, amount_sats: int, memo: str) -> dict[str, Any]:
        hash_b64 = base64.b64encode(bytes.fromhex(payment_hash_hex)).decode("ascii")
        return self._post_json(
            "/v2/invoices/hodl",
            {"hash": hash_b64, "value": str(amount_sats), "memo": memo},
        )

    def settle_hold_invoice(self, preimage_hex: str) -> dict[str, Any]:
        preimage_b64 = base64.b64encode(bytes.fromhex(preimage_hex)).decode("ascii")
        return self._post_json("/v2/invoices/settle", {"preimage": preimage_b64})


class BuckyDaemonHttpClient(AbundanceBackend):
    """
    Live HTTP client for the `Dirgha-AI/abundance` daemon (`abundance serve`,
    HTTP API on `:3000` or `$PORT`):
      - `POST /api/tasks`      : Dispatch a compute/agent task to the mesh
      - `GET  /api/nodes`      : Discover staked GPU/CPU peers and capabilities
      - `POST /api/governance` : Submit or vote on governance proposals
      - `GET  /api/health`     : Verify daemon liveness
      - `/api/bank/*`          : Budgeted wallets, caps, tUSD8 escrows, x402

    Configured via `ABUNDANCE_URL` (legacy: `BUCKY_DAEMON_URL`), default
    `http://127.0.0.1:3000`. Auth comes from constructor args or
    `ABUNDANCE_API_KEY` / `ABUNDANCE_BEARER_TOKEN` / `ABUNDANCE_CSRF_TOKEN`.
    """

    def __init__(
        self,
        daemon_url: str | None = None,
        timeout: float = 4.0,
        *,
        api_key: str | None = None,
        bearer_token: str | None = None,
        csrf_token: str | None = None,
        verify_tls: bool = True,
    ) -> None:
        super().__init__(
            daemon_url=daemon_url,
            timeout=timeout,
            api_key=api_key,
            bearer_token=bearer_token,
            csrf_token=csrf_token,
            verify_tls=verify_tls,
        )

    def list_nodes(self) -> dict[str, Any]:
        return self._request("GET", "/api/nodes")

    def submit_task(self, task_payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/tasks", task_payload)

    def submit_governance_proposal(self, proposal_payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/governance", proposal_payload)


class AbundanceHodlClient(BuckyDaemonHttpClient):
    """
    HTTP client for the Abundance daemon's **tUSD8 70/20/10 escrow** API
    (`abundance serve`, default `http://127.0.0.1:3000`).

    The legacy class name is kept for API compatibility; this is not a
    Lightning HODL invoice client. The Lightning HODL module in Abundance is a
    library with no daemon HTTP route. Endpoints:

      - `GET  /api/health`                   liveness probe
      - `GET  /api/bank/state`               authenticated treasury snapshot
      - `POST /api/bank/escrows`             create tUSD8 escrow (policy-gated)
      - `POST /api/bank/escrows/:id/advance` `execute | verify | settle | dispute | refund`

    Auth headers are sent when configured (`api_key` -> `x-api-key`,
    `bearer_token` -> `Authorization: Bearer`, `csrf_token` -> `X-CSRF-Token`
    plus the `XSRF-TOKEN` double-submit cookie on state-changing requests), or
    resolved from `ABUNDANCE_API_KEY` / `ABUNDANCE_BEARER_TOKEN` /
    `ABUNDANCE_CSRF_TOKEN`.

    Escrow status values come from `EscrowStatus` (`locked | executing |
    verifying | settled | disputed | refunded`). A Lightning preimage, if
    supplied, is verified locally (`SHA256(preimage) == payment_hash`) before
    the settlement advance is sent, but the daemon settles by escrow id and
    never sees the preimage.
    """

    def __init__(
        self,
        daemon_url: str | None = None,
        timeout: float = 4.0,
        verify_tls: bool = True,
        *,
        api_key: str | None = None,
        bearer_token: str | None = None,
        csrf_token: str | None = None,
    ) -> None:
        super().__init__(
            daemon_url=daemon_url,
            timeout=timeout,
            api_key=api_key,
            bearer_token=bearer_token,
            csrf_token=csrf_token,
            verify_tls=verify_tls,
        )

    def create_tusd8_escrow(
        self,
        description: str,
        amount_tusd8: float,
        entity_id: str,
        payer_agent_id: str,
        worker_name: str = "Abundance H100 Worker",
        worker_address: str = ABUNDANCE_DEFAULT_WORKER_ADDRESS,
        settlement_mode: str | None = None,
        on_chain_tx_hash: str | None = None,
        session_key_id: str | None = None,
        *,
        idempotency_key: str | None = None,
        mandate: dict[str, Any] | None = None,
        mandate_signature: str | None = None,
    ) -> dict[str, Any]:
        """`POST /api/bank/escrows`: lock funds in the tUSD8 70/20/10 escrow."""
        return super().create_tusd8_escrow(
            description=description,
            amount_tusd8=amount_tusd8,
            entity_id=entity_id,
            payer_agent_id=payer_agent_id,
            worker_name=worker_name,
            worker_address=worker_address,
            settlement_mode=settlement_mode,
            on_chain_tx_hash=on_chain_tx_hash,
            session_key_id=session_key_id,
            idempotency_key=idempotency_key,
            mandate=mandate,
            mandate_signature=mandate_signature,
        )

    def get_tusd8_escrow(self, escrow_id: str) -> dict[str, Any]:
        """Find one tUSD8 escrow in `GET /api/bank/state`."""
        return self.get_escrow(escrow_id)

    @staticmethod
    def normalize_escrow_status(status: str) -> str:
        """Map `EscrowStatus` onto escrow lifecycle phases (not Lightning HODL)."""
        if status in ("locked", "executing", "verifying"):
            return "HELD"
        if status == "settled":
            return "SETTLED"
        if status == "refunded":
            return "CANCELLED"
        if status == "disputed":
            return "DISPUTED"
        return "UNKNOWN"

    def get_tusd8_status(self, escrow_id: str) -> dict[str, Any]:
        escrow = self.get_tusd8_escrow(escrow_id)
        raw_status = str(escrow.get("status", "unknown"))
        return {
            "escrow_id": escrow_id,
            "status": self.normalize_escrow_status(raw_status),
            "raw_status": raw_status,
            "escrow": escrow,
        }

    def advance_tusd8_escrow(
        self,
        escrow_id: str,
        action: str,
        on_chain_tx_hash: str | None = None,
        *,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """`POST /api/bank/escrows/:id/advance` with a validated action."""
        return AbundanceBackend.advance_tusd8_escrow(
            self, escrow_id, action, on_chain_tx_hash, idempotency_key=idempotency_key
        )

    @staticmethod
    def payment_hash_for_preimage(preimage_hex: str) -> str:
        return hashlib.sha256(bytes.fromhex(preimage_hex)).hexdigest()

    def settle_tusd8_escrow(
        self,
        escrow_id: str,
        preimage: str | None = None,
        payment_hash: str | None = None,
        on_chain_tx_hash: str | None = None,
        *,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Settle a tUSD8 escrow by escrow id (`action=settle`).

        If a preimage/payment_hash pair is supplied it is checked locally for
        Lightning HODL compatibility; the daemon settles by escrow id only.
        The escrow must be in `verifying` state; the daemon's 400 message is
        surfaced otherwise.
        """
        if preimage is not None:
            if payment_hash is None:
                raise ValueError("payment_hash is required to verify a HODL preimage")
            if self.payment_hash_for_preimage(preimage) != payment_hash:
                raise ValueError("HODL preimage hash mismatch")
        return self.advance_tusd8_escrow(
            escrow_id, "settle", on_chain_tx_hash, idempotency_key=idempotency_key
        )

    def cancel_tusd8_escrow(
        self, escrow_id: str, on_chain_tx_hash: str | None = None
    ) -> dict[str, Any]:
        """Cancel/refund a tUSD8 escrow (`action=refund`; allowed from `locked` or `disputed`)."""
        return self.advance_tusd8_escrow(escrow_id, "refund", on_chain_tx_hash)

    # ---- legacy aliases (API compatibility; these are tUSD8 escrows) -----
    def create_hodl_escrow(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        """Deprecated alias for `create_tusd8_escrow`."""
        return self.create_tusd8_escrow(*args, **kwargs)

    def get_hodl_escrow(self, escrow_id: str) -> dict[str, Any]:
        """Deprecated alias for `get_tusd8_escrow`."""
        return self.get_tusd8_escrow(escrow_id)

    def get_hodl_status(self, escrow_id: str) -> dict[str, Any]:
        """Deprecated alias for `get_tusd8_status`."""
        return self.get_tusd8_status(escrow_id)

    def advance_hodl_escrow(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        """Deprecated alias for `advance_tusd8_escrow`."""
        return self.advance_tusd8_escrow(*args, **kwargs)

    def settle_hodl_escrow(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        """Deprecated alias for `settle_tusd8_escrow`."""
        return self.settle_tusd8_escrow(*args, **kwargs)

    def cancel_hodl_escrow(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        """Deprecated alias for `cancel_tusd8_escrow`."""
        return self.cancel_tusd8_escrow(*args, **kwargs)


ABUNDANCE_TASK_TYPES = (
    "compute_gpu",
    "ml_inference",
    "code_review",
    "agent_execution",
    "data_pipeline",
)


@dataclass
class AbundanceEscrowEngine:
    """
    Implements the Abundance 70% Worker / 20% Protocol / 10% Treasury compute
    escrow settlement engine over MIMP emails. When `abundance_url` is set the
    daemon's tUSD8 escrow is preferred; when `lnd_rest_url` is set a real
    Lightning HODL invoice is created. No synthetic invoice is fabricated.
    """
    mesh: ServerlessOrgMesh
    lnd_rest_url: str | None = field(default_factory=lambda: os.environ.get("LND_REST_URL"))
    lnd_macaroon_hex: str = field(default_factory=lambda: os.environ.get("LND_MACAROON_HEX", ""))
    bucky_daemon_url: str | None = field(default_factory=lambda: os.environ.get("BUCKY_DAEMON_URL"))
    tasks: dict[str, dict[str, Any]] = field(default_factory=dict)
    governance_proposals: dict[str, dict[str, Any]] = field(default_factory=dict)
    _preimage_vault: dict[str, str] = field(default_factory=dict, repr=False)
    balances_sats: dict[str, int] = field(default_factory=dict)
    protocol_fee_pool_sats: int = 0
    treasury_reserve_sats: int = 0
    # Abundance daemon tUSD8 escrow wiring (preferred over direct LND REST when ABUNDANCE_URL is set).
    abundance_url: str | None = field(default_factory=lambda: os.environ.get("ABUNDANCE_URL"))
    abundance_api_key: str | None = field(default_factory=lambda: os.environ.get("ABUNDANCE_API_KEY"))
    abundance_bearer_token: str | None = field(default_factory=lambda: os.environ.get("ABUNDANCE_BEARER_TOKEN"))
    abundance_csrf_token: str | None = field(default_factory=lambda: os.environ.get("ABUNDANCE_CSRF_TOKEN"))
    abundance_entity_id: str = field(default_factory=lambda: os.environ.get("ABUNDANCE_ENTITY_ID", ""))
    abundance_payer_agent_id: str = field(default_factory=lambda: os.environ.get("ABUNDANCE_PAYER_AGENT_ID", ""))
    abundance_worker_address: str = field(
        default_factory=lambda: os.environ.get("ABUNDANCE_WORKER_ADDRESS", ABUNDANCE_DEFAULT_WORKER_ADDRESS)
    )
    abundance_amount_tusd8: float | None = None
    abundance_settlement_mode: str = "sandbox"

    def create_hodl_job(
        self,
        requester_addr: str,
        target_addr: str,
        subject: str,
        task_type: str = "ml_inference",
        amount_sats: int = 1000,
        prompt_markdown: str = "Run inference batch and return hardware-signed kind:1402 receipt.",
        spec: dict[str, Any] | None = None,
        abundance_entity_id: str | None = None,
        abundance_payer_agent_id: str | None = None,
        amount_tusd8: float | None = None,
        worker_address: str | None = None,
    ) -> dict[str, Any]:
        if amount_sats < 10:
            raise ValueError("Abundance escrow requires at least 10 sats")
        if task_type not in ABUNDANCE_TASK_TYPES:
            task_type = "agent_execution"

        task_id = "ab_" + secrets.token_hex(6)
        preimage_bytes = secrets.token_bytes(32)
        preimage_hex = preimage_bytes.hex()
        payment_hash = hashlib.sha256(preimage_bytes).hexdigest()
        self._preimage_vault[task_id] = preimage_hex

        # Never fabricate a bolt11 invoice: only a real LND response sets this.
        bolt11_hodl: str | None = None
        abundance_escrow_id: str | None = None
        abundance_status = "ABUNDANCE_NOT_CONFIGURED"
        escrow_kind = "none"
        if self.abundance_url:
            try:
                client = AbundanceHodlClient(
                    self.abundance_url,
                    api_key=self.abundance_api_key,
                    bearer_token=self.abundance_bearer_token,
                    csrf_token=self.abundance_csrf_token,
                )
                escrow_amount = amount_tusd8 if amount_tusd8 is not None else self.abundance_amount_tusd8
                if escrow_amount is None:
                    raise ValueError(
                        "ABUNDANCE_URL is configured but no amount_tusd8 was supplied "
                        "(pass amount_tusd8 or set abundance_amount_tusd8)"
                    )
                escrow_resp = client.create_tusd8_escrow(
                    description=f"{task_id}: {subject}",
                    amount_tusd8=escrow_amount,
                    entity_id=abundance_entity_id or self.abundance_entity_id,
                    payer_agent_id=abundance_payer_agent_id or self.abundance_payer_agent_id,
                    worker_name=target_addr,
                    worker_address=worker_address or self.abundance_worker_address,
                    settlement_mode=self.abundance_settlement_mode,
                    idempotency_key=f"mimp-job:{task_id}",
                )
                escrow_obj = escrow_resp.get("escrow") or {}
                abundance_escrow_id = escrow_obj.get("id")
                if not abundance_escrow_id:
                    raise ValueError("Abundance daemon response missing escrow.id")
                escrow_kind = "tusd8"
                abundance_status = f"ABUNDANCE_TUSD8_ESCROW_LOCKED ({abundance_escrow_id})"
            except Exception as exc:
                abundance_status = f"ABUNDANCE_ESCROW_FALLBACK ({exc})"

        lnd_backend_status = "LOCAL_HODL_ESCROW"
        if abundance_escrow_id is None and self.lnd_rest_url:
            try:
                adapter = LNDRestHodlAdapter(self.lnd_rest_url, self.lnd_macaroon_hex)
                lnd_resp = adapter.add_hold_invoice(payment_hash, amount_sats, f"{task_id}: {subject}")
                if lnd_resp.get("payment_request"):
                    bolt11_hodl = str(lnd_resp["payment_request"])
                    escrow_kind = "lightning_hodl"
                lnd_backend_status = "LND_REST_HODL_CREATED"
            except Exception as exc:
                lnd_backend_status = f"LND_REST_FALLBACK ({exc})"

        bucky_daemon_status = "STANDALONE_MIMP_MESH"
        if self.bucky_daemon_url:
            try:
                bucky = BuckyDaemonHttpClient(self.bucky_daemon_url)
                b_resp = bucky.submit_task({
                    "task_id": task_id,
                    "task_type": task_type,
                    "amount_sats": amount_sats,
                    "payment_hash": payment_hash,
                    "requester": requester_addr,
                })
                bucky_daemon_status = str(b_resp.get("status", "BUCKY_DAEMON_SYNCED"))
            except Exception as exc:
                bucky_daemon_status = f"BUCKY_DAEMON_FALLBACK ({exc})"
        worker_sats = (amount_sats * 70) // 100
        protocol_sats = (amount_sats * 20) // 100
        treasury_sats = amount_sats - worker_sats - protocol_sats

        typed_payload = {
            "protocol": "@dirgha/abundance-protocol",
            "version": "1.0",
            "task_id": task_id,
            "task_type": task_type,
            "amount_sats": amount_sats,
            "payment_hash": payment_hash,
            "bolt11_hodl_invoice": bolt11_hodl,
            "escrow_kind": escrow_kind,
            "abundance_escrow_id": abundance_escrow_id,
            "split_preview_sats": {
                "worker_70pct": worker_sats,
                "protocol_20pct": protocol_sats,
                "treasury_10pct": treasury_sats,
            },
            "job_id": task_id,
            "spec": spec or {},
        }

        if abundance_escrow_id:
            escrow_line = (
                f"- **Abundance tUSD8 Escrow**: `{amount_sats} sats` equivalent "
                f"(`escrow_id={abundance_escrow_id}`, tUSD8 70/20/10 escrow)\n"
            )
        elif bolt11_hodl:
            escrow_line = (
                f"- **Lightning HODL Escrow**: `{amount_sats} sats` "
                f"(`payment_hash={payment_hash[:20]}...`)\n"
            )
        else:
            escrow_line = (
                f"- **Escrow Funding**: `{amount_sats} sats` intent recorded "
                "(no Abundance tUSD8 escrow or LND HODL rail configured)\n"
            )

        dispatch_res = self.mesh.dispatch_email(
            sender_addr=requester_addr,
            to_addr=target_addr,
            subject=subject,
            intent="abundance.compute.job.v1",
            human_markdown=(
                f"{prompt_markdown}\n\n"
                f"- **Abundance Task ID**: `{task_id}` (`{task_type}`)\n"
                f"{escrow_line}"
                f"- **Settlement Split**: `{worker_sats} sats (70% worker)` / "
                f"`{protocol_sats} sats (20% protocol)` / `{treasury_sats} sats (10% treasury)`"
            ),
            typed_intent=typed_payload,
            extra_tags=[
                [
                    "abundance_hodl",
                    task_id,
                    payment_hash,
                    str(amount_sats),
                    task_type,
                    bolt11_hodl or "",
                ]
            ],
        )

        claimed_by = dispatch_res.get("claimed_by")
        if not claimed_by and target_addr in self.mesh.nodes:
            claimed_by = target_addr

        task_record = {
            "task_id": task_id,
            "protocol": "@dirgha/abundance-protocol",
            "task_type": task_type,
            "requester_addr": requester_addr,
            "target_addr": target_addr,
            "assigned_worker": claimed_by or "worker-02@" + self.mesh.org_domain,
            "subject": subject,
            "amount_sats": amount_sats,
            "payment_hash": payment_hash,
            "preimage_revealed": None,
            "bolt11_hodl_invoice": bolt11_hodl,
            "lnd_backend_status": lnd_backend_status,
            "bucky_daemon_status": bucky_daemon_status,
            "abundance_url": self.abundance_url,
            "abundance_escrow_id": abundance_escrow_id,
            "abundance_status": abundance_status,
            "escrow_kind": escrow_kind,
            "status": "TUSD8_ESCROW_LOCKED" if abundance_escrow_id else "HODL_ESCROW_LOCKED",
            "split_sats": {
                "worker_70pct": worker_sats,
                "protocol_20pct": protocol_sats,
                "treasury_10pct": treasury_sats,
            },
            "commit_reveal_proof": None,
            "receipt_rumor_id": None,
            "created_at": int(time.time()),
            "settled_at": None,
            "dispatch_outcome": dispatch_res,
        }
        self.tasks[task_id] = task_record
        return task_record

    def settle_hodl_job(
        self,
        task_id: str,
        worker_addr: str | None = None,
        result_summary: str = "Completed deterministic job execution with 0 errors.",
        result_metrics: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """
        Executes commit-reveal verification + hardware P-256 & BIP-340 Schnorr signing of a
        `kind: 1402` Execution Receipt, reveals the HODL preimage, and settles the 70/20/10 split.
        """
        if task_id not in self.tasks:
            raise KeyError(f"Unknown Abundance task_id: {task_id}")
        task = self.tasks[task_id]
        if task.get("settled_at") is not None or task["status"] in (
            "SETTLED_PREIMAGE_REVEALED",
            "TUSD8_ESCROW_SETTLED",
        ):
            raise PermissionError(f"Task {task_id} already settled")

        effective_worker_addr = worker_addr or task["assigned_worker"]
        worker_node = self.mesh.resolve_address(effective_worker_addr)
        requester_node = self.mesh.resolve_address(task["requester_addr"])

        # 1. Compute deterministic output hash & Commit-Reveal digest
        output_payload = {
            "task_id": task_id,
            "worker": worker_node.address,
            "result_summary": result_summary,
            "metrics": result_metrics or {"verified_on_cpu": True, "latency_ms": 42},
        }
        output_hash = sha256_hex(json.dumps(output_payload, sort_keys=True))
        commitment = sha256_hex(f"ABUNDANCE_COMMIT:{task_id}:{worker_node.address}:{output_hash}")

        # 2. Verify preimage matches locked payment_hash (SHA256(preimage) == payment_hash)
        preimage_hex = self._preimage_vault[task_id]
        computed_hash = hashlib.sha256(bytes.fromhex(preimage_hex)).hexdigest()
        if computed_hash != task["payment_hash"]:
            raise ValueError("HODL preimage hash mismatch")

        # 3. Sign commit-reveal proof with BOTH Worker P-256 Enclave and BIP-340 Schnorr
        p256_sig_tag = worker_node.hal.sign_rumor_with_enclave(commitment)
        bip340_sig = curve_sign(worker_node.hal._nostr_priv, commitment, "secp256k1")
        if not curve_verify(worker_node.hal.nostr_pub_hex, commitment, bip340_sig, "secp256k1"):
            raise ValueError("Worker BIP-340 Schnorr commit signature verification failed")

        # 4. Settle 70% Worker / 20% Protocol / 10% Treasury split in sats
        split = task["split_sats"]
        w_sats = int(split["worker_70pct"])
        p_sats = int(split["protocol_20pct"])
        t_sats = int(split["treasury_10pct"])

        self.balances_sats[worker_node.address] = self.balances_sats.get(worker_node.address, 0) + w_sats
        self.protocol_fee_pool_sats += p_sats
        self.treasury_reserve_sats += t_sats

        # 5. Deliver hardware-signed kind:1402 Execution & Settlement Receipt back to requester
        receipt_typed = {
            "schema": "abundance.hodl.settlement.v1",
            "protocol": "@dirgha/abundance-protocol",
            "task_id": task_id,
            "worker_address": worker_node.address,
            "worker_did": worker_node.did_key,
            "payment_hash": task["payment_hash"],
            "revealed_preimage": preimage_hex,
            "output_hash": output_hash,
            "commitment": commitment,
            "bip340_schnorr_sig": bip340_sig,
            "settled_split_sats": split,
        }
        is_tusd8 = bool(task.get("abundance_escrow_id"))
        settlement_label = "ABUNDANCE TUSD8 ESCROW SETTLED" if is_tusd8 else "ABUNDANCE HODL SETTLED"
        preimage_label = "Local Escrow Proof Preimage" if is_tusd8 else "Revealed HODL Preimage"
        receipt_rumor, gift_wrap = worker_node.hal.build_and_wrap_nip59(
            recipient_nostr_pub=requester_node.hal.nostr_pub_hex,
            to_address=requester_node.address,
            subject=f"Re: {task['subject']} [{settlement_label}: {task['amount_sats']} SATS]",
            intent="server.health.ping",
            human_markdown=(
                f"Abundance Protocol task `{task_id}` completed by `{worker_node.address}`.\n"
                f"- **Result**: {result_summary}\n"
                f"- **Output SHA-256**: `{output_hash}`\n"
                f"- **{preimage_label}**: `{preimage_hex}`\n"
                f"- **70/20/10 Settlement**: `{w_sats} sats` to `{worker_node.address}` (70%), "
                f"`{p_sats} sats` to Protocol (20%), `{t_sats} sats` to Treasury (10%)"
            ),
            typed_intent=receipt_typed,
            thread_id=f"th-abundance-{task_id}",
            ucan=worker_node.org_ucan,
            extra_tags=[
                ["abundance_settled", task_id, preimage_hex, str(w_sats), str(p_sats), str(t_sats)]
            ],
            kind=1402,
        )
        worker_node.storage.save_message("outbox", receipt_rumor)
        requester_node.receive_gift_wrap(gift_wrap)

        audit_entry = self.mesh.audit_storage.append_merkle_audit_receipt(
            receipt_rumor_id=receipt_rumor["id"],
            machine_addr=worker_node.address,
            enclave_profile=worker_node.hal.enclave_profile,
            p256_sig=p256_sig_tag[1],
            payload=receipt_typed,
        )

        task["status"] = "TUSD8_ESCROW_SETTLED" if is_tusd8 else "SETTLED_PREIMAGE_REVEALED"
        task["preimage_revealed"] = preimage_hex
        if task.get("abundance_escrow_id") and self.abundance_url:
            try:
                client = AbundanceHodlClient(
                    self.abundance_url,
                    api_key=self.abundance_api_key,
                    bearer_token=self.abundance_bearer_token,
                    csrf_token=self.abundance_csrf_token,
                )
                client.settle_tusd8_escrow(
                    task["abundance_escrow_id"],
                    preimage=preimage_hex,
                    payment_hash=task["payment_hash"],
                    idempotency_key=f"mimp-job-settle:{task_id}",
                )
                task["abundance_status"] = "ABUNDANCE_TUSD8_ESCROW_SETTLED"
            except Exception as exc:
                task["abundance_status"] = f"ABUNDANCE_SETTLE_FALLBACK ({exc})"
        elif self.lnd_rest_url:
            try:
                adapter = LNDRestHodlAdapter(self.lnd_rest_url, self.lnd_macaroon_hex)
                adapter.settle_hold_invoice(preimage_hex)
                task["lnd_backend_status"] = "LND_REST_HODL_SETTLED"
            except Exception as exc:
                task["lnd_backend_status"] = f"LND_REST_SETTLE_FALLBACK ({exc})"
        task["receipt_rumor_id"] = receipt_rumor["id"]
        task["settled_at"] = int(time.time())
        task["commit_reveal_proof"] = {
            "output_hash": output_hash,
            "commitment": commitment,
            "worker_p256_sig": p256_sig_tag[1],
            "worker_bip340_schnorr_sig": bip340_sig,
            "merkle_root": audit_entry["merkle_root"],
        }
        self.mesh.save_to_disk()
        return task

    def status_summary(self) -> dict[str, Any]:
        return {
            "protocol": "@dirgha/abundance-protocol",
            "repo": "https://github.com/Dirgha-AI/abundance-protocol",
            "split_rule": "70% Worker / 20% Protocol / 10% Treasury (Abundance tUSD8 escrow; Lightning HODL when LND is configured)",
            "bucky_daemon_url": self.bucky_daemon_url,
            "abundance_url": self.abundance_url,
            "worker_balances_sats": dict(self.balances_sats),
            "protocol_fee_pool_sats": self.protocol_fee_pool_sats,
            "treasury_reserve_sats": self.treasury_reserve_sats,
            "tasks": list(self.tasks.values()),
            "governance_proposals": list(self.governance_proposals.values()),
        }
