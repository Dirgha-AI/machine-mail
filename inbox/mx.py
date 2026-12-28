"""Unauthenticated SMTP MX listener for inbound internet mail (stdlib only).

An MX listener is the public face of the domain: a stranger's mail server opens
a TCP connection, says ``EHLO``, hands over a message for one of our addresses
and never authenticates. That is deliberately *not* :class:`inbox.mailgw.SMTPGateway`,
which is the authenticated **submission** gateway (app passwords, STARTTLS,
one authenticated mailbox identity, outbound relay). Here:

* no authentication is offered or accepted (``AUTH`` is not advertised and is
  answered ``502``), so a compromised app password cannot widen the attack
  surface of port 25;
* only the local domain is a valid recipient (:data:`MXConfig.domain`, checked
  case-insensitively on the addr-spec); anything else is refused ``550`` — this
  listener never relays, so it cannot be abused as an open relay;
* no STARTTLS in this build (documented caveat: the transport is cleartext, and
  TLS is expected to be terminated in front of the listener, e.g. by a proxy);
* every accepted message still passes the same SPF/DKIM/DMARC policy as the
  submission gateway (:func:`inbox.inbound.verify_inbound` +
  :func:`inbox.inbound.quarantine_decision`), so quarantining, the Quarantine
  view and the approval gate behave identically for internet mail.

Configuration (environment, never hardcoded)
--------------------------------------------
``INBOX_MX_PORT``            TCP port to listen on. Unset or ``0`` = disabled
                             (the listener never starts unless asked).
``INBOX_MX_HOST``            Bind address (default ``127.0.0.1``). Set
                             ``0.0.0.0`` only when the listener is intentionally
                             reachable from the internet.
``INBOX_MX_DOMAIN``          Domain treated as local (default: the store's org,
                             i.e. ``dirgha.mail``).
``INBOX_MX_MAX_SIZE``        Per-message cap in bytes (default 25 MiB) -> ``552``.
``INBOX_MX_REQUIRE_VERIFY``  ``1`` (default) authenticates every delivered
                             message; ``0`` delivers without checking.
``INBOX_MX_STRICT``          ``1`` passes ``strict=True`` to
                             :func:`inbox.inbound.quarantine_decision`, so
                             unauthenticated *legacy* mail with no DMARC policy
                             at all is quarantined (default ``0``: delivered).

Protocol surface (RFC 5321 subset, one transaction at a time per connection)
---------------------------------------------------------------------------
``220`` banner, ``EHLO``/``HELO`` (advertises ``SIZE`` and ``8BITMIME``; never
``AUTH`` or ``STARTTLS``), ``MAIL FROM:`` (optional ``SIZE=``), ``RCPT TO:``
(local recipients only, at most :data:`MAX_RECIPIENTS`), ``DATA`` (dot
transparency, size cap), ``RSET``, ``NOOP``, ``QUIT``. Unknown verbs answer
``502``, a malformed line ``500``, and a command before ``HELO``/``EHLO``
``503``; a bad command never ends the session.
"""
from __future__ import annotations

import os
import re
import socketserver
import threading
from dataclasses import dataclass
from typing import Any

from .demo import ORG, QUARANTINED
from .inbound import quarantine_decision, verify_inbound
from .mailgw import (
    _is_local_address,
    _message_payload,
    _reply_headers,
    _screen_attachment_specs,
    _smtp_path,
    _store_attachments,
)
from .store import InboxStore

__all__ = [
    "DEFAULT_MAX_SIZE",
    "MAX_RECIPIENTS",
    "MX_CONFIG_VARS",
    "MX_RESOLVER",
    "MXConfig",
    "MXGateway",
    "mx_config",
    "mx_enabled",
    "start_mx_server",
]

#: Default per-message cap (bytes): 25 MiB, the common provider ceiling.
DEFAULT_MAX_SIZE = 25 * 1024 * 1024

#: Recipients accepted per transaction (RFC 5321 §4.5.3.1.10 minimum is 100).
MAX_RECIPIENTS = 100

#: A command line longer than this is refused rather than buffered.
MAX_LINE_BYTES = 65536

#: Idle/slow clients cannot hold a handler thread forever.
HANDLER_TIMEOUT = 120

#: Environment variables this module reads (used by tests to reset state).
MX_CONFIG_VARS = (
    "INBOX_MX_PORT",
    "INBOX_MX_HOST",
    "INBOX_MX_DOMAIN",
    "INBOX_MX_MAX_SIZE",
    "INBOX_MX_REQUIRE_VERIFY",
    "INBOX_MX_STRICT",
)

#: Resolver handed to inbound authentication, exactly like
#: :data:`inbox.mailgw.INBOUND_RESOLVER`: ``None`` uses real DNS, while tests
#: assign a plain ``name -> [txt, ...]`` callable so nothing touches the network.
#: Read at delivery time, so a test may set it after the listener started.
MX_RESOLVER: Any = None

_SIZE_PARAM_RE = re.compile(r"(?:^|\s)SIZE\s*=\s*(\d+)", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


def _env_bool(name: str, default: bool) -> bool:
    raw = (os.environ.get(name) or "").strip().lower()
    if not raw:
        return default
    return raw in ("1", "true", "yes", "on")


def _env_int(name: str, default: int) -> int:
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


@dataclass(frozen=True)
class MXConfig:
    """Resolved listener configuration (see the module docstring for the env)."""

    host: str = "127.0.0.1"
    port: int = 0
    domain: str = ORG
    max_size: int = DEFAULT_MAX_SIZE
    require_verify: bool = True
    strict: bool = False

    @property
    def enabled(self) -> bool:
        return self.port > 0


def mx_config(store: Any = None) -> MXConfig | None:
    """Configuration from the environment, or ``None`` when the listener is off.

    ``INBOX_MX_PORT`` unset/empty/``0`` means disabled: the default deployment
    runs exactly as before, with no extra listening socket. A non-numeric port
    raises :class:`ValueError` so a typo is reported at startup instead of
    silently leaving the domain unreachable.
    """
    raw = (os.environ.get("INBOX_MX_PORT") or "").strip()
    if not raw:
        return None
    try:
        port = int(raw)
    except ValueError:
        raise ValueError(f"INBOX_MX_PORT={raw!r} is not a port number") from None
    if port <= 0:
        return None
    org = str(getattr(store, "org", "") or ORG)
    domain = (os.environ.get("INBOX_MX_DOMAIN") or "").strip() or org
    max_size = _env_int("INBOX_MX_MAX_SIZE", DEFAULT_MAX_SIZE)
    return MXConfig(
        host=(os.environ.get("INBOX_MX_HOST") or "").strip() or "127.0.0.1",
        port=port,
        domain=domain.strip().strip(".").lower(),
        max_size=max_size if max_size > 0 else DEFAULT_MAX_SIZE,
        require_verify=_env_bool("INBOX_MX_REQUIRE_VERIFY", True),
        strict=_env_bool("INBOX_MX_STRICT", False),
    )


def mx_enabled(store: Any = None) -> bool:
    """True when ``INBOX_MX_PORT`` asks for an MX listener."""
    return mx_config(store) is not None


# ---------------------------------------------------------------------------
# SMTP handler
# ---------------------------------------------------------------------------


class _MXHandler(socketserver.StreamRequestHandler):
    """One inbound SMTP session (RFC 5321 subset; never authenticates)."""

    timeout = HANDLER_TIMEOUT
    disable_nagle_algorithm = True

    # -- wire helpers ------------------------------------------------------
    def _reply(self, text: str) -> None:
        self.wfile.write(text.encode("utf-8", "replace") + b"\r\n")
        self.wfile.flush()

    def _reply_multiline(self, code: str, lines: list[str]) -> None:
        for index, text in enumerate(lines):
            sep = "-" if index < len(lines) - 1 else " "
            self.wfile.write(f"{code}{sep}{text}\r\n".encode("utf-8", "replace"))
        self.wfile.flush()

    def _drain_line(self) -> bool:
        """Consume the rest of an over-long line; False when the peer vanished."""
        while True:
            chunk = self.rfile.readline(MAX_LINE_BYTES)
            if not chunk:
                return False
            if chunk.endswith(b"\n"):
                return True

    def _reset_transaction(self) -> None:
        self._mail_from: str | None = None
        self._rcpt: list[str] = []

    # -- main loop ---------------------------------------------------------
    def handle(self) -> None:  # noqa: C901 - one protocol loop, deliberately flat
        server = self.server
        store: InboxStore = server.store  # type: ignore[attr-defined]
        self._helo = ""
        self._reset_transaction()
        try:
            self._reply(f"220 {server.mx_domain} ESMTP Machine Mail MX")  # type: ignore[attr-defined]
            while True:
                raw = self.rfile.readline(MAX_LINE_BYTES)
                if not raw:
                    return
                if not raw.endswith(b"\n") and len(raw) >= MAX_LINE_BYTES:
                    if not self._drain_line():
                        return
                    self._reply("500 5.5.2 Line too long")
                    continue
                line = raw.decode("utf-8", "replace").rstrip("\r\n")
                if not line.strip():
                    self._reply("500 5.5.2 Empty command")
                    continue
                verb, _sep, arg = line.partition(" ")
                upper = verb.upper()
                if upper in ("EHLO", "HELO"):
                    self._greeting(upper, arg.strip())
                elif upper == "MAIL":
                    self._mail_from_command(arg)
                elif upper == "RCPT":
                    self._rcpt_command(arg)
                elif upper == "DATA":
                    self._data_command(store)
                elif upper == "RSET":
                    self._reset_transaction()
                    self._reply("250 2.0.0 OK")
                elif upper == "NOOP":
                    self._reply("250 2.0.0 OK")
                elif upper == "QUIT":
                    self._reply("221 2.0.0 Bye")
                    return
                elif upper == "STARTTLS":
                    # Never advertised: this build has no MX TLS. Say so plainly
                    # instead of pretending, so an operator sees a real reason.
                    self._reply("502 5.5.1 STARTTLS not supported on the MX listener")
                elif upper == "AUTH":
                    self._reply("502 5.5.1 Authentication not offered on the MX listener")
                elif upper == "VRFY":
                    self._reply("252 2.5.2 Cannot verify user")
                elif upper == "HELP":
                    self._reply("214 2.0.0 EHLO HELO MAIL RCPT DATA RSET NOOP QUIT")
                else:
                    self._reply("502 5.5.2 Command not implemented")
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            return
        except Exception:  # noqa: BLE001 - a handler thread must never die loudly
            return

    # -- verbs -------------------------------------------------------------
    def _greeting(self, verb: str, argument: str) -> None:
        server = self.server
        self._helo = argument
        # RFC 5321 §4.1.4: a new greeting aborts any transaction in progress.
        self._reset_transaction()
        domain = server.mx_domain  # type: ignore[attr-defined]
        if verb == "HELO":
            self._reply(f"250 {domain}")
            return
        self._reply_multiline(
            "250",
            [
                f"{domain} greets {argument or 'unknown'}",
                f"SIZE {server.mx_max_size}",  # type: ignore[attr-defined]
                "8BITMIME",
                "OK",
            ],
        )

    def _require_helo(self) -> bool:
        if self._helo:
            return True
        self._reply("503 5.5.1 Send EHLO/HELO first")
        return False

    def _mail_from_command(self, argument: str) -> None:
        prefix = argument[:5].upper()
        if prefix != "FROM:":
            self._reply("500 5.5.2 Syntax: MAIL FROM:<address>")
            return
        if not self._require_helo():
            return
        if self._mail_from is not None:
            self._reply("503 5.5.1 Nested MAIL command")
            return
        rest = argument[5:]
        path = _smtp_path(rest)
        if path and "@" not in path:
            self._reply("501 5.1.7 Bad sender address syntax")
            return
        match = _SIZE_PARAM_RE.search(rest)
        if match is not None:
            declared = int(match.group(1))
            if declared > int(self.server.mx_max_size):  # type: ignore[attr-defined]
                self._reply("552 5.3.4 Message size exceeds fixed maximum message size")
                return
        # An empty path (``MAIL FROM:<>``) is a legitimate null sender for
        # bounces and DSNs; it is accepted, just recorded as "".
        self._mail_from = path
        self._rcpt = []
        self._reply("250 2.1.0 Sender OK")

    def _rcpt_command(self, argument: str) -> None:
        prefix = argument[:3].upper()
        if prefix != "TO:":
            self._reply("500 5.5.2 Syntax: RCPT TO:<address>")
            return
        if not self._require_helo():
            return
        if self._mail_from is None:
            self._reply("503 5.5.1 Need MAIL FROM before RCPT TO")
            return
        if len(self._rcpt) >= MAX_RECIPIENTS:
            self._reply("452 4.5.3 Too many recipients")
            return
        domain = str(self.server.mx_domain)  # type: ignore[attr-defined]
        path = _smtp_path(argument[3:])
        if path and "@" not in path:
            self._reply("501 5.1.3 Bad recipient address syntax")
            return
        if path and _is_local_address(path, domain):
            self._rcpt.append(path)
            self._reply("250 2.1.5 Recipient OK")
            return
        # Not our domain. An external sender asking us to carry mail to another
        # domain is a relay attempt; a local sender has simply used the wrong
        # port (submission, not the MX). Both are refused, never relayed.
        sender_is_local = bool(self._mail_from) and _is_local_address(self._mail_from, domain)
        if self._mail_from and not sender_is_local:
            self._reply("550 5.7.1 Relaying denied (no such local user)")
        else:
            self._reply("550 5.1.1 No such user here")
        return

    def _data_command(self, store: InboxStore) -> None:
        if not self._require_helo():
            return
        if self._mail_from is None:
            self._reply("503 5.5.1 Need MAIL FROM before DATA")
            return
        if not self._rcpt:
            self._reply("503 5.5.1 No valid recipients")
            return
        self._reply("354 End data with <CR><LF>.<CR><LF>")
        read = self._read_data()
        if read is None:
            return  # peer disappeared mid-message: nothing to answer
        raw, too_big = read
        if too_big:
            self._reset_transaction()
            self._reply("552 5.3.4 Message too big")
            return
        self._deliver(store, raw)
        self._reset_transaction()

    # -- DATA --------------------------------------------------------------
    def _read_data(self) -> tuple[bytes, bool] | None:
        """Read the dot-terminated body, undoing dot-stuffing.

        Returns ``(bytes, oversize)``; ``None`` when the connection dropped.
        Once the cap is crossed the body is drained (never buffered) so the
        session stays in sync for the ``552`` that follows.
        """
        lines: list[bytes] = []
        total = 0
        too_big = False
        while True:
            line = self.rfile.readline(MAX_LINE_BYTES)
            if not line:
                return None
            if line in (b".\r\n", b".\n"):
                break
            if line[:1] == b".":  # RFC 5321 §4.5.2 transparency
                line = line[1:]
            total += len(line)
            if total > int(self.server.mx_max_size):  # type: ignore[attr-defined]
                too_big = True
                continue
            if not too_big:
                lines.append(line)
        return b"".join(lines), too_big

    def _deliver(self, store: InboxStore, raw: bytes) -> None:
        """Store one message, authenticate it, and answer the client.

        Unlike the submission gateway there is no Sent copy and no relay: the
        message is mail *for us*, so it lands in INBOX. Authentication runs
        before the store so an unexpected verifier failure is a clean temporary
        error (``451``, nothing stored) rather than a stored-but-unstamped
        message the sender cannot tell apart from success.
        """
        server = self.server
        domain = str(server.mx_domain)  # type: ignore[attr-defined]
        mail_from = self._mail_from or ""
        recipients = list(self._rcpt)
        try:
            sender, to_addr, subject, text, attachment_specs = _message_payload(raw)
            # Envelope is a fallback only: header values win, and the message is
            # always filed against a *local* recipient so it lands in INBOX even
            # when the To header names somewhere else.
            if not sender:
                sender = mail_from or f"postmaster@{domain}"
            if not to_addr or not _is_local_address(to_addr, domain):
                to_addr = recipients[0] if recipients else to_addr
            auth = self._verify(raw, mail_from)
            virus = _screen_attachment_specs(attachment_specs)
            if virus:
                self._reply("550 5.7.1 message rejected: " + virus)
                return
            hashes = _store_attachments(store, attachment_specs)
            # ``folder="inbox"`` pins the destination: internet mail is always
            # inbound for us, even when INBOX_MX_DOMAIN differs from the store's
            # org (compose's default would otherwise file it under Sent).
            in_reply_to, references = _reply_headers(raw)
            code, payload = store.compose(
                sender, to_addr, subject, text, attachments=hashes or None, folder="inbox",
                in_reply_to=in_reply_to, references=references or None, inbound=True,
            )
            if code != 200:
                if code == 400 and isinstance(payload, dict) and payload.get("code") == "message_rejected":
                    self._reply("550 5.7.1 message rejected: " + str(payload.get("error") or "policy"))
                    return
                raise ValueError(str(payload.get("error") or f"store rejected ({code})"))
            if auth is not None and not payload.get("deduped"):
                self._apply_auth(
                    store,
                    str((payload.get("thread") or {}).get("id") or ""),
                    auth,
                )
            self._reply("250 2.0.0 OK")
        except Exception:  # noqa: BLE001 - transient failure, let the MTA retry
            self._reply("451 4.3.0 temporary failure")

    def _verify(self, raw: bytes, mail_from: str) -> dict[str, Any] | None:
        """Authenticate one message; ``None`` when verification is switched off.

        Raises only when the verifier itself breaks: that is an unexpected bug,
        so the caller answers ``451`` and the sending MTA retries later. A DNS
        outage is *not* an exception — :func:`inbox.inbound.verify_inbound`
        reports it as a ``temperror`` component and the message is still
        delivered, so an unreachable resolver never quarantines the world.
        """
        server = self.server
        if not bool(server.mx_require_verify):  # type: ignore[attr-defined]
            return None
        resolver = getattr(server, "mx_resolver", None)
        if resolver is None:
            resolver = MX_RESOLVER
        client_ip = self.client_address[0] if self.client_address else None
        auth = verify_inbound(raw, mail_from or "", client_ip, resolver=resolver)
        verdict = str(auth.get("verdict") or "none")
        decision = quarantine_decision(
            verdict,
            (auth.get("dmarc") or {}).get("policy"),
            legacy_sender=bool(auth.get("legacy_sender", True)),
            strict=bool(server.mx_strict),  # type: ignore[attr-defined]
        )
        record = dict(auth)
        record["decision"] = decision
        return record

    def _apply_auth(self, store: InboxStore, thread_id: str, record: dict[str, Any]) -> None:
        """Stamp the verdict on the thread/message and quarantine when required.

        Mirrors :meth:`inbox.mailgw._SMTPHandler._apply_inbound_auth` (the
        submission gateway) without touching it: the same fields, the same
        ``decision`` record, the same thread trust change, so the Quarantine view
        and the approval gate cannot tell the two paths apart. Best effort —
        a stamping problem must never turn delivery into an SMTP error, and the
        message is delivered either way.
        """
        if not thread_id:
            return
        try:
            verdict = str(record.get("verdict") or "none")
            thread = next(
                (t for t in list(store.threads) if str(t.get("id")) == str(thread_id)),
                None,
            )
            if thread is None:
                return
            thread["auth"] = record
            thread["auth_verdict"] = verdict
            messages = thread.get("messages") or []
            if messages and isinstance(messages[-1], dict):
                messages[-1]["auth"] = record
            if str(record.get("decision") or "") == "quarantine":
                # The approval gate keys off triage/trust (not the quarantined
                # flag alone), so an unauthenticated sender is marked untrusted
                # as well; set_quarantined persists the whole thread.
                thread["trust"] = QUARANTINED
                store.set_quarantined(str(thread_id), True)
            else:
                persist = getattr(store, "_persist", None)
                if callable(persist):
                    persist()
            from .spam import auth_is_unauthenticated

            if auth_is_unauthenticated(record):
                store.mark_unauthenticated(str(thread_id))
        except Exception:  # noqa: BLE001 - authentication is best effort
            return


# ---------------------------------------------------------------------------
# Server
# ---------------------------------------------------------------------------


class _MXTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    """Threaded SMTP server: one handler thread per connection."""

    allow_reuse_address = True
    daemon_threads = True


class MXGateway:
    """A started-on-demand MX listener over an :class:`InboxStore`."""

    handler = _MXHandler

    def __init__(
        self,
        store: InboxStore,
        host: str = "127.0.0.1",
        port: int = 0,
        *,
        domain: str | None = None,
        max_size: int | None = None,
        require_verify: bool | None = None,
        strict: bool | None = None,
        resolver: Any = None,
    ) -> None:
        self.store = store
        self.domain = (
            str(domain).strip().strip(".").lower()
            if domain
            else str(getattr(store, "org", "") or ORG).strip().lower()
        )
        self.max_size = int(max_size) if max_size else DEFAULT_MAX_SIZE
        self.require_verify = (
            _env_bool("INBOX_MX_REQUIRE_VERIFY", True)
            if require_verify is None
            else bool(require_verify)
        )
        self.strict = (
            _env_bool("INBOX_MX_STRICT", False) if strict is None else bool(strict)
        )
        self.resolver = resolver
        self._server = _MXTCPServer((host, int(port)), self.handler)
        srv = self._server
        srv.store = store  # type: ignore[attr-defined]
        srv.mx_domain = self.domain  # type: ignore[attr-defined]
        srv.mx_max_size = self.max_size  # type: ignore[attr-defined]
        srv.mx_require_verify = self.require_verify  # type: ignore[attr-defined]
        srv.mx_strict = self.strict  # type: ignore[attr-defined]
        srv.mx_resolver = resolver  # type: ignore[attr-defined]
        address = self._server.server_address
        self.host, self.port = str(address[0]), int(address[1])
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name=f"mx-{self.port}",
            daemon=True,
        )

    def start(self) -> tuple[str, int]:
        self._thread.start()
        return self.host, self.port

    def stop(self) -> None:
        if self._thread.is_alive():
            self._server.shutdown()
        self._server.server_close()

    def __enter__(self) -> "MXGateway":
        self.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.stop()


def start_mx_server(
    store: InboxStore,
    host: str | None = None,
    port: int | None = None,
    *,
    domain: str | None = None,
    max_size: int | None = None,
    require_verify: bool | None = None,
    strict: bool | None = None,
    resolver: Any = None,
) -> MXGateway | None:
    """Start an MX listener; ``None`` when no port is configured or given.

    With ``port=None`` the environment decides (``INBOX_MX_PORT``), so
    :func:`inbox.server.serve` can call this unconditionally. An explicit
    ``port=0`` means "ephemeral port" (tests bind ``127.0.0.1:0``); explicit
    values win over the environment, which is what keeps tests hermetic.
    """
    cfg = mx_config(store)
    if port is None:
        if cfg is None:
            return None
        port = cfg.port
    if int(port) < 0:
        raise ValueError(f"invalid MX port {port!r}")
    base = cfg or MXConfig(domain=str(getattr(store, "org", "") or ORG))
    gw = MXGateway(
        store,
        host if host is not None else base.host,
        int(port),
        domain=domain if domain is not None else base.domain,
        max_size=max_size if max_size is not None else base.max_size,
        require_verify=require_verify if require_verify is not None else base.require_verify,
        strict=strict if strict is not None else base.strict,
        resolver=resolver,
    )
    gw.start()
    return gw
