"""One-command K-9 Mail / Thunderbird for Android setup for the TLS gateway.

``python -m inbox k9-setup`` prepares everything a standard Android mail
client needs to connect to Dirgha Inbox over the TLS IMAP/SMTP gateway:

* a scoped app password (``imap`` + ``smtp``) for the demo identity, stored in
  the same SQLite database ``serve --db`` reads, and reused on re-runs via a
  local sidecar file so the demo password stays stable;
* a throwaway self-signed P-256 certificate (pure stdlib; no openssl needed);
* bind-probed IMAP/SMTP ports. On Windows, Hyper-V reserves ranges that can
  include 1025 (SMTP), so probing falls back to safe high ports:
  IMAP 11430/14660, SMTP 14670/15870;
* a copy-paste "K-9 Mail manual setup" card and the exact ``serve`` command;
* an optional ``--self-check`` that starts both TLS gateways, completes a TLS
  handshake and logs in with the app password over the wire.

Nothing here changes the gateway; it only picks ports, generates credentials
and certificate material, and calls ``inbox.mailgw``.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import socket
import ssl
import threading
import time
from typing import Any, Callable, Iterable

DEFAULT_USER = "phone@dirgha.mail"
DEFAULT_LABEL = "K-9 Mail (demo)"
DEFAULT_DB = "inbox-k9-demo.db"
DEFAULT_CERT = "inbox-k9-cert.pem"
DEFAULT_KEY = "inbox-k9-key.pem"

# Safe high ports first when the well-known dev ports are blocked or busy.
DEFAULT_IMAP_PORTS: tuple[int, ...] = (1143, 11430, 14660)
DEFAULT_SMTP_PORTS: tuple[int, ...] = (1025, 14670, 15870)


# ---------------------------------------------------------------------------
# Port probing
# ---------------------------------------------------------------------------


def probe_port(host: str, port: int) -> tuple[bool, str]:
    """Try to bind ``(host, port)``. Returns ``(usable, reason)``."""
    if not isinstance(port, int) or port <= 0 or port > 65535:
        return False, "invalid port"
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((host, port))
    except OSError as exc:
        code = getattr(exc, "winerror", None) or exc.errno
        reason = exc.strerror or str(exc) or "bind failed"
        if code == 10013:
            reason = f"reserved/excluded or access denied ({reason})"
        return False, f"{reason} [errno {code}]" if code else reason
    finally:
        sock.close()
    return True, "available"


def choose_port(
    host: str,
    candidates: Iterable[int],
    *,
    blocked: Iterable[int] = (),
    probe: Callable[[str, int], tuple[bool, str]] = probe_port,
) -> tuple[int | None, list[tuple[int, str]]]:
    """Return ``(chosen_port, skipped)`` from ``candidates`` in order.

    ``blocked`` lets callers (and tests) mark ports as unusable without
    touching a socket, e.g. to simulate a Hyper-V excluded range.
    """
    blocked_set = {int(p) for p in blocked}
    skipped: list[tuple[int, str]] = []
    seen: set[int] = set()
    for raw in candidates:
        try:
            port = int(raw)
        except (TypeError, ValueError):
            continue
        if port <= 0 or port > 65535 or port in seen:
            continue
        seen.add(port)
        if port in blocked_set:
            skipped.append((port, "blocked (excluded/reserved)"))
            continue
        ok, reason = probe(host, port)
        if ok:
            return port, skipped
        skipped.append((port, reason))
    return None, skipped


# ---------------------------------------------------------------------------
# Throwaway self-signed certificate (NIST P-256 / ECDSA, pure stdlib)
# ---------------------------------------------------------------------------

_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_A = _P - 3
_G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)
_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"
_OID_PRIME256V1 = "1.2.840.10045.3.1.7"
_OID_ECDSA_SHA256 = "1.2.840.10045.4.3.2"


def _point_add(
    p1: tuple[int, int] | None, p2: tuple[int, int] | None
) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _P == 0:
            return None
        lam = (3 * x1 * x1 + _A) * pow(2 * y1, -1, _P) % _P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, _P) % _P
    x3 = (lam * lam - x1 - x2) % _P
    y3 = (lam * (x1 - x3) - y1) % _P
    return x3, y3


def _point_mul(k: int, point: tuple[int, int] = _G) -> tuple[int, int]:
    result: tuple[int, int] | None = None
    addend: tuple[int, int] | None = point
    while k:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    assert result is not None
    return result


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


def _der_int(value: int) -> bytes:
    if value == 0:
        raw = b"\x00"
    else:
        raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
    return _tlv(0x02, raw)


def _der_seq(*items: bytes) -> bytes:
    return _tlv(0x30, b"".join(items))


def _der_set(*items: bytes) -> bytes:
    return _tlv(0x31, b"".join(items))


def _der_oid(dotted: str) -> bytes:
    parts = [int(x) for x in dotted.split(".")]
    body = bytearray([40 * parts[0] + parts[1]])
    for value in parts[2:]:
        chunk = [value & 0x7F]
        value >>= 7
        while value:
            chunk.append(0x80 | (value & 0x7F))
            value >>= 7
        body.extend(reversed(chunk))
    return _tlv(0x06, bytes(body))


def _der_octet(data: bytes) -> bytes:
    return _tlv(0x04, data)


def _der_bitstring(data: bytes) -> bytes:
    return _tlv(0x03, b"\x00" + data)


def _der_utf8(text: str) -> bytes:
    return _tlv(0x0C, text.encode("utf-8"))


def _der_utctime(ts: float) -> bytes:
    return _tlv(0x17, time.strftime("%y%m%d%H%M%SZ", time.gmtime(ts)).encode("ascii"))


def _pem(label: str, der: bytes) -> str:
    body = base64.b64encode(der).decode("ascii")
    lines = [body[i : i + 64] for i in range(0, len(body), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"


def generate_self_signed_cert(
    cert_path: str,
    key_path: str,
    *,
    common_name: str = "Dirgha Inbox (demo)",
    dns_names: Iterable[str] = ("localhost", "inbox.local"),
    ip_addresses: Iterable[str] = ("127.0.0.1",),
    days: int = 365,
) -> tuple[str, str]:
    """Write a throwaway self-signed ECDSA P-256 certificate and key (PEM)."""
    private = secrets.randbelow(_N - 1) + 1
    pub_point = _point_mul(private)
    pub_bytes = b"\x04" + pub_point[0].to_bytes(32, "big") + pub_point[1].to_bytes(32, "big")

    now = time.time()
    name = _der_seq(
        _der_set(_der_seq(_der_oid("2.5.4.3"), _der_utf8(common_name)))
    )
    sig_alg = _der_seq(_der_oid(_OID_ECDSA_SHA256))
    spki = _der_seq(
        _der_seq(_der_oid(_OID_EC_PUBLIC_KEY), _der_oid(_OID_PRIME256V1)),
        _der_bitstring(pub_bytes),
    )
    extensions = [
        # basicConstraints: CA=TRUE (self-signed demo cert)
        _der_seq(_der_oid("2.5.29.19"), _der_octet(_der_seq(b"\x01\x01\xff"))),
        # keyUsage: digitalSignature
        _der_seq(_der_oid("2.5.29.15"), _der_octet(b"\x03\x02\x07\x80")),
        # extendedKeyUsage: serverAuth
        _der_seq(
            _der_oid("2.5.29.37"),
            _der_octet(_der_seq(_der_oid("1.3.6.1.5.5.7.3.1"))),
        ),
    ]
    san_items = [_tlv(0x82, n.encode("ascii")) for n in dns_names]
    san_items += [_tlv(0x87, socket.inet_aton(ip)) for ip in ip_addresses]
    extensions.append(
        _der_seq(_der_oid("2.5.29.17"), _der_octet(_der_seq(*san_items)))
    )
    tbs = _der_seq(
        _tlv(0xA0, _der_int(2)),  # version v3
        _der_int(secrets.randbits(127) | 1),
        sig_alg,
        name,
        _der_seq(_der_utctime(now - 300), _der_utctime(now + days * 86400)),
        name,
        spki,
        _tlv(0xA3, _der_seq(*extensions)),
    )
    z = int.from_bytes(hashlib.sha256(tbs).digest(), "big")
    while True:
        k = secrets.randbelow(_N - 1) + 1
        r = _point_mul(k)[0] % _N
        if r == 0:
            continue
        s = (pow(k, -1, _N) * (z + r * private)) % _N
        if s == 0:
            continue
        break
    signature = _der_seq(_der_int(r), _der_int(s))
    cert_der = _der_seq(tbs, sig_alg, _tlv(0x03, b"\x00" + signature))
    # SEC1 ECPrivateKey (OpenSSL / Python ssl both accept this PEM form).
    key_der = _der_seq(
        _der_int(1),
        _der_octet(private.to_bytes(32, "big")),
        _tlv(0xA0, _der_oid(_OID_PRIME256V1)),
        _tlv(0xA1, _der_bitstring(pub_bytes)),
    )
    for path in (cert_path, key_path):
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)
    with open(cert_path, "w", encoding="ascii", newline="\n") as fh:
        fh.write(_pem("CERTIFICATE", cert_der))
    with open(key_path, "w", encoding="ascii", newline="\n") as fh:
        fh.write(_pem("EC PRIVATE KEY", key_der))
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return cert_path, key_path


def ensure_cert(
    cert_path: str,
    key_path: str,
    *,
    dns_names: Iterable[str] = ("localhost", "inbox.local"),
    ip_addresses: Iterable[str] = ("127.0.0.1",),
) -> tuple[str, str, bool]:
    """Reuse an existing cert/key pair or generate a throwaway one.

    Returns ``(cert_path, key_path, created)``.
    """
    if (
        os.path.isfile(cert_path)
        and os.path.isfile(key_path)
        and os.path.getsize(cert_path) > 0
        and os.path.getsize(key_path) > 0
    ):
        return cert_path, key_path, False
    generate_self_signed_cert(
        cert_path, key_path, dns_names=dns_names, ip_addresses=ip_addresses
    )
    return cert_path, key_path, True


# ---------------------------------------------------------------------------
# App password: create once, reuse from a local sidecar for the demo
# ---------------------------------------------------------------------------


def secret_file_for(db_path: str) -> str:
    return f"{db_path}.k9-secret.json"


def ensure_app_password(
    store: Any,
    username: str,
    *,
    label: str = DEFAULT_LABEL,
    ttl_days: float | None = 7.0,
    secret_file: str | None = None,
    rotate: bool = False,
) -> tuple[str, str, bool]:
    """Return ``(record_id, secret, reused)``.

    The gateway stores only a hash, so the demo command keeps the throwaway
    secret in a local sidecar file (mode 0600) to reuse it on the next run.
    The sidecar is only trusted if the store still verifies it for both
    ``imap`` and ``smtp`` (not revoked, not expired).
    """
    user = (username or "").strip()
    if not rotate and secret_file and os.path.isfile(secret_file):
        try:
            with open(secret_file, "r", encoding="utf-8") as fh:
                saved = json.load(fh)
            secret = str(saved.get("secret") or "")
            saved_user = str(saved.get("user") or "")
            if secret and saved_user.lower() == user.lower():
                if (
                    store.verify(user, secret, "imap") is not None
                    and store.verify(user, secret, "smtp") is not None
                ):
                    return str(saved.get("id") or ""), secret, True
        except (OSError, ValueError):
            pass
    record, secret = store.create(
        user, label=label, scopes=("imap", "smtp"), ttl_days=ttl_days
    )
    if secret_file:
        try:
            parent = os.path.dirname(os.path.abspath(secret_file))
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(secret_file, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "id": record.id,
                        "user": user,
                        "secret": secret,
                        "label": label,
                        "scopes": list(record.scopes),
                    },
                    fh,
                    indent=2,
                )
            try:
                os.chmod(secret_file, 0o600)
            except OSError:
                pass
        except OSError:
            pass
    return record.id, secret, False


# ---------------------------------------------------------------------------
# Helpers: LAN IP, shell quoting, serve command, card
# ---------------------------------------------------------------------------


def detect_lan_ip() -> str:
    """Best-effort LAN IPv4 address of this machine (no packets are sent)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        ip = sock.getsockname()[0]
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass
    finally:
        sock.close()
    return "127.0.0.1"


def _quote(arg: str) -> str:
    if arg and all(ch.isalnum() or ch in "-_./:=@\\" for ch in arg):
        return arg
    return '"' + arg.replace('"', '\\"') + '"'


def build_serve_command(
    *,
    bind_host: str,
    web_port: int,
    db_path: str,
    imap_port: int,
    smtp_port: int,
    cert_path: str,
    key_path: str,
    implicit_tls: bool,
) -> str:
    parts = [
        "python", "-m", "inbox", "serve",
        "--host", bind_host,
        "--port", str(web_port),
        "--db", db_path,
        "--imap-port", str(imap_port),
        "--smtp-port", str(smtp_port),
        "--tls-cert", cert_path,
        "--tls-key", key_path,
    ]
    if implicit_tls:
        parts.append("--implicit-tls")
    return " ".join(_quote(p) for p in parts)


def _fmt_skipped(skipped: Iterable[tuple[int, str]]) -> str:
    return ", ".join(f"{port} ({reason})" for port, reason in skipped)


def render_setup_card(
    *,
    advertise_host: str,
    imap_port: int,
    smtp_port: int,
    username: str,
    secret: str,
    tls_mode: str,
    password_id: str,
    reused: bool,
    db_path: str,
    cert_path: str,
    key_path: str,
    serve_command: str,
    imap_skipped: Iterable[tuple[int, str]] = (),
    smtp_skipped: Iterable[tuple[int, str]] = (),
) -> str:
    """Return the copy-paste K-9 Mail manual setup card as text."""
    implicit = tls_mode == "implicit"
    security_label = "SSL/TLS (implicit TLS)" if implicit else "STARTTLS"
    k9_security = "SSL/TLS" if implicit else "STARTTLS"
    lines = [
        "=" * 64,
        " K-9 Mail manual setup  -  Dirgha Inbox over TLS",
        "=" * 64,
        f" IMAPS server  : {advertise_host}:{imap_port}",
        f" SMTP server   : {advertise_host}:{smtp_port}   (client submits here)",
        f" Username      : {username}",
        f" Password      : {secret}",
        f" Security      : TLS ({security_label}) - accept the self-signed",
        "                 certificate warning on first connect",
        " Authentication: Normal password (AUTH PLAIN / LOGIN, no OAuth)",
        f" App password  : {password_id} [imap, smtp] "
        + ("(reused)" if reused else "(new)"),
        "",
        " In K-9 Mail / Thunderbird for Android:",
        "   1. Add account -> Manual setup -> IMAP (do not use Auto-detect)",
        f"   2. Incoming server: {advertise_host}  port {imap_port}  security {k9_security}",
        f"   3. Outgoing server: {advertise_host}  port {smtp_port}  security {k9_security}",
        "   4. Username + the password above; accept the certificate warning.",
        "",
        f" Server state     : db={db_path}  cert={cert_path}  key={key_path}",
    ]
    if imap_skipped:
        lines.append(f" IMAP ports skipped: {_fmt_skipped(imap_skipped)}")
    if smtp_skipped:
        lines.append(f" SMTP ports skipped: {_fmt_skipped(smtp_skipped)}")
    lines += [
        "",
        " Start (or keep) the server with the matching ports and certificate:",
        f"   {serve_command}",
        "",
        f" Phone must be on the same Wi-Fi as {advertise_host}; allow inbound TCP",
        f" {imap_port} and {smtp_port} through the host firewall if prompted.",
        "=" * 64,
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Self-check: start gateways on the chosen ports and speak TLS to them
# ---------------------------------------------------------------------------


def _client_ssl_context() -> ssl.SSLContext:
    # The generated certificate is self-signed; this is a loopback self-check.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _readline(reader: Any) -> bytes:
    line = reader.readline(65536)
    if not line:
        raise ConnectionError("server closed the connection")
    return line


def _imap_login_quote(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _open_mail_socket(
    connect_host: str, port: int, tls_mode: str, timeout: float
) -> tuple[socket.socket, Any]:
    """Connect; for implicit TLS wrap before any protocol bytes are read."""
    sock: socket.socket = socket.create_connection((connect_host, port), timeout=timeout)
    if tls_mode == "implicit":
        sock = _client_ssl_context().wrap_socket(sock, server_hostname="localhost")
    return sock, sock.makefile("rb")


def _upgrade_starttls(sock: socket.socket, reader: Any) -> tuple[socket.socket, Any]:
    try:
        reader.close()
    except Exception:
        pass
    upgraded = _client_ssl_context().wrap_socket(sock, server_hostname="localhost")
    return upgraded, upgraded.makefile("rb")


def _check_imap(
    connect_host: str,
    port: int,
    tls_mode: str,
    username: str,
    secret: str,
    timeout: float,
) -> tuple[bool, str]:
    sock, reader = _open_mail_socket(connect_host, port, tls_mode, timeout)
    try:
        greeting = _readline(reader)
        if not greeting.startswith(b"* OK"):
            return False, f"unexpected IMAP greeting: {greeting!r}"
        if tls_mode != "implicit":
            sock.sendall(b"a1 STARTTLS\r\n")
            resp = _readline(reader)
            if not resp.startswith(b"a1 OK"):
                return False, f"STARTTLS refused: {resp!r}"
            sock, reader = _upgrade_starttls(sock, reader)
        sock.sendall(
            f"a2 LOGIN {_imap_login_quote(username)} {_imap_login_quote(secret)}\r\n".encode()
        )
        while True:
            line = _readline(reader)
            if line.startswith(b"a2 "):
                break
        if b" OK" not in line:
            return False, f"IMAP LOGIN rejected: {line.decode('utf-8', 'replace').strip()}"
        sock.sendall(b"a3 LOGOUT\r\n")
        return True, f"TLS handshake + IMAP LOGIN accepted ({tls_mode})"
    finally:
        try:
            reader.close()
        except Exception:
            pass
        try:
            sock.close()
        except OSError:
            pass


def _check_smtp(
    connect_host: str,
    port: int,
    tls_mode: str,
    username: str,
    secret: str,
    timeout: float,
) -> tuple[bool, str]:
    sock, reader = _open_mail_socket(connect_host, port, tls_mode, timeout)
    try:
        greeting = _readline(reader)
        if not greeting.startswith(b"220"):
            return False, f"unexpected SMTP greeting: {greeting!r}"
        if tls_mode != "implicit":
            sock.sendall(b"STARTTLS\r\n")
            resp = _readline(reader)
            if not resp.startswith(b"220"):
                return False, f"STARTTLS refused: {resp!r}"
            sock, reader = _upgrade_starttls(sock, reader)
        sock.sendall(b"EHLO k9-setup-selfcheck\r\n")
        while True:
            line = _readline(reader)
            if line.startswith(b"250 "):
                break
        token = base64.b64encode(
            b"\x00" + username.encode("utf-8") + b"\x00" + secret.encode("utf-8")
        )
        sock.sendall(b"AUTH PLAIN " + token + b"\r\n")
        resp = _readline(reader)
        if not resp.startswith(b"235"):
            return False, f"SMTP AUTH rejected: {resp.decode('utf-8', 'replace').strip()}"
        sock.sendall(b"QUIT\r\n")
        return True, f"TLS handshake + SMTP AUTH PLAIN accepted ({tls_mode})"
    finally:
        try:
            reader.close()
        except Exception:
            pass
        try:
            sock.close()
        except OSError:
            pass


def self_check(
    *,
    host: str,
    imap_port: int,
    smtp_port: int,
    tls_mode: str,
    certfile: str,
    keyfile: str,
    db_path: str,
    username: str,
    secret: str,
    timeout: float = 5.0,
) -> list[tuple[str, bool, str]]:
    """Start both gateways briefly; verify TLS + app-password login on each."""
    from .mailauth import AppPasswordStore, AuthThrottle, MailAuth
    from .mailgw import IMAPGateway, SMTPGateway, TLSConfig
    from .store import InboxStore

    store = InboxStore(db_path=db_path)
    passwords = AppPasswordStore(store.persistence)
    auth = MailAuth(passwords, AuthThrottle())
    tls = TLSConfig(mode=tls_mode, certfile=certfile, keyfile=keyfile)
    connect_host = "127.0.0.1" if host in ("0.0.0.0", "::", "") else host
    results: list[tuple[str, bool, str]] = []
    started: list[Any] = []
    try:
        for name, cls, port, checker in (
            ("IMAP", IMAPGateway, imap_port, _check_imap),
            ("SMTP", SMTPGateway, smtp_port, _check_smtp),
        ):
            try:
                gw = cls(store, host, port, tls=tls, auth=auth)
                gw.start()
                started.append(gw)
            except (OSError, ValueError) as exc:
                results.append(
                    (name, False, f"could not start listener on {host}:{port}: {exc}")
                )
                continue
            try:
                ok, detail = checker(
                    connect_host, port, tls_mode, username, secret, timeout
                )
            except Exception as exc:  # noqa: BLE001 - report any handshake/socket failure
                ok, detail = False, f"{type(exc).__name__}: {exc}"
            results.append((name, ok, detail))
    finally:
        # Each shutdown() waits one serve_forever poll interval; stop both at once.
        def _stop(gw: Any) -> None:
            try:
                gw.stop()
            except Exception:
                pass

        stoppers = [threading.Thread(target=_stop, args=(gw,), daemon=True) for gw in started]
        for thread in stoppers:
            thread.start()
        for thread in stoppers:
            thread.join(timeout=5.0)
    return results


# ---------------------------------------------------------------------------
# CLI entrypoint (called from inbox.__main__)
# ---------------------------------------------------------------------------


def run_k9_setup(
    args: Any,
    *,
    blocked: Iterable[int] = (),
    out: Callable[[str], Any] = print,
) -> int:
    from .mailauth import AppPasswordStore
    from .persistence import SqlitePersistence

    user = (getattr(args, "user", None) or DEFAULT_USER).strip()
    label = getattr(args, "label", None) or DEFAULT_LABEL
    bind_host = getattr(args, "host", None) or "0.0.0.0"
    db_path = getattr(args, "db", None) or DEFAULT_DB
    cert_path = getattr(args, "cert", None) or DEFAULT_CERT
    key_path = getattr(args, "key", None) or DEFAULT_KEY
    web_port = int(getattr(args, "web_port", None) or 8090)
    ttl_days = getattr(args, "ttl_days", 7.0)
    rotate = bool(getattr(args, "rotate", False))
    implicit_tls = not bool(getattr(args, "starttls", False))
    tls_mode = "implicit" if implicit_tls else "starttls"

    advertise = getattr(args, "advertise_host", None)
    if not advertise:
        advertise = "127.0.0.1" if bind_host in ("127.0.0.1", "localhost") else detect_lan_ip()

    # 1. Ports: probe by binding; skip excluded/in-use ports and fall back.
    blocked_set = {int(p) for p in blocked}
    imap_pref = getattr(args, "imap_port", None)
    smtp_pref = getattr(args, "smtp_port", None)
    imap_candidates = ([imap_pref] if imap_pref else []) + list(DEFAULT_IMAP_PORTS)
    smtp_candidates = ([smtp_pref] if smtp_pref else []) + list(DEFAULT_SMTP_PORTS)
    imap_port, imap_skipped = choose_port(bind_host, imap_candidates, blocked=blocked_set)
    smtp_port, smtp_skipped = choose_port(
        bind_host, smtp_candidates, blocked=blocked_set | ({imap_port} if imap_port else set())
    )
    if imap_port is None:
        out(f"k9-setup: no usable IMAP port found (tried {', '.join(str(p) for p in imap_candidates)})")
        out("  skipped: " + _fmt_skipped(imap_skipped))
        return 1
    if smtp_port is None:
        out(f"k9-setup: no usable SMTP port found (tried {', '.join(str(p) for p in smtp_candidates)})")
        out("  skipped: " + _fmt_skipped(smtp_skipped))
        return 1

    # 2. Certificate: reuse or generate a throwaway self-signed one.
    dns_names = ["localhost", "inbox.local"]
    ip_addresses = ["127.0.0.1"]
    try:
        socket.inet_aton(advertise)
        if advertise not in ip_addresses:
            ip_addresses.append(advertise)
    except OSError:
        if advertise not in dns_names:
            dns_names.append(advertise)
    try:
        cert_path, key_path, cert_created = ensure_cert(
            cert_path, key_path, dns_names=dns_names, ip_addresses=ip_addresses
        )
    except OSError as exc:
        out(f"k9-setup: could not create certificate: {exc}")
        return 1

    # 3. App password: persisted in the shared SQLite DB, reused via sidecar.
    try:
        persistence = SqlitePersistence(db_path)
    except Exception as exc:  # noqa: BLE001 - sqlite errors are user-facing
        out(f"k9-setup: could not open database {db_path!r}: {exc}")
        return 1
    passwords = AppPasswordStore(persistence)
    secret_file = secret_file_for(db_path)
    try:
        password_id, secret, reused = ensure_app_password(
            passwords,
            user,
            label=label,
            ttl_days=ttl_days,
            secret_file=secret_file,
            rotate=rotate,
        )
    except ValueError as exc:
        out(f"k9-setup: {exc}")
        return 1

    serve_command = build_serve_command(
        bind_host=bind_host,
        web_port=web_port,
        db_path=db_path,
        imap_port=imap_port,
        smtp_port=smtp_port,
        cert_path=cert_path,
        key_path=key_path,
        implicit_tls=implicit_tls,
    )
    card = render_setup_card(
        advertise_host=advertise,
        imap_port=imap_port,
        smtp_port=smtp_port,
        username=user,
        secret=secret,
        tls_mode=tls_mode,
        password_id=password_id,
        reused=reused,
        db_path=db_path,
        cert_path=cert_path,
        key_path=key_path,
        serve_command=serve_command,
        imap_skipped=imap_skipped,
        smtp_skipped=smtp_skipped,
    )
    out(card)
    out(
        f" cert: {'generated' if cert_created else 'reused'} {cert_path} / {key_path} | "
        f"secret sidecar: {secret_file} (demo only; delete after the demo)"
    )

    # 4. Optional live self-check against the real gateway classes.
    if getattr(args, "self_check", False):
        out(" self-check: starting IMAP/SMTP gateways on the chosen ports ...")
        results = self_check(
            host=bind_host,
            imap_port=imap_port,
            smtp_port=smtp_port,
            tls_mode=tls_mode,
            certfile=cert_path,
            keyfile=key_path,
            db_path=db_path,
            username=user,
            secret=secret,
        )
        failed = False
        for name, ok, detail in results:
            out(f"   [{'PASS' if ok else 'FAIL'}] {name}: {detail}")
            failed = failed or not ok
        if failed:
            out(" self-check: FAILED")
            return 1
        out(" self-check: OK - both gateways accepted TLS and the app password")
    return 0
