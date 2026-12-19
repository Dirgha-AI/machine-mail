# 17 - ADR: Optional extras for the stdlib core

- **Status:** proposed
- **Date:** 2026-12-19
- **Related:** `docs/13-LANDSCAPE-AUDIT.md` (architecture consequence "stdlib core +
  optional extras/sidecars"), `docs/16-EPIC-SPRINT-PLAN.md`
- **Touches:** `postboxd/email_interop.py` (section 6, optional hooks). The
  `[project.optional-dependencies]` declaration in `pyproject.toml` is a
  follow-up change and is intentionally not part of this ADR's write area.

## Context

`postboxd` ships a zero-dependency core: `pyproject.toml` declares
`dependencies = []`, the code is pure standard library, and the package is
dual-licensed MIT OR Apache-2.0. That property is a product feature - the
daemon installs on any Python 3.11+ machine without wheels, compilers or a
supply chain - and it is also what lets the core run in tiny, offline or
air-gapped environments.

Real interoperability cannot be done with the standard library alone:

- **OpenPGP.** `postboxd/email_interop.py` already parses ASCII armor, packet
  streams, v4/v5/v6 fingerprints and claimed self-signatures, but it cannot
  verify a signature or decrypt a message. Parsing without verification must
  never be mistaken for authentication.
- **DKIM.** The daemon can keep `DKIM-Signature` headers intact
  (`header_minimization`), but it cannot check one without a DKIM verifier and
  a DNS resolver.
- **Transports.** iroh QUIC streams and serial/KISS radios need third-party
  libraries (`postboxd/transport.py` already imports `iroh` lazily;
  `postboxd/radio_bridge.py` already imports `serial` lazily).
- **Cryptographic primitives.** Ed25519/RSA/ECDSA verification, AES and HKDF
  live in `postboxd/crypto_hal.py` today as hand-written pure Python for the
  narrow needs of did:key; anything broader needs a vetted library.

Precedent already exists in the tree: `IrohTransport.__init__` imports `iroh`
inside the method and raises `TransportUnavailable("iroh extra not
installed: pip install iroh")`; `KissSerialTransport.open_port` imports
`serial` lazily; tests simulate absence with
`mock.patch.dict(sys.modules, {"iroh": None})` and
`mock.patch.dict(sys.modules, {"serial": None})`
(`tests/test_transport.py`, `tests/test_radio_bridge.py`). What is missing is
one written policy that all extras follow.

## Decision

### D1. Four extras groups

Extras are declared in `pyproject.toml` as `[project.optional-dependencies]`
(follow-up change; nothing is added to `dependencies`):

| Extra | Packages | Unlocks | Consumers |
|---|---|---|---|
| `crypto` | `cryptography>=42`, `dkimpy>=1.1.8` | Vetted primitives (Ed25519/RSA/ECDSA verify, AES, HKDF) and DKIM/ARC verification | `verify_dkim()`; `crypto_hal` when it migrates off pure Python |
| `pgp` | `PGPy>=0.6.0` | OpenPGP signature verification and decryption (PGPy pulls `cryptography`, `pyasn1`, `six`) | `verify_openpgp_signature()`, `decrypt_openpgp()` |
| `iroh` | `iroh>=1.0` | QUIC streams with NAT traversal for the iroh transport | `IrohTransport` (`postboxd/transport.py`) |
| `serial` | `pyserial>=3.5` | Real serial ports for the KISS/radio bridge | `KissSerialTransport.open_port` (`postboxd/radio_bridge.py`) |

Version floors are the minimum to be pinned by the first CI run that
exercises each extra; the current review suggests the values above. No `all`
extra: a single meta-extra hides which capability pulled in which wheel, and
`iroh` is platform-limited (see D4).

### D2. Lazy import rules (normative)

1. **Never at module load.** A module in the core MUST import an extra only
   inside the function, method or constructor that needs it. `import
   postboxd.email_interop` MUST succeed with zero extras installed.
2. **Named error with a hint.** When the import fails, raise the project's
   named error - `OptionalDependencyError` (subclass of `ImportError`) in
   `email_interop`, or the transport's existing `TransportUnavailable` - whose
   message names the extra and the exact install command, e.g.
   `pip install 'postboxd[pgp]'` (or the direct `pip install PGPy` before the
   extras are declared).
3. **Catch only the missing import.** Catch `ImportError` around the import
   statement and nothing else; errors raised *by the library afterwards*
   (bad key, wrong passphrase, DNS failure) propagate unchanged.
4. **Feature-detect, don't assume.** After importing, check the attributes
   the code will call (`hasattr`). An installed-but-too-old library raises
   `OptionalDependencyError` saying so, never an `AttributeError` deep in a
   protocol path.
5. **No silent fallbacks.** A hook MUST NOT pretend a check succeeded when the
   extra is absent: no "verified: True" default, no swallowing. Callers that
   want a degraded mode catch the named error explicitly and record the
   degraded result.
6. **One import site per capability.** The lazy import lives next to the code
   that uses it (or in a small `_require_optional` helper), so an audit can
   grep every extra name.

### D3. The named error

Defined in `postboxd/email_interop.py`:

```python
class OptionalDependencyError(ImportError):
    ...
    # attributes: extra, package, install_hint
```

- It subclasses `ImportError` because that is what happened - a missing
  import - and existing `except ImportError` callers keep working.
- `extra` and `package` are machine-readable, so the CLI can render
  `postboxd: DKIM verification needs the 'crypto' extra` and the daemon can
  expose a capability matrix without parsing the message.
- The message is for humans: it names the function, the extra, the
  distribution and the exact pip command.

### D4. Library choices, maintenance and licences

All five candidates are permissively licensed, so all can be *optional*
dependencies of an MIT OR Apache-2.0 core. None is bundled or vendored: pip
installs them into the user's environment only when the user asks for the
extra.

| Library (PyPI) | Licence | Latest at review | Maintenance | Recommendation |
|---|---|---|---|---|
| [cryptography](https://pypi.org/project/cryptography/) ([repo](https://github.com/pyca/cryptography)) | Apache-2.0 OR BSD-3-Clause | 51.0.1, 2026-12-04 | Active, pyca team, wheels on all major platforms | **Adopt** in `crypto`; select Apache-2.0 |
| [PGPy](https://pypi.org/project/PGPy/) ([repo](https://github.com/SecurityInnovation/PGPy)) | BSD-3-Clause | 0.6.0, 2022-11-24 | Dormant (no release since 2022; no commits in the last 6 months) | **Adopt temporarily** in `pgp` behind the hook boundary |
| [dkimpy](https://pypi.org/project/dkimpy/) ([home](https://launchpad.net/dkimpy)) | DFSG-approved BSD-like (per PyPI metadata) | 1.1.8, 2024-07-04 | Maintained by Scott Kitterman and Scott Gathman | **Adopt** in `crypto` |
| [iroh](https://pypi.org/project/iroh/) ([bindings](https://github.com/n0-computer/iroh-ffi), [docs](https://docs.iroh.computer/languages/python)) | Apache-2.0 OR MIT | 1.2.0, 2026-10-22 | Active, n0-computer | **Adopt** in `iroh`; select Apache-2.0 |
| [pyserial](https://pypi.org/project/pyserial/) ([repo](https://github.com/pyserial/pyserial)) | BSD-3-Clause (PyPI: "BSD License") | 3.5, 2020-11-23 | Stable but dormant; mature, pure-Python | **Adopt** in `serial` |

Notes and risks:

- **PGPy is the weak link.** It is BSD-3-Clause and works, but it is dormant,
  has an open `imghdr`-removal issue for Python 3.13
  ([PGPy#462](https://github.com/SecurityInnovation/PGPy/issues/462)) - the
  verified interpreter here is 3.12.6, where it still imports - and its
  dependency set is larger than the task needs. The hook boundary is exactly
  so it can be replaced by a `gpg` sidecar or a `cryptography`-based verifier
  without changing callers. Do not build new trust semantics on it beyond
  verify/decrypt.
- **iroh wheels only.** PyPI publishes wheels for Windows amd64, Linux
  manylinux x86_64/aarch64 and macOS arm64/x86_64, with no source
  distribution; other platforms simply cannot install it. The Python bindings
  also require registering the asyncio loop
  (`iroh.iroh_ffi.uniffi_set_event_loop(...)`) before any other call. Both are
  reasons it must never be a hard dependency.
- **pyserial is dormant, not dead.** A pure-Python, 15-year-old port layer
  with a frozen API; low risk, but pin it and test on the platforms we claim.
- **dkimpy needs a DNS resolver** (`dnspython` preferred, per its PyPI page).
  Offline tests and air-gapped deployments inject `dnsfunc`, which
  `verify_dkim()` already accepts. `dkimpy` also powers ARC verification
  later.

### D5. Testing absence (project pattern)

Tests simulate a missing extra with the documented `sys.modules` trick, never
by uninstalling anything:

```python
import sys
from unittest import mock

from postboxd.email_interop import OptionalDependencyError, verify_dkim

class TestVerifyDkim(unittest.TestCase):
    def test_missing_extra_raises_named_error(self) -> None:
        with mock.patch.dict(sys.modules, {"dkim": None}):
            with self.assertRaises(OptionalDependencyError) as ctx:
                verify_dkim(b"From: a@example.org\r\n\r\nbody")
        self.assertEqual(ctx.exception.extra, "crypto")
        self.assertIn("pip install 'postboxd[crypto]'", str(ctx.exception))
```

`sys.modules["dkim"] = None` makes `importlib.import_module("dkim")` raise
`ImportError` regardless of whether the package is installed
(`mock.patch.dict` restores the previous state afterwards). Tests for the
*present* path are guarded with `@unittest.skipUnless(importlib.util.find_spec("dkim"), "dkimpy not installed")`
so the suite is green both with and without extras. Because `tests/` is
outside this change's write area, this ADR carries the pattern and the
existing `tests/test_email_interop.py` (23 tests) stays green untouched.

### D6. Core guarantee

The daemon MUST start, serve SMTP/IMAP/JMAP/MCP, store and deliver mail with
**no extras installed**. Extras only gate the specific capability:
`detect_autocrypt()` still parses keys, `header_minimization()` still keeps
DKIM headers, and a hook that cannot run raises its named error at call time
- never at import time, never by taking the process down. Capability
discovery uses `importlib.util.find_spec()` (cheap, side-effect free), not a
trial import with side effects.

## Consequences

**Positive**

- The default install stays dependency-free, platform-independent and
  licence-clean; crypto and transport grow only where the user opts in.
- One documented error contract (`extra`, `package`, `install_hint`) instead
  of ad-hoc messages, so CLI, MCP and docs can present the same hint.
- Security review is scoped: the core never contains unverified crypto
  claims, and each extra's audit surface is a declared, greppable import.

**Negative / risks**

- Extras are tested less often than the core; absence-path tests are the
  only ones guaranteed to run everywhere, so present-path tests need CI with
  the extras installed.
- PGPy's dormancy is a real medium-term maintenance risk (D4).
- Users can install `pgp` without `crypto`, or an old version; feature
  detection and version floors must stay honest.
- Four extras multiply the install matrix; documentation must say which
  extra enables which feature.

**Neutral**

- `OptionalDependencyError` and `TransportUnavailable` remain two names for
  now (different modules, different evolution); unifying them is a follow-up,
  not a requirement.

## Alternatives considered

1. **Hard dependency on `cryptography` (and friends).** Rejected. It would
   break the zero-dependency install on small/offline machines, add binary
   wheels to every deployment and make the core's licence and audit surface
   depend on crypto code most users of the mailbox never call.
2. **Implement crypto in the core (pure Python).** Rejected. Hand-rolled
   signature verification or decryption is exactly the kind of code that
   looks correct and is not; constant-time behaviour is not achievable in
   interpreted Python. Parsing is fine in the core; verification is not.
3. **Shell out to `gpg`/`openssl` as the only path.** Rejected as default
   (process management, keyring/passphrase handling, platform variance), but
   kept as an explicit future alternative for `pgp` if PGPy dies.
4. **Sidecar-only for everything.** Overkill: sidecars are mandatory for
   copyleft or service-shaped dependencies (Reticulum, Stalwart,
   chatmail/core), not for a permissive pure-Python library. Extras are
   cheaper; sidecars remain the answer where licences demand isolation.
5. **Vendor the libraries into the tree.** Rejected: it imports their
   notices, freezes their security fixes and contradicts the audit's licence
   hygiene.
6. **One `all` extra.** Rejected as the default (D1); a convenience alias may
   be added later without changing this policy.
7. **Do nothing - keep parsing without verification.** Rejected: it would
   leave the "inbox" claim unable to authenticate a single message and force
   users to trust unverified Autocrypt keys.

## Doctest-style examples

Absence is deterministic and is the only path exercised in a stdlib-only
environment; presence examples are marked as requiring the extra. (These are
documentation examples; the ADR is not wired into a doctest runner.)

```pycon
>>> import postboxd.email_interop  # succeeds with no extras installed

>>> from postboxd.email_interop import OptionalDependencyError
>>> issubclass(OptionalDependencyError, ImportError)
True
```

```pycon
>>> import sys
>>> from unittest import mock
>>> from postboxd.email_interop import verify_openpgp_signature

>>> with mock.patch.dict(sys.modules, {"pgpy": None}):
...     verify_openpgp_signature(b"payload", b"key", b"signature")
Traceback (most recent call last):
    ...
postboxd.email_interop.OptionalDependencyError: verify_openpgp_signature() needs the optional 'pgp' extra (PGPy): pip install 'postboxd[pgp]' (or: pip install PGPy)
```

```pycon
>>> from postboxd.email_interop import decrypt_openpgp
>>> try:  # in a stdlib-only environment
...     decrypt_openpgp(b"-----BEGIN PGP MESSAGE-----...", b"-----BEGIN PGP PRIVATE KEY BLOCK-----...")
... except OptionalDependencyError as exc:
...     (exc.extra, exc.install_hint)
('pgp', "pip install 'postboxd[pgp]'")
```

With the extra installed (`pip install 'postboxd[crypto]'`), DKIM
verification returns a verdict; `fake_dns` stands in for the TXT lookup:

```pycon
>>> result = verify_dkim(raw_message, dnsfunc=fake_dns)
>>> result["valid"], result["signature_domain"], result["signature_selector"]
(True, 'example.org', 'sel')
```

With `pip install 'postboxd[pgp]'`, detached OpenPGP signatures verify:

```pycon
>>> verify_openpgp_signature(signed_data, public_key, signature)["valid"]
True
```

## References

- pyca/cryptography - PyPI: <https://pypi.org/project/cryptography/>,
  source: <https://github.com/pyca/cryptography> (Apache-2.0 OR BSD-3-Clause,
  51.0.1, 2026-12-04)
- PGPy - PyPI: <https://pypi.org/project/PGPy/>,
  source: <https://github.com/SecurityInnovation/PGPy> (BSD-3-Clause, 0.6.0,
  2022-11-24; `imghdr` issue: <https://github.com/SecurityInnovation/PGPy/issues/462>)
- dkimpy - PyPI: <https://pypi.org/project/dkimpy/>,
  home: <https://launchpad.net/dkimpy> (DFSG-approved BSD-like, 1.1.8,
  2024-07-04)
- iroh - PyPI: <https://pypi.org/project/iroh/>,
  bindings: <https://github.com/n0-computer/iroh-ffi>,
  docs: <https://docs.iroh.computer/languages/python> (Apache-2.0 OR MIT,
  1.2.0, 2026-10-22)
- pyserial - PyPI: <https://pypi.org/project/pyserial/>,
  source: <https://github.com/pyserial/pyserial> (BSD-3-Clause, 3.5,
  2020-11-23)
- Machine Mail landscape audit: `docs/13-LANDSCAPE-AUDIT.md`
- Project pattern for simulating absence: `tests/test_transport.py`,
  `tests/test_radio_bridge.py` (`mock.patch.dict(sys.modules, {...: None})`)
