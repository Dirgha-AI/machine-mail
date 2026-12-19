# Contributing

Author: Salik Shah. Contributions are accepted under the same dual
MIT OR Apache-2.0 licence as the project (`LICENSE-MIT`, `LICENSE-APACHE`).

## Setup

- Python 3.11+ (developed on 3.12). **Zero runtime dependencies** — the
  package is stdlib-only by design (`pyproject.toml: dependencies = []`).
  Please keep it that way; propose new dependencies in an issue first.

## Run the tests

```powershell
py -m unittest discover -s tests -p "test_*.py" -v
```

All tests must pass before a change is merged. Tests spin up real loopback
SMTP/IMAP/HTTP servers on ephemeral ports.

## Ground rules

- **Claim only what you built.** If a transport is a framing model (BLE,
  LoRa, Iroh), say so in code, docs and PR text. No "production" claims
  without a test behind them.
- Keep the token-free core token-free: no mandatory chain/token
  dependency in `postboxd/`. Chain-specific adapters belong in separate
  optional packages.
- Security-relevant defaults stay safe: loopback binding, TLS verification
  on. Opt-outs must be explicit flags/env vars, documented in SECURITY.md.
- New notable behaviour needs a test in `tests/` in the same change.
