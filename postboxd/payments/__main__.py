"""``python -m postboxd.payments`` - offline dry run of the settlement flow.

Default is a full Cashu + Abundance settlement plan against in-memory fakes:
no sockets, no funds. ``--mainnet`` only relabels the target network and
prints the loud warning; live runs are a documented manual step.
"""

from __future__ import annotations

import argparse
import json

from .settlement import MAINNET_WARNING, run_dry_run


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m postboxd.payments",
        description="Dry-run Cashu postage + Abundance HODL settlement (no network).",
    )
    parser.add_argument(
        "--amount-sats", type=int, default=64, help="order amount in sats (default 64)"
    )
    parser.add_argument(
        "--mainnet",
        action="store_true",
        help="target mainnet settings (prints a loud warning; no funds move in a dry run)",
    )
    parser.add_argument("--json", action="store_true", help="machine-readable report")
    args = parser.parse_args(argv)

    if args.mainnet:
        print("!" * 78)
        print(MAINNET_WARNING)
        print("!" * 78)
    report = run_dry_run(amount_sats=args.amount_sats, mainnet=args.mainnet)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    else:
        print(report.render())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
