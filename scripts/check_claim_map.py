#!/usr/bin/env python3
"""Check that every public claim has live evidence.

The map is ``docs/claim-evidence-map.tsv`` (tab separated) with the columns::

    id  source  claim  evidence  status  notes

``evidence`` is a semicolon-separated list of references:

    test:<path>[::<Class>[.<test_name>]]   test file / class / test must exist
    code:<path>                            code path must exist
    doc:<path>                             document must exist

``status`` is one of ``mapped`` (evidence proves the claim), ``partial``
(evidence exists but does not fully prove the claim; ``notes`` says what is
missing) or ``gap`` (no evidence yet; ``evidence`` must be empty).

Exit status: 0 when the map is well formed and every reference resolves;
1 when a reference is missing, a row is malformed, or a ``mapped`` claim has
no evidence. Gaps are reported but do not fail the gate - they are the
honest backlog.
"""
from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path

COLUMNS = ["id", "source", "claim", "evidence", "status", "notes"]
STATUSES = {"mapped", "partial", "gap"}
REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MAP = REPO_ROOT / "docs" / "claim-evidence-map.tsv"


class MapError(Exception):
    pass


def _check_test_ref(root: Path, ref: str) -> None:
    spec = ref.split("::", 1)
    path = root / spec[0]
    if not path.is_file():
        raise MapError(f"test file not found: {spec[0]}")
    if len(spec) == 1:
        return
    selector = spec[1]
    text = path.read_text(encoding="utf-8")
    cls, _, method = selector.partition(".")
    if not cls or f"class {cls}" not in text:
        raise MapError(f"test class not found: {selector} in {spec[0]}")
    if method and f"def {method}(" not in text:
        raise MapError(f"test method not found: {selector} in {spec[0]}")


def check_map(path: Path = DEFAULT_MAP, root: Path = REPO_ROOT) -> dict[str, int]:
    """Validate the map; return status counts. Raises MapError on failure."""
    if not path.is_file():
        raise MapError(f"claim map not found: {path}")
    counts = {"mapped": 0, "partial": 0, "gap": 0}
    gaps: list[str] = []
    seen: set[str] = set()
    with path.open(newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f, delimiter="\t")
        if reader.fieldnames != COLUMNS:
            raise MapError(f"bad header {reader.fieldnames!r}; want {COLUMNS!r}")
        for lineno, row in enumerate(reader, start=2):
            if not any((v or "").strip() for v in row.values()):
                continue  # tolerate blank lines
            cid = (row["id"] or "").strip()
            status = (row["status"] or "").strip()
            evidence = (row["evidence"] or "").strip()
            notes = (row["notes"] or "").strip()
            if not cid:
                raise MapError(f"line {lineno}: missing id")
            if cid in seen:
                raise MapError(f"line {lineno}: duplicate id {cid}")
            seen.add(cid)
            claim = (row["claim"] or "").strip()
            source = (row["source"] or "").strip()
            if not claim:
                raise MapError(f"line {lineno} ({cid}): missing claim")
            if not source:
                raise MapError(f"line {lineno} ({cid}): missing source")
            if not (root / source).is_file():
                raise MapError(f"line {lineno} ({cid}): source file not found: {source}")
            if status not in STATUSES:
                raise MapError(f"line {lineno} ({cid}): bad status {status!r}")
            if status == "gap":
                if evidence:
                    raise MapError(f"line {lineno} ({cid}): gap rows must not carry evidence")
                if not notes:
                    raise MapError(f"line {lineno} ({cid}): gap rows need a reason in notes")
                gaps.append(f"{cid}: {row['claim']}")
            else:
                if not evidence:
                    raise MapError(f"line {lineno} ({cid}): {status} row without evidence")
                for ref in (r.strip() for r in evidence.split(";")):
                    if not ref:
                        continue
                    kind, _, target = ref.partition(":")
                    if kind == "test":
                        _check_test_ref(root, target)
                    elif kind in ("code", "doc"):
                        if not (root / target).exists():
                            raise MapError(f"line {lineno} ({cid}): {kind} path not found: {target}")
                    else:
                        raise MapError(f"line {lineno} ({cid}): unknown evidence kind {kind!r}")
                if status == "partial" and not notes:
                    raise MapError(f"line {lineno} ({cid}): partial rows need notes")
            counts[status] += 1
    return counts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--map", type=Path, default=DEFAULT_MAP)
    parser.add_argument("--root", type=Path, default=REPO_ROOT)
    args = parser.parse_args(argv)
    try:
        counts = check_map(args.map, args.root)
    except MapError as exc:
        print(f"claim map FAILED: {exc}", file=sys.stderr)
        return 1
    total = sum(counts.values())
    print(
        f"claim map OK: {total} claims "
        f"({counts['mapped']} mapped, {counts['partial']} partial, {counts['gap']} gaps)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
