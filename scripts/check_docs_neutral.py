#!/usr/bin/env python3
"""Public-doc neutrality gate for Machine Mail (ROADMAP E10-05).

Scans the public documentation set for vocabulary that does not belong in a
public repository: internal-only process words ("owner-gated", "hackathon",
"private repo", ...), internal host and path names ("dirgha-server",
`C:\\Users`, ...), and named third-party products that the project must not
advertise.

    python scripts/check_docs_neutral.py
    python scripts/check_docs_neutral.py --json
    python scripts/check_docs_neutral.py --paths path/to/extra.md some/dir

Exit status is non-zero when a finding is left after the context allowlist is
applied. The allowlist is deliberately narrow and reviewable:

* **Canonical citations.** A line that carries the canonical repository slug
  (for example the permissively licensed project whose design tokens are
  credited in ``NOTICE``) is attribution, not marketing; it is allowed only
  when the slug itself appears. The bare product name anywhere else is still a
  finding.
* **Reference URLs.** A line that links the product's own site is a citation,
  not a recommendation.
* **Generic engineering nouns.** A word that is also an ordinary English noun
  is allowed only inside a described, explicit phrase (see
  ``ALLOWED_CONTEXT``), never as a blanket exemption.
* **Ambiguous substrings.** Terms are matched on word boundaries, so
  "private key", "service worker" and "SMTP submission" never trip the
  "private repo" / "submission" families.
* **Operator command examples.** A local absolute path (`C:\\Users\\...`,
  `D:\\Projects\\...`) inside a fenced code block is a runnable example for the
  reader's own machine, not a claim about our host. It is reported as
  *allowed* (visible in the JSON ``allowed`` list) instead of failing the
  gate; the same path in prose is still a finding, and the placeholder style
  (`C:\\Users\\you`) is preferred when those examples are next rewritten.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

#: Public documents that must read as neutral, shipped documentation.
PUBLIC_FILES = (
    "README.md",
    "llms.txt",
    "AGENTS.md",
    "CITATION.cff",
    "NOTICE",
    "RELEASE.md",
    "CHANGELOG.md",
    "DEMO_RUNBOOK.md",
    "SECURITY.md",
    "ROADMAP.md",
    "CONTRIBUTING.md",
)

#: Globs (relative to the repo root) for the rest of the public doc set.
PUBLIC_GLOBS = (
    "docs/*.md",
    "paper/README.md",
    "paper/paper.md",
    "skills/**/*.md",
)

#: Data files that are evidence, not prose.
EXCLUDED_NAMES = frozenset({"claim-evidence-map.tsv"})


def _term(pattern: str, *, flags: int = re.IGNORECASE) -> re.Pattern[str]:
    return re.compile(pattern, flags)


#: (label reported to the operator, compiled pattern). Word-boundary matching
#: keeps ordinary English ("private key", "service worker") out of the net.
TERMS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("owner-gated", _term(r"owner-gated")),
    ("owner approval", _term(r"owner\s+approval")),
    ("hackathon", _term(r"\bhackathons?\b")),
    ("buildathon", _term(r"\bbuildathons?\b")),
    ("Fireworks", _term(r"\bfireworks\b")),
    ("Nexus", _term(r"\bnexus\b")),
    ("AgentMail", _term(r"\bagentmail\b")),
    ("SendGrid", _term(r"\bsendgrid\b")),
    ("Resend", _term(r"\bresend\b")),
    ("Mail-0", _term(r"\bmail-0\b")),
    ("ralph", _term(r"\bralph\b")),
    ("orchestrator", _term(r"\borchestrator\b")),
    ("dirgha-server", _term(r"\bdirgha-server\b")),
    ("repository is private", _term(r"repository\s+is\s+private")),
    ("repository: private", _term(r"repository\s*:\s*private")),
    ("private repo", _term(r"\bprivate\s+repo(?:sitory)?\b")),
    ("before upload", _term(r"\bbefore\s+upload(?:ing)?\b")),
    ("secrets\\zenodo", _term(r"secrets[\\/]+zenodo")),
    ("C:\\Users", _term(r"\bc:\\+users\b")),
    ("D:\\Projects", _term(r"\bd:\\+projects\b")),
)

#: Terms that a fenced operator command example may legitimately contain.
LOCAL_PATH_TERMS = frozenset({"C:\\Users", "D:\\Projects"})

#: Per-term allow rules. Each entry suppresses a finding only when the line
#: also matches one of the listed patterns; everything else stays a finding.
ALLOWED_CONTEXT: dict[str, tuple[re.Pattern[str], ...]] = {
    # Design-token attribution: the canonical slug is the citation, the bare
    # product name is what we refuse to advertise.
    "Mail-0": (
        _term(r"mail-0/zero"),
        _term(r"github\.com/mail-0/zero"),
    ),
    "AgentMail": (_term(r"\bagentmail\.to\b"),),
    # Capability label for timer/service recipes: an ordinary engineering noun
    # here, not the internal lane alias.
    "orchestrator": (_term(r"orchestrator\s*/\s*session"),),
}


def public_documents(root: Path) -> list[Path]:
    """Return the existing public documents under ``root``, sorted, deduplicated."""
    paths: list[Path] = []
    for name in PUBLIC_FILES:
        candidate = root / name
        if candidate.is_file() and candidate.name not in EXCLUDED_NAMES:
            paths.append(candidate)
    for pattern in PUBLIC_GLOBS:
        for candidate in sorted(root.glob(pattern)):
            if candidate.is_file() and candidate.name not in EXCLUDED_NAMES:
                paths.append(candidate)
    seen: set[Path] = set()
    unique: list[Path] = []
    for path in paths:
        resolved = path.resolve()
        if resolved not in seen:
            seen.add(resolved)
            unique.append(path)
    return unique


def _expand_extra(paths: list[str], root: Path) -> list[Path]:
    """Expand ``--paths`` arguments: files as given, directories as ``*.md``."""
    found: list[Path] = []
    for raw in paths:
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = (root / candidate) if (root / candidate).exists() else candidate
        if candidate.is_dir():
            found.extend(sorted(candidate.rglob("*.md")))
        elif candidate.is_file():
            found.append(candidate)
        elif any(ch in raw for ch in "*?["):
            found.extend(sorted(root.glob(raw)))
    return found


def _is_allowed(term: str, line: str) -> bool:
    rules = ALLOWED_CONTEXT.get(term)
    if not rules:
        return False
    return any(rule.search(line) for rule in rules)


def scan(path: Path, root: Path) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    """Return ``(findings, allowed)`` for one file.

    ``path`` is reported relative to ``root``. ``allowed`` records matches that
    a documented allow rule excused, so nothing silently disappears.
    """
    findings: list[dict[str, object]] = []
    allowed: list[dict[str, object]] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:  # unreadable file is a finding of its own
        return [{"path": str(path), "line": 0, "term": "unreadable",
                 "text": f"{exc.__class__.__name__}: {exc}"}], []
    try:
        display = path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        display = path.as_posix()
    in_fence = False
    for lineno, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        for term, pattern in TERMS:
            if not pattern.search(line):
                continue
            record = {
                "path": display,
                "line": lineno,
                "term": term,
                "text": line.strip()[:160],
            }
            if _is_allowed(term, line):
                allowed.append({**record, "reason": "documented allow rule"})
            elif term in LOCAL_PATH_TERMS and in_fence:
                allowed.append({**record, "reason": "local path in a command example"})
            else:
                findings.append(record)
    return findings, allowed


def run(root: Path = REPO_ROOT, extra: list[str] | None = None) -> tuple[int, dict[str, object]]:
    documents = public_documents(root)
    documents.extend(_expand_extra(extra or [], root))
    seen: set[Path] = set()
    findings: list[dict[str, object]] = []
    allowed: list[dict[str, object]] = []
    scanned: list[str] = []
    for path in documents:
        resolved = path.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        scanned.append(path.as_posix())
        found, excused = scan(path, root)
        findings.extend(found)
        allowed.extend(excused)
    report: dict[str, object] = {
        "root": root.as_posix(),
        "files": len(scanned),
        "scanned": scanned,
        "findings": findings,
        "allowed": allowed,
        "ok": not findings,
    }
    return (0 if not findings else 1), report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=REPO_ROOT,
                        help="repository root to scan (default: this checkout)")
    parser.add_argument("--paths", nargs="*", default=[], metavar="PATH",
                        help="extra files, directories or globs to scan")
    parser.add_argument("--json", action="store_true", help="emit a JSON report")
    args = parser.parse_args(argv)

    code, report = run(args.root, args.paths)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
        return code

    findings = report["findings"]
    allowed = report["allowed"]
    if not findings:
        note = f" ({len(allowed)} documented allowance(s))" if allowed else ""
        print(f"docs neutral OK: {report['files']} public documents, 0 findings{note}")
        for entry in allowed:  # type: ignore[union-attr]
            print(f"  allowed {entry['path']}:{entry['line']}:{entry['term']} ({entry['reason']})")
        return 0
    for finding in findings:  # type: ignore[union-attr]
        print(f"{finding['path']}:{finding['line']}:{finding['term']}: {finding['text']}")
    print(
        f"docs neutral FAILED: {len(findings)} finding(s) in {report['files']} documents",
        file=sys.stderr,
    )
    return code


if __name__ == "__main__":
    raise SystemExit(main())
