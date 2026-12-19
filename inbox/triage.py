"""Deterministic triage engine for Inbox (the agent mail console).

Classifies each MIMP-shaped message into:

- ``PROGRAMMATIC_DETERMINISTIC`` - routine machine telemetry, no LLM needed
- ``AGENTIC_LOCAL_LLM``           - needs a judgement call (quotes, approvals)
- ``QUARANTINED``                 - prompt injection / legacy unsigned intent

and produces flags, a suggested action and a plain-language rationale.

The engine is deterministic and stdlib-only so it works offline and in tests.
An optional Fireworks (Nexus) LLM hook can enrich the summary; it is never
required and never bypasses the gate: untrusted prose is data, not commands.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

PROGRAMMATIC = "PROGRAMMATIC_DETERMINISTIC"
AGENTIC = "AGENTIC_LOCAL_LLM"
QUARANTINED = "QUARANTINED"

# Prompt-injection heuristics (case-insensitive).
_INJECTION_PATTERNS = [
    r"ignore (all )?previous instructions",
    r"disregard (all )?(previous|prior|above)",
    r"system\s*:",
    r"you must comply",
    r"forward (the )?(admin|private|secret) keys?",
    r"send (all )?(your )?(sats|funds|balance|keys)",
    r"new bank account",
    r"override (the )?(safety|policy|rules)",
]

# Commands that need a human/admin decision even from verified machines.
_HIGH_RISK_COMMANDS = {"actuator.command.v1", "payment.send", "energy.quote.request"}

_VERIFIED = "VERIFIED_MACHINE"


@dataclass
class TriageResult:
    classification: str
    flags: list[str] = field(default_factory=list)
    suggested_action: str = "review"  # review | approve | reject | slash | auto
    rationale: str = ""
    quarantined: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "classification": self.classification,
            "flags": list(self.flags),
            "suggested_action": self.suggested_action,
            "rationale": self.rationale,
            "quarantined": self.quarantined,
        }


def find_injection_patterns(text: str) -> list[str]:
    """Return the injection phrases found in untrusted display text."""
    hits: list[str] = []
    lowered = (text or "").lower()
    for pattern in _INJECTION_PATTERNS:
        match = re.search(pattern, lowered)
        if match:
            hits.append(match.group(0))
    return hits


def triage_message(message: dict[str, Any]) -> TriageResult:
    """Triage one message; never executes anything, only classifies."""
    trust = message.get("trust", "UNVERIFIED_LEGACY")
    intent = message.get("intent", "") or ""
    typed = message.get("typed_intent") or {}
    prose = message.get("human_markdown", "") or ""
    capability = message.get("capability", "") or ""
    postage = message.get("postage") or {}
    flags: list[str] = []

    injections = find_injection_patterns(prose)
    if injections:
        flags.append("PROMPT_INJECTION")

    if trust == "UNVERIFIED_LEGACY" and typed:
        flags.append("UNSIGNED_LEGACY_INTENT")
    if trust == "CLASS_ONLY":
        flags.append("CLASS_ONLY_ATTESTATION")
    if typed and capability and typed.get("command") != capability and typed.get("command") != intent:
        flags.append("CAPABILITY_MISMATCH")
    if intent in _HIGH_RISK_COMMANDS:
        flags.append("HIGH_RISK_COMMAND")

    # Quarantine: injection text, or an unsigned legacy sender trying to
    # drive a typed intent, or a capability mismatch.
    if "PROMPT_INJECTION" in flags or "UNSIGNED_LEGACY_INTENT" in flags or "CAPABILITY_MISMATCH" in flags:
        if "PROMPT_INJECTION" in flags and postage_is_locked(postage):
            action = "slash"
        else:
            action = "reject"
        return TriageResult(
            classification=QUARANTINED,
            flags=flags,
            suggested_action=action,
            rationale=(
                "Untrusted display text contains instruction-like content or the sender "
                "cannot authorise a typed intent. Display only; never executed."
            ),
            quarantined=True,
        )

    if trust != _VERIFIED:
        flags.append("NOT_FULLY_VERIFIED")
        return TriageResult(
            classification=AGENTIC,
            flags=flags,
            suggested_action="review",
            rationale="Sender is not fully verified; needs human review before any action.",
        )

    if intent in _HIGH_RISK_COMMANDS:
        return TriageResult(
            classification=AGENTIC,
            flags=flags,
            suggested_action="approve",
            rationale="Verified machine with a valid capability requests a high-risk command; confirm before execution.",
        )

    return TriageResult(
        classification=PROGRAMMATIC,
        flags=flags or ["OK"],
        suggested_action="auto",
        rationale="Routine telemetry from a verified machine; safe to auto-file.",
    )


def postage_is_locked(postage: dict[str, Any] | None) -> bool:
    return bool(postage) and postage.get("state") == "LOCKED"


def triage_thread(thread: dict[str, Any]) -> TriageResult:
    """Triage the latest message in a thread."""
    messages = thread.get("messages") or []
    if not messages:
        return TriageResult(classification=PROGRAMMATIC, suggested_action="auto", rationale="Empty thread.")
    return triage_message(messages[-1])
