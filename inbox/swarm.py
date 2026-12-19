"""Avatar swarm triage for Inbox.

Ported from Dirgha's relay/swarm design (docs/architecture/AVATARS-RELAYS.md):
each **leg** is an independent, bounded proposal from one Avatar slot; a
host-side evaluator scores every proposal against the deterministic policy
(triage), and only the best proposal is promoted. The swarm never executes a
message - it only proposes a verdict for the human gate.
"""
from __future__ import annotations

from typing import Any

from .avatars import Avatar
from .triage import triage_message

PROMOTE_THRESHOLD = 70.0


def _propose(avatar: Avatar, message: dict[str, Any], tri: Any) -> dict[str, Any]:
    """Deterministic proposal per Avatar role (no network, no side effects)."""
    trust = message.get("trust", "UNVERIFIED_LEGACY")
    intent = message.get("intent", "") or ""
    quarantined = tri.quarantined
    suggested = tri.suggested_action

    if avatar.role == "triage-specialist":
        return {"action": suggested, "confidence": 0.9 if tri.classification == "PROGRAMMATIC_DETERMINISTIC" else 0.75,
                "rationale": f"policy triage says {suggested} ({tri.classification})"}
    if avatar.role == "security-reviewer":
        if quarantined:
            action = "slash" if suggested == "slash" else "reject"
            return {"action": action, "confidence": 0.95, "rationale": "quarantined content; protect the gate"}
        return {"action": "review", "confidence": 0.6, "rationale": "no injection signal found"}
    if avatar.role == "finance-approver":
        if intent in ("payment.send", "energy.quote.request"):
            if trust != "VERIFIED_MACHINE":
                return {"action": "reject", "confidence": 0.9, "rationale": "financial intent from unverified sender"}
            return {"action": "review", "confidence": 0.8, "rationale": "verified sender; confirm amount and payee"}
        return {"action": suggested, "confidence": 0.5, "rationale": "not a financial intent; defer to policy"}
    # operations
    if intent in ("actuator.command.v1", "telemetry.battery.v1", "telemetry.digest.v1"):
        if quarantined:
            return {"action": "reject", "confidence": 0.85, "rationale": "operations intent is quarantined"}
        return {"action": "approve" if trust == "VERIFIED_MACHINE" else "review", "confidence": 0.8,
                "rationale": "verified machine telemetry/actuator intent"}
    return {"action": suggested, "confidence": 0.55, "rationale": "default to policy"}


def _evaluate(proposal: dict[str, Any], tri: Any) -> float:
    """Host-side evaluator: agreement with deterministic policy + confidence."""
    score = 0.0
    if proposal["action"] == tri.suggested_action:
        score += 60.0
    score += proposal["confidence"] * 30.0
    if tri.quarantined and proposal["action"] == "approve":
        score -= 50.0  # hard penalty: never approve quarantined content
    return round(max(0.0, min(100.0, score)), 1)


def run_swarm(message: dict[str, Any], avatars: list[Avatar], max_legs: int = 3) -> dict[str, Any]:
    """Run one bounded swarm pass over the avatars (each = one leg)."""
    tri = triage_message(message)
    legs: list[dict[str, Any]] = []
    for slot, avatar in enumerate(avatars[: max(1, max_legs)]):
        proposal = _propose(avatar, message, tri)
        score = _evaluate(proposal, tri)
        legs.append({
            "leg": slot + 1,
            "avatar_id": avatar.id,
            "avatar_name": avatar.name,
            "colour": avatar.colour,
            "action": proposal["action"],
            "confidence": proposal["confidence"],
            "rationale": proposal["rationale"],
            "score": score,
            "promoted": False,
        })
    best = max(legs, key=lambda leg: leg["score"]) if legs else None
    status = "completed"
    if best is not None and best["score"] >= PROMOTE_THRESHOLD:
        best["promoted"] = True
        status = "target_hit"
    return {
        "status": status,
        "policy_action": tri.suggested_action,
        "policy_classification": tri.classification,
        "best": best,
        "legs": legs,
    }
