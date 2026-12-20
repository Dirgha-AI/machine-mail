"""Shared verification vocabulary: badge states, display semantics, Autocrypt cross-check.

One vocabulary for the web UI, MCP agents and tests. A badge is never colour-only:
every state always carries a word (``Verified``) and an icon (``✓``), and the
returned ``aria_label`` spells out both plus the reason for screen readers.
"""

from __future__ import annotations

from typing import Any

__all__ = [
    "BADGE_STATES",
    "badge_catalog",
    "cross_check_autocrypt",
    "normalize_fingerprint",
    "verification_badge",
]

#: Canonical badge states. ``tone`` maps to a CSS class in the inbox UI, but the
#: word and icon are the accessible signal; colour is decoration only.
BADGE_STATES: dict[str, dict[str, str]] = {
    "verified": {
        "word": "Verified",
        "icon": "✓",
        "tone": "ok",
        "description": "The key matches a signed key-transparency entry and all checks passed.",
    },
    "failed": {
        "word": "Failed",
        "icon": "✕",
        "tone": "bad",
        "description": "A check failed: key mismatch, bad signature or conflicting history.",
    },
    "unverified": {
        "word": "Unverified",
        "icon": "?",
        "tone": "muted",
        "description": "No trusted evidence yet: no pin, no proof or an untrusted issuer.",
    },
    "stale": {
        "word": "Stale",
        "icon": "◷",
        "tone": "warn",
        "description": "The evidence is too old or predates a newer tree head; re-check it.",
    },
}


def verification_badge(state: str, *, detail: str = "", source: str = "") -> dict[str, str]:
    """Return the display form of a badge state.

    Unknown states degrade to ``unverified`` (never to ``verified``). The result
    always includes ``word`` and ``icon``, a combined ``label`` (``"✓ Verified"``)
    and an ``aria_label`` that repeats the word and the reason.
    """
    key = state if state in BADGE_STATES else "unverified"
    spec = BADGE_STATES[key]
    label = f"{spec['icon']} {spec['word']}"
    reason = detail or spec["description"]
    return {
        "state": key,
        "word": spec["word"],
        "icon": spec["icon"],
        "tone": spec["tone"],
        "label": label,
        "description": spec["description"],
        "detail": detail,
        "source": source,
        "aria_label": f"{spec['word']}: {reason}",
    }


def badge_catalog() -> dict[str, dict[str, str]]:
    """All badge states in display form, for ``/api/verification`` and agents."""
    return {state: verification_badge(state) for state in BADGE_STATES}


def normalize_fingerprint(value: Any) -> str:
    """Uppercase hex without whitespace or separators; ``""`` for anything else."""
    if value is None:
        return ""
    return "".join(str(value).split()).replace(":", "").upper()


def cross_check_autocrypt(
    autocrypt: dict[str, Any] | None,
    kt_entry: dict[str, Any] | None,
) -> dict[str, Any]:
    """Cross-check a parsed Autocrypt key against a key-transparency entry.

    ``autocrypt`` is the dict from ``postboxd.email_interop.detect_autocrypt``
    (or None when the message has no Autocrypt header). ``kt_entry`` is the
    latest key-transparency entry for the address; it may carry an optional
    ``pgp_fingerprint`` field binding the OpenPGP key to the machine identity.

    Returns ``{state, matched, autocrypt_fingerprint, kt_fingerprint, flags,
    detail, badge}``. The state is:

      * ``verified`` - the fingerprints match and the address agrees;
      * ``failed`` - mismatch, address mismatch, revoked KT entry or a
        conflicting fingerprint;
      * ``unverified`` - nothing to compare (no header, unparseable key, no KT
        entry or no OpenPGP fingerprint in it).

    It never raises for malformed input: a broken Autocrypt header is metadata
    and must not take down the mail path.
    """
    flags: list[str] = []
    ac_fp = normalize_fingerprint((autocrypt or {}).get("fingerprint"))
    kt_fp = normalize_fingerprint((kt_entry or {}).get("pgp_fingerprint"))
    state = "unverified"
    detail = ""

    if autocrypt is None:
        flags.append("NO_AUTOCRYPT_HEADER")
        detail = "The message has no Autocrypt header."
    elif autocrypt.get("parse_error") or not ac_fp:
        flags.append("AUTOCRYPT_KEY_UNPARSEABLE")
        detail = f"The Autocrypt key could not be parsed: {autocrypt.get('parse_error') or 'no fingerprint'}."
    elif kt_entry is None:
        flags.append("NO_KT_ENTRY")
        detail = "No key-transparency entry exists for this address."
    elif kt_entry.get("op") == "revoke":
        state = "failed"
        flags.append("KT_ENTRY_REVOKED")
        detail = "The key-transparency entry for this address is revoked."
    elif not kt_fp:
        flags.append("NO_KT_FINGERPRINT")
        detail = "The key-transparency entry carries no OpenPGP fingerprint to compare."
    else:
        ac_addr = str(autocrypt.get("addr") or "").strip().lower()
        kt_addr = str(kt_entry.get("address") or "").strip().lower()
        if ac_addr and kt_addr and ac_addr != kt_addr:
            state = "failed"
            flags.append("AUTOCRYPT_ADDRESS_MISMATCH")
            detail = f"Autocrypt claims {ac_addr}, the KT entry is for {kt_addr}."
        elif ac_fp != kt_fp:
            state = "failed"
            flags.append("AUTOCRYPT_FINGERPRINT_MISMATCH")
            detail = "The Autocrypt key fingerprint does not match the key-transparency entry."
        else:
            state = "verified"
            detail = "The Autocrypt key fingerprint matches the key-transparency entry."

    return {
        "state": state,
        "matched": state == "verified",
        "autocrypt_fingerprint": ac_fp or None,
        "kt_fingerprint": kt_fp or None,
        "flags": flags,
        "detail": detail,
        "badge": verification_badge(state, detail=detail, source="autocrypt"),
    }
