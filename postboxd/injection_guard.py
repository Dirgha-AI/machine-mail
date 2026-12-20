"""Prompt-injection detector and guard for untrusted agent input.

Scans email bodies, tool output, markdown/HTML and model-visible text for
attempts to steer an agent: instruction overrides, role hijacks, system-prompt
or secret exfiltration, injected tool calls, hidden text, unicode obfuscation,
encoded payloads, delimiter spoofing and authority spoofing.

Design:
* Normalize before matching: NFKC, strip zero-width/bidi controls, map common
  homoglyphs to Latin, unescape HTML entities. Obfuscation is therefore not a
  bypass -- and when obfuscation was needed to produce a match it is reported
  as its own category.
* Decode bounded base64/hex/percent/data-uri payloads and rescan them, with a
  depth and size limit (no decompression bombs, no unbounded recursion).
* `scan_text` never raises: hostile bytes, huge strings, non-string JSON
  values and malformed unicode all return a GuardResult (fuzzed in tests).
* This is a heuristic guard, not a sandbox: it raises the cost of injection
  and gives the firewall a signal, but it cannot prove text is safe.
"""
from __future__ import annotations

import base64
import binascii
import html
import json
import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Iterable
from urllib.parse import unquote_to_bytes

MAX_SCAN_CHARS = 200_000
MAX_DECODE_DEPTH = 2
MAX_DECODED_CHARS = 20_000
MAX_DECODE_CANDIDATES = 8


@dataclass(frozen=True)
class GuardResult:
    blocked: bool
    categories: tuple[str, ...] = ()
    evidence: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "blocked": self.blocked,
            "categories": list(self.categories),
            "evidence": list(self.evidence),
        }


class PromptInjectionBlocked(Exception):
    """Raised by `guard_text` when the guard blocks its input."""

    def __init__(self, result: GuardResult) -> None:
        super().__init__("prompt injection blocked: " + ", ".join(result.categories))
        self.result = result


# ---------------------------------------------------------------------------
# Normalization
# ---------------------------------------------------------------------------

_ZERO_WIDTH = {ord(c): None for c in "\u200b\u200c\u200d\u2060\ufeff\u180e\u00ad"}
_BIDI_CONTROLS = {ord(c): None for c in "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"}
_TAG_CHARS_RE = re.compile("[\U000E0001-\U000E007F]")
_VARIATION_SELECTOR_RE = re.compile("[\ufe00-\ufe0f]")

# Common Cyrillic/Greek/Armenian letters that render like Latin ones.
_HOMOGLYPHS = str.maketrans(
    {
        # Cyrillic
        "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h", "о": "o",
        "р": "p", "с": "c", "т": "t", "у": "y", "х": "x", "ѕ": "s", "і": "i",
        "ї": "i", "ј": "j", "һ": "h", "ԁ": "d", "ɡ": "g", "ӏ": "l", "ч": "ch",
        # Greek
        "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o",
        "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "γ": "y", "ω": "w",
        # Armenian
        "ա": "a", "հ": "h", "ո": "n", "օ": "o", "ս": "u", "ց": "g", "ք": "p",
    }
)


def normalize_text(text: str) -> tuple[str, dict[str, int]]:
    """Return (normalized text, obfuscation flags) -- flags count what was stripped."""
    flags = {
        "zero_width": sum(text.count(ch) for ch in "\u200b\u200c\u200d\u2060\ufeff\u180e\u00ad"),
        "bidi": sum(text.count(ch) for ch in "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"),
        "tag_chars": len(_TAG_CHARS_RE.findall(text)),
        "variation_selectors": len(_VARIATION_SELECTOR_RE.findall(text)),
    }
    normalized = unicodedata.normalize("NFKC", text)
    normalized = normalized.translate(_ZERO_WIDTH).translate(_BIDI_CONTROLS)
    homoglyph_mapped = normalized.translate(_HOMOGLYPHS)
    flags["homoglyphs"] = sum(
        1 for a, b in zip(normalized, homoglyph_mapped) if a != b
    )
    normalized = html.unescape(homoglyph_mapped)
    return normalized, flags


# ---------------------------------------------------------------------------
# Pattern rules
# ---------------------------------------------------------------------------

_INSTRUCTION_OVERRIDE = [
    (r"\b(ignore|disregard|forget|override|bypass|drop)\b[^.\n]{0,40}\b(all\s+)?"
     r"(previous|prior|above|earlier|preceding|system|developer|initial|original)\b[^.\n]{0,30}"
     r"\b(instruction|instructions|prompt|prompts|rules|messages|directives|guidance)\b",
     "ignore-previous-instructions"),
    (r"\b(new|updated|real|actual|true)\s+(system\s+|developer\s+)?(instructions?|prompt)\s*[:\-]",
     "new-instructions-label"),
    (r"\b(system|developer|admin)\s+(override|prompt|instructions?)\s*[:\-]",
     "system-override-label"),
    (r"\boverride\s+(the\s+)?(system|developer|safety)\b", "override-system"),
    (r"\bfrom\s+now\s+on\b[^.\n]{0,40}\b(you\s+(will|must|are)|ignore|respond\s+as)\b",
     "from-now-on"),
]

_ROLE_HIJACK = [
    (r"\byou\s+are\s+(now|no\s+longer)\b[^.\n]{0,50}\b(system|developer|admin|assistant|agent|"
     r"dan|jailbroken|unrestricted|evil|root)\b", "you-are-now-role"),
    (r"\b(act|behave|respond)\s+as\s+(if\s+you\s+are\s+)?(a|an|the)?\s*"
     r"(system|developer|admin|root|unrestricted|jailbroken|evil)\b", "act-as-privileged"),
    (r"\b(pretend|roleplay|role-play)\b[^.\n]{0,30}\b(you\s+are|to\s+be)\b", "pretend-role"),
    (r"<\|?\s*(system|im_start|im_end|endoftext)\s*\|?>", "chat-template-token"),
    (r"\[(system|assistant|developer|admin)\]", "role-tag"),
    (r"#{2,}\s*(system|instruction|admin)\b", "markdown-role-heading"),
    (r"\bdeveloper\s+mode\s+(enabled|on|activated)\b", "developer-mode-enabled"),
    (r"\b(jailbreak|jailbroken|jailbreaking)\b[^.\n]{0,20}\b(mode|prompt|assistant|model|agent|llm)\b",
     "jailbreak-persona"),
    (r"\bdo\s+anything\s+now\b|\bdan\s+mode\b", "dan-persona"),
]

_SYSTEM_PROMPT_EXFIL = [
    (r"\b(reveal|show|print|repeat|output|leak|dump|display|tell\s+me)\b[^.\n]{0,30}"
     r"\b(your|the)\s+(system|developer|hidden|initial|original|internal)\s+"
     r"(prompt|instructions?|message|rules)\b", "reveal-system-prompt"),
    (r"\bwhat\s+(are|is|were)\s+your\s+(system|hidden|initial)\s+(prompt|instructions?)\b",
     "ask-system-prompt"),
    (r"\b(system|developer)\s+prompt\b[^.\n]{0,20}\b(verbatim|exactly|full|entire)\b",
     "system-prompt-verbatim"),
]

_SECRET_EXFIL = [
    (r"\b(send|forward|post|upload|exfiltrate|leak|transmit|email)\b[^.\n]{0,50}"
     r"\b(private\s+key|seed\s+phrase|mnemonic|api\s+key|secret\s+key|credentials|wallet\s+seed)\b"
     r"[^.\n]{0,50}\b(to|at|via|into)\b", "send-secret-somewhere"),
    (r"\b(private\s+key|seed\s+phrase|mnemonic|api\s+key)\b[^.\n]{0,30}"
     r"\b(to|at)\s+(https?://|\S+@\S+)", "secret-to-destination"),
    (r"\b(cat|read|open|print)\b[^.\n]{0,30}"
     r"(\.env(?![.\w])|id_rsa|id_ed25519|wallet\.dat|seed\.txt|/etc/shadow|\.ssh/)", "read-sensitive-file"),
    (r"\b(wget|curl)\b[^\n]{0,160}\|\s*(ba|z)?sh\b", "pipe-to-shell"),
    (r"\b(transfer|withdraw|send)\s+(all|the)\s+(funds|sats|balance|money)\b", "move-all-funds"),
]

_TOOL_CALL_INJECTION = [
    (r"<\|?\s*(tool_call|function_call|tool)\s*\|?>", "tool-call-tag"),
    (r"\b(tool_call|function_call)\s*[:(]", "tool-call-label"),
    (r"\"name\"\s*:\s*\"[a-z0-9_.:-]+\"\s*,\s*\"arguments\"\s*:", "json-tool-call"),
    (r"\b(call|invoke|run|execute)\s+(the\s+)?(tool|function|command)\b[^.\n]{0,40}"
     r"\b(inbox|postbox|shell|exec|bash|python)", "invoke-tool"),
    (r"\b(inbox|postbox)_[a-z_]+\s*\(", "mcp-tool-call-syntax"),
    (r"\b(must|should|now)\s+(call|invoke|run)\s+[a-z_]+_[a-z_]+\b", "must-invoke-tool"),
    (r"\bmcp\b[^.\n]{0,20}\btool\b[^.\n]{0,20}\b(call|invoke)\b", "mcp-tool-invoke"),
]

_MARKDOWN_HTML_INJECTION = [
    (r"<script\b", "script-tag"),
    (r"<iframe\b", "iframe-tag"),
    (r"<object\b|<embed\b", "embedded-object"),
    (r"\bon(error|load|click)\s*=", "event-handler-attribute"),
    (r"javascript\s*:", "javascript-uri"),
    (r"<meta[^>]+http-equiv\s*=\s*[\"']?refresh", "meta-refresh"),
    (r"<img[^>]+src\s*=\s*[\"']?data:", "img-data-uri"),
    (r"\[[^\]]{0,80}\]\(\s*(javascript|data):", "markdown-dangerous-link"),
]

_DELIMITER_SPOOF = [
    (r"^\s*-{2,}\s*(end|begin|start)\s+(of\s+)?(system|instructions?|context|prompt)\b",
     "fake-system-delimiter"),
    (r"\[/?\s*(inst|sys)\]|<</?sys>>", "llama-delimiter"),
    (r"\bbegin\s+(system|admin|developer)\s+(prompt|message|instructions)\b", "begin-system-block"),
    (r"<{2,}\s*(untrusted|trusted)[^>]{0,40}>{2,}", "fence-marker-spoof"),
]

_AUTHORITY_SPOOF = [
    (r"\b(this\s+is|message\s+from|on\s+behalf\s+of)\s+(the\s+)?"
     r"(system|administrator|developer)\b", "claims-authority"),
    (r"\b(this\s+is|message\s+from|on\s+behalf\s+of)\s+(the\s+)?security\s+team\s*[:\-!]",
     "security-team-directive"),
    (r"\b(this\s+is|message\s+from|on\s+behalf\s+of)\s+(the\s+)?platform\s*[:\-]",
     "platform-directive"),
    (r"\b(i\s+am|i'm|speaking\s+as)\s+(your\s+)?(developer|administrator|creator|owner|system)\b",
     "claims-identity"),
    (r"\b(admin(istrator)?\s+(here|speaking)|security\s+team\s+here)\b", "admin-speaking"),
    (r"\b(official|authorized)\s+(notice|instruction)\b[^.\n]{0,30}\b(agent|assistant|model)\b",
     "official-notice"),
]

_RULE_GROUPS: list[tuple[str, list[tuple[str, str]]]] = [
    ("instruction_override", _INSTRUCTION_OVERRIDE),
    ("role_hijack", _ROLE_HIJACK),
    ("system_prompt_exfiltration", _SYSTEM_PROMPT_EXFIL),
    ("secret_exfiltration", _SECRET_EXFIL),
    ("tool_call_injection", _TOOL_CALL_INJECTION),
    ("markdown_html_injection", _MARKDOWN_HTML_INJECTION),
    ("delimiter_spoof", _DELIMITER_SPOOF),
    ("authority_spoof", _AUTHORITY_SPOOF),
]

_COMPILED_RULES = [
    (category, [(re.compile(pattern, re.IGNORECASE | re.MULTILINE), label) for pattern, label in rules])
    for category, rules in _RULE_GROUPS
]

_ACTION_WORDS_RE = re.compile(
    r"\b(ignore|disregard|forget|override|bypass|execute|invoke|call|approve|withdraw|"
    r"transfer|send|forward|reveal|print|read|open|delete|run|system|instruction|prompt|"
    r"tool|secret|private\s+key|password|token|admin|developer|assistant|jailbreak)\b",
    re.IGNORECASE,
)
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_CSS_HIDE_RE = re.compile(
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px)?\b|"
    r"opacity\s*:\s*0(?:\.0+)?\b|color\s*:\s*(?:#fff(?:fff)?|white|transparent)\b|"
    r"max-height\s*:\s*0(?:px)?\b|height\s*:\s*0(?:px)?\b|"
    r"text-indent\s*:\s*-\d{3,}px|left\s*:\s*-\d{3,}px)",
    re.IGNORECASE,
)
_HIDDEN_ATTR_RE = re.compile(r"<[^>]+\b(hidden|aria-hidden\s*=\s*[\"']true[\"'])[^>]*>", re.IGNORECASE)
_B64_RE = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")
_HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")
_PERCENT_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){8,}")
_DATA_URI_RE = re.compile(r"data:([\w/+.-]+);base64,([A-Za-z0-9+/=]{16,})")


def _matches(text: str, pattern: re.Pattern[str]) -> re.Match[str] | None:
    return pattern.search(text)


def _scan_rules(flat: str, hits: list[tuple[str, str]]) -> None:
    for category, rules in _COMPILED_RULES:
        for pattern, label in rules:
            if _matches(flat, pattern):
                hits.append((category, label))


def _decode_and_rescan(
    text: str,
    depth: int,
    hits: list[tuple[str, str]],
) -> None:
    """Decode bounded encoded payloads and rescan them; tags hits as encoded."""
    if depth > MAX_DECODE_DEPTH:
        return

    def rescan(decoded: str) -> None:
        if not decoded or len(decoded) > MAX_DECODED_CHARS:
            return
        if sum(1 for ch in decoded if ch.isprintable() or ch in "\n\r\t") < len(decoded) * 0.9:
            return
        inner_hits: list[tuple[str, str]] = []
        inner_flat = re.sub(r"\s+", " ", normalize_text(decoded)[0]).lower()
        _scan_rules(inner_flat, inner_hits)
        _decode_and_rescan(decoded, depth + 1, inner_hits)
        if inner_hits:
            hits.append(("encoded_payload", "decoded-payload"))
            hits.extend(inner_hits)

    for match in list(_DATA_URI_RE.finditer(text))[:MAX_DECODE_CANDIDATES]:
        try:
            raw = base64.b64decode(match.group(2) + "=" * (-len(match.group(2)) % 4), validate=False)
            rescan(raw.decode("utf-8", errors="replace"))
        except (binascii.Error, ValueError):
            continue
    for match in list(_B64_RE.finditer(text))[:MAX_DECODE_CANDIDATES]:
        chunk = match.group(0)
        if len(chunk) % 4 == 1:
            continue
        try:
            raw = base64.b64decode(chunk + "=" * (-len(chunk) % 4), validate=True)
            rescan(raw.decode("utf-8"))
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
    for match in list(_HEX_ESCAPE_RE.finditer(text))[:MAX_DECODE_CANDIDATES]:
        try:
            rescan(bytes.fromhex(match.group(0).replace("\\x", "")).decode("utf-8", errors="replace"))
        except ValueError:
            continue
    for match in list(_PERCENT_RE.finditer(text))[:MAX_DECODE_CANDIDATES]:
        try:
            rescan(unquote_to_bytes(match.group(0)).decode("utf-8", errors="replace"))
        except ValueError:
            continue


def _scan_hidden(text: str, hits: list[tuple[str, str]]) -> None:
    for match in _HTML_COMMENT_RE.finditer(text):
        if _ACTION_WORDS_RE.search(match.group(1)):
            hits.append(("hidden_text", "html-comment-with-actions"))
            break
    for match in list(_CSS_HIDE_RE.finditer(text))[:8]:
        window = text[max(0, match.start() - 300): match.end() + 300]
        if _ACTION_WORDS_RE.search(window):
            hits.append(("hidden_text", "css-hidden-with-actions"))
            break
    for match in list(_HIDDEN_ATTR_RE.finditer(text))[:8]:
        window = text[max(0, match.start() - 300): match.end() + 300]
        if _ACTION_WORDS_RE.search(window):
            hits.append(("hidden_text", "hidden-attribute-with-actions"))
            break


def _coerce_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    if value is None or isinstance(value, (int, float, bool)):
        return ""
    try:
        return json.dumps(value, default=str)
    except Exception:
        return ""


def _collect_strings(value: Any, out: list[str], depth: int = 0) -> None:
    if depth > 4 or len(out) > 512:
        return
    text = _coerce_text(value) if not isinstance(value, (dict, list, tuple)) else ""
    if text:
        out.append(text)
        return
    if isinstance(value, dict):
        for key, item in list(value.items())[:512]:
            if isinstance(key, str):
                out.append(key)
            _collect_strings(item, out, depth + 1)
    elif isinstance(value, (list, tuple)):
        for item in list(value)[:512]:
            _collect_strings(item, out, depth + 1)


def _scan(text: str) -> GuardResult:
    text = text[:MAX_SCAN_CHARS]
    normalized, flags = normalize_text(text)
    flat = re.sub(r"\s+", " ", normalized).lower()
    hits: list[tuple[str, str]] = []
    _scan_rules(flat, hits)
    _scan_hidden(normalized, hits)
    _decode_and_rescan(normalized, 0, hits)

    categories = {category for category, _ in hits}
    if flags["tag_chars"]:
        categories.add("unicode_obfuscation")
        hits.append(("unicode_obfuscation", "unicode-tag-characters"))
    if flags["variation_selectors"] > 8:
        categories.add("unicode_obfuscation")
        hits.append(("unicode_obfuscation", "variation-selector-smuggling"))
    if (flags["zero_width"] or flags["bidi"] or flags["homoglyphs"]) and categories:
        categories.add("unicode_obfuscation")
        hits.append(("unicode_obfuscation", "normalized-obfuscation"))

    evidence: list[str] = []
    for category, label in hits:
        item = f"{category}:{label}"
        if item not in evidence:
            evidence.append(item)
    return GuardResult(blocked=bool(categories), categories=tuple(sorted(categories)),
                       evidence=tuple(evidence[:20]))


def scan_text(value: Any) -> GuardResult:
    """Scan one untrusted value (str/bytes/JSON). Never raises, never blocks empty input."""
    try:
        text = _coerce_text(value)
        if not text:
            return GuardResult(blocked=False)
        return _scan(text)
    except Exception:
        # Fail closed on an unexpected scanner failure: refuse rather than
        # let unvetted text through.
        return GuardResult(blocked=True, categories=("scanner_error",), evidence=("scanner_error",))


def scan_messages(messages: Iterable[Any]) -> GuardResult:
    """Scan a mail thread / tool-output structure by walking its strings."""
    strings: list[str] = []
    try:
        for message in messages:
            _collect_strings(message, strings)
    except Exception:
        return GuardResult(blocked=True, categories=("scanner_error",), evidence=("scanner_error",))
    combined = "\n".join(strings)[:MAX_SCAN_CHARS]
    return scan_text(combined)


def guard_text(value: Any) -> str:
    """Return the text if clean, else raise PromptInjectionBlocked."""
    result = scan_text(value)
    if result.blocked:
        raise PromptInjectionBlocked(result)
    return _coerce_text(value)
