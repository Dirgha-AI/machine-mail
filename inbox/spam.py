"""Deterministic spam and malware classification for inbound mail.

No network and no model: a transparent scoring rubric plus a malware
attachment check, so the same message always gets the same verdict.

* **Malware** (an executable, script or macro attachment, a double extension
  such as ``invoice.pdf.exe``, or an executable MIME type) is refused before a
  message is created: the sender gets a rejection and nothing is stored.
* **Spam** (score at or above :data:`SPAM_THRESHOLD`) is stored with the
  ``spam`` label and excluded from default listings; callers pass
  ``include_spam`` (and hold ``label_spam_read``) to see it.
* **Unauthenticated** is derived from the inbound SPF/DKIM/DMARC record: none
  of the three passed, or DMARC failed under the sender's ``none`` policy.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

SPAM_THRESHOLD = 5
#: Lure phrases alone can contribute at most this much: ordinary billing or
#: support wording ("urgent", "invoice attached", "update your payment") must
#: not cross the threshold without a corroborating signal (suspicious link,
#: header mismatch, hidden HTML, dangerous attachment, all-caps subject).
PHRASE_CAP = 3

#: Extensions that are never delivered as attachments.
DANGEROUS_EXTENSIONS: frozenset[str] = frozenset(
    {
        "exe", "scr", "bat", "cmd", "com", "pif", "vbs", "vbe", "js", "jse", "wsf", "wsh",
        "ps1", "hta", "jar", "msi", "msp", "lnk", "reg", "dll", "cpl", "inf", "iso", "img",
        "docm", "xlsm", "pptm", "dotm", "xlam", "xlsb", "ade", "adp", "chm", "hlp", "ins",
        "isp", "mde", "msc", "mst", "prf", "scf", "sct", "shb", "shs", "url", "vb", "ws",
        "gadget", "application", "appref-ms", "lnk", "website",
    }
)

#: MIME types that indicate an executable payload.
DANGEROUS_MIME: frozenset[str] = frozenset(
    {
        "application/x-msdownload",
        "application/x-dosexec",
        "application/x-msdos-program",
        "application/x-executable",
        "application/vnd.microsoft.portable-executable",
        "application/x-ms-installer",
    }
)

_DOUBLE_EXTENSION_RE = re.compile(
    r"\.(?:pdf|doc|docx|xls|xlsx|ppt|pptx|jpg|jpeg|png|gif|txt|csv|zip|rar)\.(?:exe|scr|bat|cmd|js|jse|vbs|ps1|jar|msi|com|pif|lnk|hta)$",
    re.IGNORECASE,
)

#: (phrase, points) — matched case-insensitively on subject + text.
_LURE_PHRASES: tuple[tuple[str, int], ...] = (
    ("act now", 2),
    ("urgent", 1),
    ("immediately", 1),
    ("final notice", 2),
    ("last chance", 2),
    ("verify your account", 2),
    ("confirm your identity", 2),
    ("account suspended", 2),
    ("account will be closed", 2),
    ("wire transfer", 2),
    ("gift card", 2),
    ("bitcoin", 1),
    ("cryptocurrency", 1),
    ("lottery", 2),
    ("you have won", 2),
    ("you've won", 2),
    ("claim your prize", 2),
    ("click here", 2),
    ("limited time", 1),
    ("100% free", 2),
    ("risk-free", 1),
    ("guaranteed", 1),
    ("password expired", 2),
    ("update your payment", 1),
    ("bank account", 1),
    ("invoice attached", 1),
    ("pay now", 2),
    ("overdue", 1),
    ("wire the funds", 2),
    ("send money", 2),
    ("crypto wallet", 2),
    ("seed phrase", 3),
    ("private key", 2),
)

_SUSPICIOUS_TLDS: tuple[str, ...] = (
    ".xyz", ".top", ".click", ".loan", ".work", ".gq", ".tk", ".ml", ".cf", ".zip",
    ".mov", ".country", ".stream", ".download", ".racing", ".win", ".bid", ".date",
    ".review", ".trade", ".webcam", ".science", ".rest", ".cam", ".bar", ".quest",
)

_URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)
_HIDDEN_HTML_RE = re.compile(
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|em|%)?\b|opacity\s*:\s*0(?:\.0+)?\b)",
    re.IGNORECASE,
)
_FREE_MAIL_DOMAINS = frozenset({"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "proton.me", "protonmail.com", "aol.com", "icloud.com"})
_AUTHORITY_NAMES = ("support", "admin", "billing", "security", "helpdesk", "accounts", "payroll", "ceo", "finance")


@dataclass
class SpamVerdict:
    is_spam: bool = False
    score: int = 0
    reasons: list[str] = field(default_factory=list)
    is_virus: bool = False
    virus_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "is_spam": self.is_spam,
            "score": self.score,
            "reasons": list(self.reasons),
            "is_virus": self.is_virus,
            "virus_reason": self.virus_reason,
        }


def _extension(filename: str) -> str:
    name = str(filename or "").strip().lower()
    if "." not in name:
        return ""
    return name.rsplit(".", 1)[-1]


def scan_attachments(attachments: Any) -> tuple[bool, str]:
    """Return ``(is_virus, reason)`` for a list of attachment metadata dicts."""
    for meta in attachments or []:
        if not isinstance(meta, dict):
            continue
        filename = str(meta.get("filename") or meta.get("name") or "")
        mime = str(meta.get("mime") or meta.get("content_type") or "").strip().lower()
        ext = _extension(filename)
        if ext in DANGEROUS_EXTENSIONS:
            return True, f"dangerous attachment type .{ext} ({filename})"
        if _DOUBLE_EXTENSION_RE.search(filename):
            return True, f"double-extension attachment ({filename})"
        if mime in DANGEROUS_MIME:
            return True, f"executable attachment type {mime} ({filename})"
    return False, ""


def score_message(
    subject: str,
    text: str,
    *,
    html: str | None = None,
    headers: dict[str, Any] | None = None,
    attachments: Any = None,
) -> tuple[int, list[str]]:
    """Score one message; returns ``(score, reasons)``."""
    subject = str(subject or "")
    text = str(text or "")
    haystack = f"{subject}\n{text}".lower()
    score = 0
    reasons: list[str] = []

    phrase_score = 0
    for phrase, points in _LURE_PHRASES:
        if phrase in haystack:
            phrase_score += points
            reasons.append(f"phrase:{phrase}")
    score += min(phrase_score, PHRASE_CAP)

    letters = [c for c in subject if c.isalpha()]
    if len(letters) >= 8 and sum(1 for c in letters if c.isupper()) / len(letters) >= 0.6:
        score += 1
        reasons.append("subject:all-caps")

    if subject.count("!") + text.count("!") >= 4:
        score += 1
        reasons.append("punctuation:excessive")

    urls = _URL_RE.findall(f"{text}\n{html or ''}")
    suspicious = 0
    for url in urls:
        host = url.split("//", 1)[-1].split("/", 1)[0].split(":", 1)[0].lower()
        if any(host.endswith(tld) for tld in _SUSPICIOUS_TLDS):
            suspicious += 1
    if suspicious:
        score += min(4, 2 * suspicious)
        reasons.append(f"links:suspicious-tld({suspicious})")
    if len(urls) >= 10:
        score += 1
        reasons.append(f"links:many({len(urls)})")

    hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    from_addr = hdrs.get("from", "")
    reply_to = hdrs.get("reply-to", "")
    if reply_to and from_addr and "@" in from_addr and "@" in reply_to:
        from_domain = from_addr.rsplit("@", 1)[-1].strip(" >").lower()
        reply_domain = reply_to.rsplit("@", 1)[-1].strip(" >").lower()
        if from_domain and reply_domain and from_domain != reply_domain:
            score += 2
            reasons.append("headers:reply-to-mismatch")
    if from_addr and "@" in from_addr:
        display = from_addr.split("<", 1)[0].strip().strip('"').lower()
        domain = from_addr.rsplit("@", 1)[-1].strip(" >").lower()
        if domain in _FREE_MAIL_DOMAINS and any(word in display for word in _AUTHORITY_NAMES):
            score += 2
            reasons.append("headers:authority-display-name")
        if "@" in display:
            score += 2
            reasons.append("headers:address-in-display-name")

    if html and _HIDDEN_HTML_RE.search(html):
        score += 2
        reasons.append("html:hidden-text")

    if attachments:
        for meta in attachments:
            if isinstance(meta, dict) and _extension(str(meta.get("filename") or "")) in DANGEROUS_EXTENSIONS:
                score += 3
                reasons.append("attachment:dangerous-extension")
                break

    return score, reasons


def scan_message(
    subject: str,
    text: str,
    *,
    html: str | None = None,
    headers: dict[str, Any] | None = None,
    attachments: Any = None,
) -> SpamVerdict:
    """Classify one inbound message: malware first, then spam score."""
    is_virus, virus_reason = scan_attachments(attachments)
    if is_virus:
        return SpamVerdict(is_spam=False, score=0, reasons=["virus"], is_virus=True, virus_reason=virus_reason)
    score, reasons = score_message(subject, text, html=html, headers=headers, attachments=attachments)
    return SpamVerdict(is_spam=score >= SPAM_THRESHOLD, score=score, reasons=reasons)


def auth_is_unauthenticated(auth_record: Any) -> bool:
    """True when none of SPF/DKIM/DMARC passed, or DMARC failed under p=none."""
    if not isinstance(auth_record, dict):
        return False
    verdict = str(auth_record.get("verdict") or "none").strip().lower()
    if verdict == "none":
        return True
    if verdict == "fail":
        policy = str((auth_record.get("dmarc") or {}).get("policy") or "none").strip().lower()
        return policy in ("", "none")
    return False
