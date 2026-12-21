"""Allowlist HTML sanitiser for inbound mail (stdlib only, deterministic).

Untrusted HTML bodies are reduced to a small, safe subset of markup before the
console renders them. The design is allowlist-first:

* **Tags** (``ALLOWED_TAGS``): ``p br hr strong b em i u s code pre blockquote
  ul ol li a span div h1 h2 h3 h4 table thead tbody tr td th``. Every other tag
  is dropped (its text content is kept unless the tag is in
  ``DROP_CONTENT_TAGS``).
* **Content-dropping tags** (``DROP_CONTENT_TAGS``): ``script style iframe
  object embed applet svg math template noscript noframes frameset title xmp
  plaintext``. Everything between their start and end tag is discarded.
* **Attributes**: only ``title`` on any allowed tag, plus ``href`` and
  ``title`` on ``<a>``. Event handlers (``on*``), ``style``, ``class``, ``id``,
  ``src``/``srcset``, ``target``/``rel`` from the input and every other
  attribute are dropped. ``<a>`` always gets ``rel="noopener noreferrer"`` and
  ``target="_blank"``.
* **URLs**: ``href`` is accepted only for ``http://``, ``https://`` or
  ``mailto:`` schemes after HTML-entity decoding and removal of whitespace and
  control characters (defeating ``jav&#x09;ascript:``, ``java\\nscript:`` and
  similar obfuscation). ``javascript:``, ``vbscript:``, ``data:``, ``file:``,
  protocol-relative ``//host`` and relative URLs are all dropped.
* **Remote content**: ``<img>``, ``<video>``, ``<audio>``, ``<source>``,
  ``<link>``, ``<meta>`` and ``<base>`` are dropped entirely. Remote images are
  never loaded (no tracking pixels); there is no image allowlist.
* **No CSS preservation**: ``style`` attributes, ``<style>`` blocks and
  ``class``/``id`` are removed; the console styles sanitised bodies with its
  own monochrome rules.
* **Structure**: comments, CDATA sections, processing instructions and doctype
  declarations are stripped; stray ``<``/``>`` and all text are escaped;
  unclosed/mismatched tags are auto-closed; output is capped at
  ``MAX_OUTPUT_CHARS`` (256 KiB) and nesting at ``MAX_TAG_DEPTH`` (64); input
  is capped at ``MAX_INPUT_CHARS`` (1 MiB).

``html_to_text`` is the plain-text fallback for previews and search: tags are
stripped, entities decoded once (as a browser would), script/style content
dropped, and blank lines collapsed.

The output of :func:`sanitize_html` contains no raw markup other than the
generated allowlisted tags, so it can be inserted into the ``htmlbody``
container only after server-side sanitisation (the console refuses raw
``html_body`` unless the backend marks it ``html_sanitized: true``).
"""
from __future__ import annotations

import html as _html
import re
from html.parser import HTMLParser

ALLOWED_TAGS: frozenset[str] = frozenset({
    "p", "br", "hr", "strong", "b", "em", "i", "u", "s", "code", "pre",
    "blockquote", "ul", "ol", "li", "a", "span", "div", "h1", "h2", "h3",
    "h4", "table", "thead", "tbody", "tr", "td", "th",
})

VOID_TAGS: frozenset[str] = frozenset({"br", "hr"})

# ``*`` applies to every allowed tag; ``a`` adds ``href`` on top of ``title``.
ALLOWED_ATTRIBUTES: dict[str, frozenset[str]] = {
    "*": frozenset({"title"}),
    "a": frozenset({"href", "title"}),
}

SAFE_URL_SCHEMES: tuple[str, ...] = ("http", "https", "mailto")

# Non-void elements whose entire subtree is discarded. Void dangerous tags
# (embed, img, input, link, meta, base, ...) are dropped tag-by-tag and must
# NOT be listed here, or they would suppress the rest of the document.
DROP_CONTENT_TAGS: frozenset[str] = frozenset({
    "script", "style", "iframe", "object", "applet", "svg", "math",
    "template", "noscript", "noframes", "frameset", "title", "xmp",
    "plaintext",
})

MAX_OUTPUT_CHARS = 256 * 1024
MAX_INPUT_CHARS = 1024 * 1024
MAX_TAG_DEPTH = 64
MAX_TITLE_CHARS = 512
MAX_HREF_CHARS = 4096

# Whitespace, C0/C1 controls, zero-width and line/paragraph separators.
_URL_NOISE_RE = re.compile(
    r"[\s\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028\u2029\u2060\ufeff]"
)
_WS_RUN_RE = re.compile(r"\s+")
_TEXT_SPACE_RE = re.compile(r"[ \t\f\v\u00a0\u200b-\u200f\u2060\ufeff]+")
_BLANK_LINES_RE = re.compile(r"\n{3,}")

_P_CLOSERS: frozenset[str] = frozenset({
    "p", "div", "ul", "ol", "blockquote", "pre", "table",
    "h1", "h2", "h3", "h4", "hr",
})

# Block-ish tags that become newlines in the plain-text fallback.
_TEXT_BLOCK_TAGS: frozenset[str] = frozenset({
    "p", "div", "br", "hr", "li", "ul", "ol", "blockquote", "pre",
    "h1", "h2", "h3", "h4", "table", "thead", "tbody", "tr",
})
_TEXT_CELL_TAGS: frozenset[str] = frozenset({"td", "th"})


def _deep_unescape(value: str, rounds: int = 5) -> str:
    """Decode HTML entities repeatedly (bounded) so nested encodings cannot hide a scheme."""
    for _ in range(rounds):
        decoded = _html.unescape(value)
        if decoded == value:
            break
        value = decoded
    return value


def _sanitize_href(raw: str | None) -> str | None:
    """Return a safe absolute http/https/mailto URL, or ``None`` to drop the attribute."""
    if not raw:
        return None
    decoded = _deep_unescape(str(raw))
    compact = _URL_NOISE_RE.sub("", decoded)
    if not compact or len(compact) > MAX_HREF_CHARS:
        return None
    lowered = compact.lower()
    if lowered.startswith(("http://", "https://")):
        scheme, rest = compact.split(":", 1)
        # rest starts with "//"; a non-empty authority must follow before /?#.
        authority = re.split(r"[/?#]", rest[2:], maxsplit=1)[0]
        if not authority:
            return None
        return f"{scheme.lower()}:{rest}"
    if lowered.startswith("mailto:"):
        rest = compact[len("mailto:"):]
        if not rest:
            return None
        return f"mailto:{rest}"
    return None


def _clean_title(value: str) -> str:
    """Normalise an attribute title: strip controls, collapse whitespace, cap length."""
    chars = []
    for ch in value:
        code = ord(ch)
        if ch in "\t\n" or (code >= 0x20 and not 0x7F <= code <= 0x9F):
            chars.append(ch)
    cleaned = _WS_RUN_RE.sub(" ", "".join(chars)).strip()
    return cleaned[:MAX_TITLE_CHARS]


class _Sanitizer(HTMLParser):
    """Streaming allowlist serialiser: emits only balanced, escaped, allowlisted markup."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._out: list[str] = []
        self._out_len = 0
        self._stack: list[str] = []
        self._drop_tag: str | None = None
        self._drop_depth = 0
        self._truncated = False

    # -- output budget -----------------------------------------------------
    def _closers_len(self) -> int:
        return sum(len(tag) + 3 for tag in self._stack)  # "</tag>"

    def _emit(self, piece: str, extra_reserve: int = 0) -> bool:
        if self._truncated:
            return False
        if self._out_len + len(piece) + self._closers_len() + extra_reserve > MAX_OUTPUT_CHARS:
            self._truncated = True
            return False
        self._out.append(piece)
        self._out_len += len(piece)
        return True

    def _append_text(self, data: str) -> None:
        if self._truncated or not data:
            return
        escaped = _html.escape(data, quote=False)
        available = MAX_OUTPUT_CHARS - self._out_len - self._closers_len()
        if available <= 0:
            self._truncated = True
            return
        if len(escaped) <= available:
            self._out.append(escaped)
            self._out_len += len(escaped)
            return
        # Fit the longest raw prefix whose escaped form stays inside the budget.
        lo, hi = 0, min(len(data), available)
        best = 0
        while lo <= hi:
            mid = (lo + hi) // 2
            if len(_html.escape(data[:mid], quote=False)) <= available:
                best = mid
                lo = mid + 1
            else:
                hi = mid - 1
        if best:
            part = _html.escape(data[:best], quote=False)
            self._out.append(part)
            self._out_len += len(part)
        self._truncated = True

    # -- attributes --------------------------------------------------------
    def _render_attrs(self, tag: str, attrs: list[tuple[str, str | None]]) -> str:
        allowed = ALLOWED_ATTRIBUTES.get(tag, ALLOWED_ATTRIBUTES["*"])
        seen: set[str] = set()
        kept: dict[str, str] = {}
        for name, value in attrs:
            name = (name or "").lower()
            if name in seen:
                continue  # first occurrence wins, as in browsers
            seen.add(name)
            if name not in allowed or value is None:
                continue
            if name == "href":
                safe = _sanitize_href(value)
                if safe is not None:
                    kept["href"] = safe
            elif name == "title":
                title = _clean_title(value)
                if title:
                    kept["title"] = title
        parts: list[str] = []
        if tag == "a":
            if "href" in kept:
                parts.append('href="' + _html.escape(kept["href"], quote=True) + '"')
            parts.append('rel="noopener noreferrer"')
            parts.append('target="_blank"')
            if "title" in kept:
                parts.append('title="' + _html.escape(kept["title"], quote=True) + '"')
        elif "title" in kept:
            parts.append('title="' + _html.escape(kept["title"], quote=True) + '"')
        return (" " + " ".join(parts)) if parts else ""

    # -- structure ---------------------------------------------------------
    def _pop_top(self) -> None:
        if not self._stack:
            return
        tag = self._stack.pop()
        if not self._truncated:
            self._emit(f"</{tag}>")

    def _auto_close(self, tag: str) -> None:
        if not self._stack:
            return
        if self._stack[-1] == "p" and tag in _P_CLOSERS:
            self._pop_top()
        if self._stack and self._stack[-1] == "li" and tag == "li":
            self._pop_top()
        if self._stack and self._stack[-1] in ("td", "th") and tag in ("td", "th", "tr"):
            self._pop_top()
        if self._stack and self._stack[-1] == "tr" and tag == "tr":
            self._pop_top()

    # -- HTMLParser callbacks ---------------------------------------------
    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self._truncated:
            return
        tag = tag.lower()
        if self._drop_tag is not None:
            if tag == self._drop_tag:
                self._drop_depth += 1
            return
        if tag in DROP_CONTENT_TAGS:
            self._drop_tag = tag
            self._drop_depth = 1
            return
        if tag not in ALLOWED_TAGS:
            return
        rendered = self._render_attrs(tag, attrs)
        if tag in VOID_TAGS:
            self._emit(f"<{tag}{rendered}>")
            return
        self._auto_close(tag)
        if self._truncated or len(self._stack) >= MAX_TAG_DEPTH:
            return
        if self._emit(f"<{tag}{rendered}>", len(tag) + 3):
            self._stack.append(tag)

    def handle_endtag(self, tag: str) -> None:
        if self._truncated:
            return
        tag = tag.lower()
        if self._drop_tag is not None:
            if tag == self._drop_tag:
                self._drop_depth -= 1
                if self._drop_depth <= 0:
                    self._drop_tag = None
                    self._drop_depth = 0
            return
        if tag not in self._stack:
            return
        while self._stack:
            top = self._stack.pop()
            if not self._truncated:
                self._emit(f"</{top}>")
            if top == tag:
                break

    def handle_data(self, data: str) -> None:
        if self._truncated or self._drop_tag is not None:
            return
        self._append_text(data)

    # Comments, CDATA, processing instructions and doctypes never survive.
    def handle_comment(self, data: str) -> None:
        return None

    def handle_decl(self, decl: str) -> None:
        return None

    def handle_pi(self, data: str) -> None:
        return None

    def unknown_decl(self, data: str) -> None:
        return None

    def handle_entityref(self, name: str) -> None:
        if not self._truncated and self._drop_tag is None:
            self._append_text(f"&{name};")

    def handle_charref(self, name: str) -> None:
        if not self._truncated and self._drop_tag is None:
            self._append_text(f"&#{name};")

    def result(self) -> str:
        # Close every element still open, staying inside the output budget.
        for tag in reversed(self._stack):
            piece = f"</{tag}>"
            if self._out_len + len(piece) <= MAX_OUTPUT_CHARS:
                self._out.append(piece)
                self._out_len += len(piece)
        self._stack.clear()
        return "".join(self._out)


class _TextExtractor(HTMLParser):
    """Plain-text fallback extractor: strips tags, drops dangerous subtrees."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._chunks: list[str] = []
        self._size = 0
        self._drop_tag: str | None = None
        self._drop_depth = 0
        self._truncated = False

    def _add(self, text: str) -> None:
        if self._truncated or not text:
            return
        room = MAX_OUTPUT_CHARS - self._size
        if room <= 0:
            self._truncated = True
            return
        if len(text) > room:
            text = text[:room]
            self._truncated = True
        self._chunks.append(text)
        self._size += len(text)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self._truncated:
            return
        tag = tag.lower()
        if self._drop_tag is not None:
            if tag == self._drop_tag:
                self._drop_depth += 1
            return
        if tag in DROP_CONTENT_TAGS:
            self._drop_tag = tag
            self._drop_depth = 1
            return
        if tag in _TEXT_CELL_TAGS:
            self._add(" ")
        elif tag in _TEXT_BLOCK_TAGS and tag != "li":
            # List items close with their own newline so items stay one per line.
            self._add("\n")

    def handle_endtag(self, tag: str) -> None:
        if self._truncated:
            return
        tag = tag.lower()
        if self._drop_tag is not None:
            if tag == self._drop_tag:
                self._drop_depth -= 1
                if self._drop_depth <= 0:
                    self._drop_tag = None
                    self._drop_depth = 0
            return
        if tag in _TEXT_CELL_TAGS:
            self._add(" ")
        elif tag in _TEXT_BLOCK_TAGS:
            self._add("\n")

    def handle_data(self, data: str) -> None:
        if self._truncated or self._drop_tag is not None:
            return
        self._add(data)

    def handle_comment(self, data: str) -> None:
        return None

    def handle_decl(self, decl: str) -> None:
        return None

    def handle_pi(self, data: str) -> None:
        return None

    def unknown_decl(self, data: str) -> None:
        return None

    def result(self) -> str:
        return "".join(self._chunks)


def _clean_text(raw: str) -> str:
    raw = raw.replace("\r\n", "\n").replace("\r", "\n")
    raw = "".join(
        ch for ch in raw
        if ch in "\n\t" or (ord(ch) >= 0x20 and not 0x7F <= ord(ch) <= 0x9F)
    )
    lines = [_TEXT_SPACE_RE.sub(" ", line).strip() for line in raw.split("\n")]
    text = "\n".join(lines)
    text = _BLANK_LINES_RE.sub("\n\n", text)
    return text.strip()


def _capped_input(html: str) -> str:
    if not html:
        return ""
    if not isinstance(html, str):
        html = str(html)
    if len(html) > MAX_INPUT_CHARS:
        html = html[:MAX_INPUT_CHARS]
    return html


def sanitize_html(html: str) -> str:
    """Return a safe, deterministic HTML subset for an untrusted HTML fragment."""
    source = _capped_input(html)
    if not source:
        return ""
    parser = _Sanitizer()
    try:
        parser.feed(source)
        parser.close()
    except Exception:
        # Never fall back to raw markup: emit whatever passed the allowlist so far.
        pass
    return parser.result()


def html_to_text(html: str) -> str:
    """Return safe plain text for previews/search (tags stripped, entities decoded)."""
    source = _capped_input(html)
    if not source:
        return ""
    parser = _TextExtractor()
    try:
        parser.feed(source)
        parser.close()
    except Exception:
        pass
    return _clean_text(parser.result())
