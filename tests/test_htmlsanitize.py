"""Security and behaviour tests for the allowlist HTML sanitiser (F2).

The audit helper below parses the sanitiser's output independently of the
sanitiser implementation (stdlib HTMLParser) and rejects any tag, attribute,
URL scheme, imbalance, comment or declaration outside the allowlist.
"""
from __future__ import annotations

import re
import unittest
from html.parser import HTMLParser

from inbox.htmlsanitize import (
    ALLOWED_ATTRIBUTES,
    ALLOWED_TAGS,
    MAX_HREF_CHARS,
    MAX_INPUT_CHARS,
    MAX_OUTPUT_CHARS,
    MAX_TAG_DEPTH,
    MAX_TITLE_CHARS,
    VOID_TAGS,
    html_to_text,
    sanitize_html,
)
from inbox.ui import WEB_UI


class _OutputAudit(HTMLParser):
    """Independent structural audit of sanitised output."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[str] = []
        self.max_depth = 0
        self.errors: list[str] = []
        self.tags: list[tuple[str, dict[str, str | None]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, dict(attrs)))
        if tag not in ALLOWED_TAGS:
            self.errors.append(f"disallowed tag <{tag}>")
        allowed = {"href", "rel", "target", "title"} if tag == "a" else set(ALLOWED_ATTRIBUTES["*"])
        names = [name for name, _ in attrs]
        if len(names) != len(set(names)):
            self.errors.append(f"duplicate attribute on <{tag}>: {names}")
        for name, value in attrs:
            if name not in allowed:
                self.errors.append(f"disallowed attr {name!r} on <{tag}>")
            if name.startswith("on"):
                self.errors.append(f"event handler {name!r} on <{tag}>")
            if value is None:
                self.errors.append(f"valueless attr {name!r} on <{tag}>")
        if tag == "a":
            values = dict(attrs)
            if values.get("rel") != "noopener noreferrer":
                self.errors.append(f"anchor missing forced rel: {values.get('rel')!r}")
            if values.get("target") != "_blank":
                self.errors.append(f"anchor missing forced target: {values.get('target')!r}")
            href = values.get("href")
            if href is not None:
                low = href.lower()
                if not low.startswith(("http://", "https://", "mailto:")):
                    self.errors.append(f"unsafe href scheme: {href!r}")
                if re.search(r"[\s\x00-\x1f\x7f-\x9f]", href):
                    self.errors.append(f"whitespace/control in href: {href!r}")
                for bad in ("javascript:", "vbscript:", "data:", "file:"):
                    if bad in low:
                        self.errors.append(f"{bad} in href: {href!r}")
        if tag in VOID_TAGS:
            return
        self.stack.append(tag)
        self.max_depth = max(self.max_depth, len(self.stack))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.errors.append(f"self-closing <{tag}/> emitted")

    def handle_endtag(self, tag: str) -> None:
        if tag not in ALLOWED_TAGS:
            self.errors.append(f"disallowed end tag </{tag}>")
        elif tag in VOID_TAGS:
            self.errors.append(f"void tag </{tag}> emitted")
        elif not self.stack or self.stack[-1] != tag:
            self.errors.append(f"unbalanced </{tag}> with stack {self.stack}")
        else:
            self.stack.pop()

    def handle_comment(self, data: str) -> None:
        self.errors.append("HTML comment emitted")

    def handle_decl(self, decl: str) -> None:
        self.errors.append("declaration emitted")

    def handle_pi(self, data: str) -> None:
        self.errors.append("processing instruction emitted")

    def unknown_decl(self, data: str) -> None:
        self.errors.append("unknown declaration emitted")


def _assert_audit(test: unittest.TestCase, out: str, max_depth: int = MAX_TAG_DEPTH) -> None:
    audit = _OutputAudit()
    audit.feed(out)
    audit.close()
    test.assertEqual(audit.errors, [], out[:300])
    test.assertEqual(audit.stack, [], out[:300])
    test.assertLessEqual(audit.max_depth, max_depth, out[:300])
    test.assertNotIn("<!", out)
    test.assertNotIn("<?", out)


def _assert_no_xss(test: unittest.TestCase, out: str) -> None:
    _assert_audit(test, out)
    low = out.lower()
    for token in (
        "<script", "</script", "<svg", "<math", "<iframe", "<object", "<embed",
        "<style", "<img", "<form", "<input", "<button", "<link", "<meta",
        "<base", "<template", "<noscript",
    ):
        test.assertNotIn(token, low, f"{token} survived: {out[:200]!r}")
    test.assertIsNone(re.search(r"<[^>]*\son[a-z]+\s*=\s*[\"']", out, re.I), out[:200])


def _anchor(href: str, title: str | None = None) -> str:
    bits = []
    if href:
        bits.append(f'href="{href}"')
    bits.append('rel="noopener noreferrer"')
    bits.append('target="_blank"')
    if title is not None:
        bits.append(f'title="{title}"')
    return f"<a {' '.join(bits)}>x</a>"


XSS_CORPUS: list[str] = [
    "<script>alert(1)</script>",
    "<SCRIPT SRC=//evil.example/x.js></SCRIPT>",
    "<script>alert(1)",
    "<img src=x onerror=alert(1)>",
    '<img src="x" onerror="alert(1)" />',
    "<svg onload=alert(1)>",
    "<svg><script>alert(1)</script></svg>",
    "<svg><a xlink:href=\"javascript:alert(1)\"><text>x</text></a></svg>",
    "<math><mtext><img src=x onerror=alert(1)></mtext></math>",
    '<a href="javascript:alert(1)">click</a>',
    '<a href="jav&#x09;ascript:alert(1)">click</a>',
    '<a href="java&#10;script:alert(1)">click</a>',
    '<a href="data:text/html,<script>alert(1)</script>">click</a>',
    '<a href="vbscript:msgbox(1)">click</a>',
    '<iframe src="https://evil.example">x</iframe>',
    '<iframe srcdoc="<script>alert(1)</script>"></iframe>',
    "<style>body{background:url(javascript:alert(1))}</style>",
    '<div style="background:url(javascript:alert(1))">box</div>',
    '<form action="https://evil.example"><input name="x"><button>Go</button></form>',
    '<object data="javascript:alert(1)"></object><embed src="javascript:alert(1)">',
    '<video><source src="x" onerror="alert(1)"></video>',
    "<audio src=x onerror=alert(1)>fallback</audio>",
    "<body onload=alert(1)>hi</body>",
    '<p onclick="alert(1)">x</p>',
    '<div onmouseover="alert(1)" style="width:expression(alert(1))">x</div>',
    '<base href="javascript:alert(1)//">',
    '<meta http-equiv="refresh" content="0;url=javascript:alert(1)">',
    '<link rel="stylesheet" href="javascript:alert(1)">',
    '<details open ontoggle="alert(1)"><summary>x</summary></details>',
    '<noscript><p title="</noscript><img src=x onerror=alert(1)>">x</p></noscript>',
    "<template><script>alert(1)</script></template>",
    "<!-- <script>alert(1)</script> -->",
    "<![CDATA[<script>alert(1)</script>]]>",
    "<?xml version='1.0'?><script>alert(1)</script>",
    '<a href="https://example.com" onclick="alert(1)">ok</a>',
    '<a href="https://example.com" title="x&quot; onmouseover=&quot;alert(1)">ok</a>',
]


class TestXssCorpus(unittest.TestCase):
    def test_corpus_is_blocked(self) -> None:
        for payload in XSS_CORPUS:
            with self.subTest(payload=payload):
                out = sanitize_html(payload)
                _assert_no_xss(self, out)
                low = out.lower()
                for bad in ("javascript:", "vbscript:", "data:", "onerror=", "onload=", "onclick="):
                    self.assertNotIn(bad, low, f"{bad} survived in {out!r}")

    def test_script_style_and_foreign_content_are_removed_with_text(self) -> None:
        self.assertEqual(sanitize_html("<script>alert(1)</script>"), "")
        self.assertEqual(sanitize_html("<script>alert(1)"), "")
        self.assertEqual(sanitize_html("<style>body{color:red}</style>"), "")
        self.assertEqual(sanitize_html('<iframe src="https://evil.example">inside</iframe>'), "")
        self.assertEqual(sanitize_html("<svg onload=alert(1)><text>inside</text></svg>"), "")
        self.assertEqual(sanitize_html("<math><mtext>inside</mtext></math>"), "")
        self.assertEqual(sanitize_html("<object data=x>inside</object>"), "")
        self.assertEqual(sanitize_html("<noscript><p>inside</p></noscript>"), "")
        self.assertEqual(sanitize_html("<template><p>inside</p></template>"), "")

    def test_dangerous_void_and_unknown_tags_drop_but_keep_safe_text(self) -> None:
        self.assertEqual(sanitize_html("<img src=x onerror=alert(1)>"), "")
        self.assertEqual(sanitize_html("<embed src=x><link rel=stylesheet href=x><meta charset=utf-8><base href=https://evil.example/>"), "")
        self.assertEqual(sanitize_html("<form><input><button>Go</button></form>"), "Go")
        self.assertEqual(sanitize_html("<body onload=alert(1)>hi</body>"), "hi")
        self.assertEqual(sanitize_html('<div style="background:url(javascript:alert(1))">box</div>'), "<div>box</div>")
        self.assertEqual(sanitize_html('<p onclick="alert(1)">x</p>'), "<p>x</p>")
        self.assertEqual(sanitize_html("<span>keep <marquee>moving</marquee> text</span>"), "<span>keep moving text</span>")
        self.assertEqual(sanitize_html("<section><article>text</article></section>"), "text")

    def test_javascript_and_data_href_removed_but_anchor_text_kept(self) -> None:
        out = sanitize_html('<a href="javascript:alert(1)">click</a>')
        self.assertEqual(out, '<a rel="noopener noreferrer" target="_blank">click</a>')
        out = sanitize_html('<a href="data:text/html,<script>alert(1)</script>" title="t">click</a>')
        self.assertEqual(out, '<a rel="noopener noreferrer" target="_blank" title="t">click</a>')


class TestHrefAllowlist(unittest.TestCase):
    def test_allowed_schemes(self) -> None:
        cases = [
            ("https://example.com/a?b=1&amp;c=2", "https://example.com/a?b=1&amp;c=2"),
            ("http://example.com", "http://example.com"),
            ("HTTPS://EXAMPLE.COM/Path", "https://EXAMPLE.COM/Path"),
            ("mailto:ops@dirgha.mail", "mailto:ops@dirgha.mail"),
            ("mailto:ops@dirgha.mail?subject=Hello%20World", "mailto:ops@dirgha.mail?subject=Hello%20World"),
            ("  https://example.com/padded  ", "https://example.com/padded"),
        ]
        for raw_href, expected_href in cases:
            with self.subTest(href=raw_href):
                out = sanitize_html(f'<a href="{raw_href}">x</a>')
                self.assertEqual(out, _anchor(expected_href))
                _assert_audit(self, out)

    def test_disallowed_and_obfuscated_hrefs_drop_href(self) -> None:
        bad_hrefs = [
            "",
            "javascript:alert(1)",
            "JaVaScRiPt:alert(1)",
            " javascript:alert(1)",
            "java\nscript:alert(1)",
            "java\tscript:alert(1)",
            "java\rscript:alert(1)",
            "jav&#x09;ascript:alert(1)",
            "jav&#9;ascript:alert(1)",
            "jav&#x0A;ascript:alert(1)",
            "&#106;avascript:alert(1)",
            "&#x6a;avascript:alert(1)",
            "&#x6A;&#x61;vascript&colon;alert(1)",
            "javascript&colon;alert(1)",
            "&#0000106&#0000097&#0000118&#0000097&#0000115&#0000099&#0000114&#0000105&#0000112&#0000116&#0000058alert(1)",
            "&\u0023x6a;avascript:alert(1)",
            "java\x00script:alert(1)",
            "\x00javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==",
            "vbscript:msgbox(1)",
            "vbscript&#58;msgbox(1)",
            "file:///etc/passwd",
            "ftp://example.com/file",
            "//evil.example/path",
            "///evil.example",
            "\\\\evil.example\\x",
            "https:evil.example",
            "http:///evil.example",
            "https://",
            "http://",
            "https://?q=1",
            "mailto:",
            "#fragment",
            "/relative/path",
            "example.com/path",
            "https://example.com/" + "a" * MAX_HREF_CHARS,
        ]
        for href in bad_hrefs:
            with self.subTest(href=href[:60]):
                out = sanitize_html(f'<a href="{href}">x</a>')
                self.assertEqual(out, '<a rel="noopener noreferrer" target="_blank">x</a>')
                self.assertNotIn("href=", out)
                _assert_no_xss(self, out)

    def test_double_encoded_scheme_is_decoded_before_checking(self) -> None:
        out = sanitize_html('<a href="&amp;#106;avascript:alert(1)">x</a>')
        self.assertNotIn("href=", out)
        out = sanitize_html('<a href="&amp;#x6a;avascript&amp;colon;alert(1)">x</a>')
        self.assertNotIn("href=", out)

    def test_anchor_attributes_are_reset_and_filtered(self) -> None:
        out = sanitize_html(
            '<a href="https://example.com" onclick="alert(1)" style="color:red" '
            'class="c" id="i" target="_self" rel="opener" title="Docs">link</a>'
        )
        self.assertEqual(
            out,
            '<a href="https://example.com" rel="noopener noreferrer" target="_blank" title="Docs">link</a>',
        )
        _assert_audit(self, out)

    def test_duplicate_href_first_wins(self) -> None:
        out = sanitize_html('<a href="https://good.example/" href="javascript:alert(1)">x</a>')
        self.assertIn('href="https://good.example/"', out)
        self.assertNotIn("javascript", out.lower())
        out = sanitize_html('<a href="javascript:alert(1)" href="https://good.example/">x</a>')
        self.assertNotIn("href=", out)

    def test_anchor_always_gets_rel_and_target_even_without_href(self) -> None:
        self.assertEqual(
            sanitize_html('<a title="T">x</a>'),
            '<a rel="noopener noreferrer" target="_blank" title="T">x</a>',
        )


class TestAllowedMarkup(unittest.TestCase):
    def test_every_allowed_tag_round_trips(self) -> None:
        for tag in sorted(ALLOWED_TAGS):
            with self.subTest(tag=tag):
                if tag in VOID_TAGS:
                    out = sanitize_html(f"x<{tag}>y")
                    self.assertEqual(out, f"x<{tag}>y")
                elif tag == "a":
                    out = sanitize_html("<a>t</a>")
                    self.assertEqual(out, '<a rel="noopener noreferrer" target="_blank">t</a>')
                else:
                    out = sanitize_html(f"<{tag}>t</{tag}>")
                    self.assertEqual(out, f"<{tag}>t</{tag}>")
                _assert_audit(self, out)

    def test_title_is_the_only_generic_attribute(self) -> None:
        out = sanitize_html(
            '<p class="a" id="b" style="color:red" data-x="1" onclick="alert(1)" title="Note">hi</p>'
        )
        self.assertEqual(out, '<p title="Note">hi</p>')
        self.assertEqual(sanitize_html('<div title="  a   b  ">x</div>'), '<div title="a b">x</div>')
        self.assertEqual(sanitize_html('<div title="a&#10;b">x</div>'), '<div title="a b">x</div>')
        self.assertEqual(sanitize_html('<a href="https://example.com" title="">x</a>'), _anchor("https://example.com"))

    def test_title_is_escaped_and_length_capped(self) -> None:
        out = sanitize_html('<p title="a &quot;b&quot; &lt;c&gt;">x</p>')
        self.assertEqual(out, '<p title="a &quot;b&quot; &lt;c&gt;">x</p>')
        long_title = "t" * (MAX_TITLE_CHARS + 50)
        out = sanitize_html(f'<p title="{long_title}">x</p>')
        self.assertEqual(out, f'<p title="{"t" * MAX_TITLE_CHARS}">x</p>')
        _assert_audit(self, out)

    def test_attribute_injection(self) -> None:
        out = sanitize_html('<div title="x&quot; onmouseover=&quot;alert(1)">hi</div>')
        self.assertEqual(out, '<div title="x&quot; onmouseover=&quot;alert(1)">hi</div>')
        self.assertIsNone(re.search(r"<[^>]*\son[a-z]+\s*=\s*[\"']", out, re.I))
        audit = _OutputAudit()
        audit.feed(out)
        audit.close()
        self.assertEqual(audit.errors, [])
        self.assertEqual(list(audit.tags[0][1]), ["title"])
        self.assertEqual(audit.tags[0][1]["title"], 'x" onmouseover="alert(1)')

        out = sanitize_html("<div title=\"x' onmouseover='alert(1)\">hi</div>")
        self.assertNotIn("onmouseover='", out)
        self.assertNotIn('onmouseover="', out)
        _assert_audit(self, out)

        out = sanitize_html('<p title=\'"><script>alert(1)</script>\'>hi</p>')
        self.assertNotIn("<script", out.lower())
        self.assertEqual(out, '<p title="&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;">hi</p>')
        _assert_audit(self, out)

        out = sanitize_html('<a href="https://example.com" " onmouseover="alert(1)">hi</a>')
        self.assertNotIn("onmouseover", out.lower())
        _assert_audit(self, out)

        out = sanitize_html('<a href="https://example.com" title="x&quot; onmouseover=&quot;alert(1)">hi</a>')
        audit = _OutputAudit()
        audit.feed(out)
        audit.close()
        self.assertEqual(audit.errors, [])
        self.assertEqual(set(audit.tags[0][1]), {"href", "rel", "target", "title"})
        self.assertEqual(audit.tags[0][1]["title"], 'x" onmouseover="alert(1)')
        _assert_audit(self, out)

    def test_text_and_attribute_entity_tricks(self) -> None:
        # Entity-encoded tags stay visible text, never become markup.
        out = sanitize_html("&lt;script&gt;alert(1)&lt;/script&gt;")
        self.assertEqual(out, "&lt;script&gt;alert(1)&lt;/script&gt;")
        self.assertEqual(sanitize_html("&amp;lt;script&amp;gt;"), "&amp;lt;script&amp;gt;")
        self.assertEqual(sanitize_html("<p>&lt;b&gt;not bold&lt;/b&gt;</p>"), "<p>&lt;b&gt;not bold&lt;/b&gt;</p>")
        out = sanitize_html('<a href="https://example.com/?q=&quot;x&quot;">x</a>')
        self.assertEqual(out, _anchor("https://example.com/?q=&quot;x&quot;"))
        _assert_audit(self, out)
        self.assertEqual(sanitize_html("Tom &amp; Jerry &lt;3"), "Tom &amp; Jerry &lt;3")

    def test_tables_lists_pre_and_code_are_preserved(self) -> None:
        src = (
            "<table><thead><tr><th scope=\"col\">A</th><th>B</th></tr></thead>"
            "<tbody><tr><td colspan=\"2\">C</td></tr></tbody></table>"
        )
        out = sanitize_html(src)
        self.assertEqual(
            out,
            "<table><thead><tr><th>A</th><th>B</th></tr></thead>"
            "<tbody><tr><td>C</td></tr></tbody></table>",
        )
        _assert_audit(self, out)

        src = "<pre><code>x &lt; y &amp;&amp; z</code></pre>"
        out = sanitize_html(src)
        self.assertEqual(out, "<pre><code>x &lt; y &amp;&amp; z</code></pre>")
        self.assertEqual(sanitize_html("<blockquote><p>quoted</p></blockquote>"), "<blockquote><p>quoted</p></blockquote>")
        self.assertEqual(sanitize_html("<ol><li>one</li><li>two</li></ol>"), "<ol><li>one</li><li>two</li></ol>")
        self.assertEqual(sanitize_html("<h1>A</h1><h2>B</h2><h3>C</h3><h4>D</h4>"), "<h1>A</h1><h2>B</h2><h3>C</h3><h4>D</h4>")

    def test_comments_cdata_pi_and_doctype_are_stripped(self) -> None:
        self.assertEqual(sanitize_html("<!-- <script>alert(1)</script> --><p>ok</p>"), "<p>ok</p>")
        self.assertEqual(sanitize_html("<?xml version='1.0'?><p>ok</p>"), "<p>ok</p>")
        self.assertEqual(sanitize_html("<!DOCTYPE html><p>ok</p>"), "<p>ok</p>")
        self.assertEqual(sanitize_html("<![CDATA[<script>alert(1)</script>]]><p>ok</p>"), "<p>ok</p>")
        self.assertEqual(sanitize_html("a<!-- hidden -->b"), "ab")
        # Bogus/unknown marked sections must never leak or crash.
        for weird in ("<![if IE]><script>alert(1)</script><![endif]>", "<![BOGUS[<script>alert(1)</script>]]>"):
            out = sanitize_html(weird)
            _assert_no_xss(self, out)

    def test_malformed_and_unclosed_tags_are_balanced(self) -> None:
        self.assertEqual(sanitize_html("<p>hello"), "<p>hello</p>")
        self.assertEqual(sanitize_html("<p><b>bold<i>both</p>"), "<p><b>bold<i>both</i></b></p>")
        self.assertEqual(sanitize_html("</p>"), "")
        self.assertEqual(sanitize_html("<b><i>x</b>y</i>"), "<b><i>x</i></b>y")
        self.assertEqual(sanitize_html("<p>a</b></p>"), "<p>a</p>")
        self.assertEqual(sanitize_html("1 < 2 > 0"), "1 &lt; 2 &gt; 0")
        self.assertEqual(sanitize_html("</br></hr>"), "")
        self.assertEqual(sanitize_html("<p>one<p>two"), "<p>one</p><p>two</p>")
        self.assertEqual(sanitize_html("<ul><li>a<li>b</ul>"), "<ul><li>a</li><li>b</li></ul>")
        self.assertEqual(
            sanitize_html("<table><tr><td>a<td>b<tr><td>c</table>"),
            "<table><tr><td>a</td><td>b</td></tr><tr><td>c</td></tr></table>",
        )
        for src in (
            "<p>hello",
            "<p><b>bold<i>both</p>",
            "<b><i>x</b>y</i>",
            "a < b & c > d",
            "<div><p>unclosed",
            '<a href="https://example.com"',
            "<p title='unterminated>text",
        ):
            with self.subTest(src=src):
                out = sanitize_html(src)
                _assert_audit(self, out)
                self.assertNotIn("<script", out.lower())

    def test_empty_and_non_html_inputs(self) -> None:
        self.assertEqual(sanitize_html(""), "")
        self.assertEqual(sanitize_html(None), "")  # type: ignore[arg-type]
        self.assertEqual(sanitize_html("plain text & more"), "plain text &amp; more")
        self.assertEqual(
            sanitize_html("<div><p>Hi <a href='https://example.com?a=1&amp;b=2' title='T'>link</a></p>"
                          "<script>x</script><table><tr><td>c</td></tr></table></div>"),
            '<div><p>Hi <a href="https://example.com?a=1&amp;b=2" rel="noopener noreferrer" '
            'target="_blank" title="T">link</a></p><table><tr><td>c</td></tr></table></div>',
        )


class TestLimitsAndDeterminism(unittest.TestCase):
    def test_depth_bomb_is_capped(self) -> None:
        depth = MAX_TAG_DEPTH + 40
        bomb = "<div>" * depth + "x" + "</div>" * depth
        out = sanitize_html(bomb)
        self.assertEqual(out.count("<div>"), MAX_TAG_DEPTH)
        self.assertEqual(out.count("</div>"), MAX_TAG_DEPTH)
        self.assertIn("x", out)
        self.assertTrue(out.endswith("</div>" * MAX_TAG_DEPTH))
        _assert_audit(self, out)

    def test_depth_cap_keeps_content_readable(self) -> None:
        out = sanitize_html("<div>" * 100 + "deep" + "</div>" * 100)
        self.assertIn("deep", out)
        _assert_audit(self, out)

    def test_output_size_cap_for_text(self) -> None:
        out = sanitize_html("a" * (MAX_OUTPUT_CHARS + 5000))
        self.assertLessEqual(len(out), MAX_OUTPUT_CHARS)
        self.assertGreaterEqual(len(out), MAX_OUTPUT_CHARS - 16)
        _assert_audit(self, out)

    def test_output_size_cap_with_open_tags_stays_balanced(self) -> None:
        out = sanitize_html("<p>" + "b" * (MAX_OUTPUT_CHARS + 1000) + "</p>")
        self.assertLessEqual(len(out), MAX_OUTPUT_CHARS)
        self.assertTrue(out.startswith("<p>"))
        self.assertTrue(out.endswith("</p>"))
        _assert_audit(self, out)

    def test_output_size_cap_for_many_tags(self) -> None:
        out = sanitize_html("<b>x</b>" * (MAX_OUTPUT_CHARS // 4))
        self.assertLessEqual(len(out), MAX_OUTPUT_CHARS)
        _assert_audit(self, out)

    def test_output_cap_with_escapable_text(self) -> None:
        out = sanitize_html("<blockquote>" + "&amp;" * (MAX_OUTPUT_CHARS // 4) + "</blockquote>")
        self.assertLessEqual(len(out), MAX_OUTPUT_CHARS)
        self.assertTrue(out.endswith("</blockquote>"))
        _assert_audit(self, out)

    def test_input_size_cap(self) -> None:
        out = sanitize_html("x" * (MAX_INPUT_CHARS + 4096))
        self.assertEqual(len(out), MAX_OUTPUT_CHARS)
        _assert_audit(self, out)
        # A giant tag-less prefix followed by markup must not be parsed past the cap.
        huge = "<script>" + "x" * (MAX_INPUT_CHARS + 100)
        self.assertEqual(sanitize_html(huge), "")

    def test_deterministic_output(self) -> None:
        doc = (
            "<div><p>Hi <a href='https://example.com?a=1&amp;b=2' title='T'>link</a></p>"
            "<script>x</script><table><tr><td>c</td></tr></table>"
            "<p style='color:red' onclick='x'>é · &lt;ok&gt;</p></div>"
        )
        first = sanitize_html(doc)
        for _ in range(5):
            self.assertEqual(sanitize_html(doc), first)
        _assert_audit(self, first)


class TestHtmlToText(unittest.TestCase):
    def test_strips_tags_and_decodes_entities(self) -> None:
        self.assertEqual(
            html_to_text("<p>Hello <b>world</b></p><p>Second &amp; last</p>"),
            "Hello world\n\nSecond & last",
        )
        self.assertEqual(html_to_text("<p title='x'>Tom &amp; Jerry &lt;3</p>"), "Tom & Jerry <3")
        self.assertEqual(html_to_text("<a href='https://example.com'>link</a>"), "link")
        self.assertEqual(html_to_text("<div>a<br>b</div>"), "a\nb")
        self.assertEqual(html_to_text("<ul><li>one</li><li>two</li></ul>"), "one\ntwo")

    def test_dangerous_subtrees_are_dropped(self) -> None:
        self.assertEqual(html_to_text("<script>alert(1)</script>"), "")
        self.assertEqual(html_to_text("<style>body{}</style><p>ok</p>"), "ok")
        self.assertEqual(html_to_text("<svg><text>hidden</text></svg>visible"), "visible")
        self.assertEqual(html_to_text("<!-- secret --><p>visible</p>"), "visible")
        self.assertEqual(html_to_text("<iframe src=x>inside</iframe>outside"), "outside")
        self.assertEqual(html_to_text("<template><p>hidden</p></template>shown"), "shown")

    def test_collapses_blank_lines(self) -> None:
        self.assertEqual(html_to_text("a\n\n\n\n\nb"), "a\n\nb")
        self.assertEqual(html_to_text("  spaced   out  "), "spaced out")
        self.assertEqual(html_to_text("<p>a</p>\n\n\n<p>b</p>"), "a\n\nb")

    def test_empty_and_none(self) -> None:
        self.assertEqual(html_to_text(""), "")
        self.assertEqual(html_to_text(None), "")  # type: ignore[arg-type]

    def test_caps_output_size(self) -> None:
        out = html_to_text("x" * (MAX_OUTPUT_CHARS + 1000))
        self.assertLessEqual(len(out), MAX_OUTPUT_CHARS)
        self.assertGreater(len(out), 0)

    def test_result_is_plain_text_not_markup(self) -> None:
        out = html_to_text("<p><b>bold</b> <a href='https://example.com'>link</a></p>")
        self.assertEqual(out, "bold link")
        self.assertNotIn("<", out)
        self.assertNotIn(">", out)


class TestUIIntegration(unittest.TestCase):
    def test_console_renders_only_server_sanitised_html(self) -> None:
        self.assertIn("function safeMsgHtml(mm)", WEB_UI)
        self.assertIn("typeof mm.html_safe==='string'", WEB_UI)
        self.assertIn("mm.html_sanitized===true", WEB_UI)
        self.assertIn("typeof mm.html_body==='string'", WEB_UI)
        self.assertIn('class="prose htmlbody', WEB_UI)
        # Plain-text / markdown fallback remains when no sanitised HTML is supplied.
        self.assertIn("esc(mm.fenced_markdown||mm.human_markdown||'')", WEB_UI)
        # Quarantine styling still applies to HTML bodies.
        self.assertIn("last&&q?'q':''", WEB_UI)

    def test_html_body_is_guarded_by_explicit_sanitised_flag(self) -> None:
        idx = WEB_UI.find("mm.html_body")
        self.assertGreater(idx, 0)
        before = WEB_UI[max(0, idx - 120):idx]
        self.assertIn("mm.html_sanitized===true", before)
        # The html_safe field is the primary server-sanitised path.
        self.assertIn("if(typeof mm.html_safe==='string'&&mm.html_safe.trim())return mm.html_safe", WEB_UI)

    def test_htmlbody_styles_are_monochrome_and_token_driven(self) -> None:
        for marker in (
            ".prose.htmlbody{white-space:normal}",
            ".htmlbody a{",
            ".htmlbody table{",
            ".htmlbody th,.htmlbody td{",
            ".htmlbody blockquote{",
            ".htmlbody pre{",
            ".htmlbody code{",
        ):
            self.assertIn(marker, WEB_UI)
        marker = "/* ---------- sanitised HTML message body ---------- */"
        block = WEB_UI[WEB_UI.index(marker):WEB_UI.index(".htmlbody strong,.htmlbody b{")]
        self.assertNotRegex(block, r"#[0-9a-fA-F]{3,8}\b")
        self.assertNotIn("rgb(", block)
        self.assertNotIn("url(", block)
        self.assertNotIn("javascript:", block)


if __name__ == "__main__":
    unittest.main()
