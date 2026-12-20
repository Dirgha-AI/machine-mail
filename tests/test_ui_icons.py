"""Regression guards for the vendored Phosphor icon set in the Inbox web UI.

The console vendors Phosphor Icons (MIT) inline so the UI has no external font
or CDN dependency. Every glyph must stay monochrome (``currentColor`` only),
keep Phosphor's native 256x256 geometry, and carry one attribution comment.
"""
from __future__ import annotations

import re
import unittest

from inbox.ui import WEB_UI

ATTRIBUTION = (
    "Icon paths: Phosphor Icons (MIT) — phosphoricons.com / "
    "github.com/phosphor-icons/core, vendored inline; no external font or CDN."
)

# Glyph -> a unique prefix of the upstream Phosphor path `d` attribute.
PHOSPHOR_GLYPHS: dict[str, str] = {
    "list": "M224,128a8,8,0,0,1-8,8H40",
    "envelope-simple": "M224,48H32a8,8,0,0,0-8,8V192",
    "magnifying-glass": "M229.66,218.34l-50.07-50.06",
    "sun": "M120,40V16a8,8,0,0,1,16,0V40",
    "moon": "M233.54,142.23a8,8,0,0,0-8-2",
    "pencil-simple": "M227.31,73.37,182.63,28.68",
    "tray": "M208,32H48A16,16,0,0,0,32,48V208",
    "arrow-up": "M205.66,117.66a8,8,0,0,1-11.32,0L136,59.31",
    "star": "M239.18,97.26A16.38,16.38",
    "star-fill": "M234.29,114.85l-45,38.83",
    "flag": "M42.76,50A8,8,0,0,0,40,56V224",
    "shield-warning": "M120,136V96a8,8,0,0,1,16,0v40",
    "paper-plane-tilt": "M227.32,28.68a16,16,0,0,0-15.66-4.08",
    "archive": "M224,48H32A16,16,0,0,0,16,64V88",
    "trash": "M216,48H176V40a24,24,0,0,0-24-24H104",
    "arrow-left": "M224,128a8,8,0,0,1-8,8H59.31",
    "arrow-u-up-left": "M232,144a64.07,64.07,0,0,1-64,64H80",
    "x": "M205.66,194.34a8,8,0,0,1-11.32,11.32L128,139.31",
    "paperclip": "M209.66,122.34a8,8,0,0,1,0,11.32l-82.05,82",
    "tag": "M243.31,136,144,36.69A15.86",
}


class TestPhosphorIcons(unittest.TestCase):
    def test_attribution_appears_once(self) -> None:
        self.assertEqual(WEB_UI.count(ATTRIBUTION), 1)
        self.assertIn("Phosphor Icons (MIT)", WEB_UI)

    def test_no_hand_drawn_stroke_icons_remain(self) -> None:
        self.assertNotIn('viewBox="0 0 24 24"', WEB_UI)
        self.assertNotIn('stroke="currentColor"', WEB_UI)
        self.assertNotIn("stroke-width", WEB_UI)
        self.assertNotIn("stroke-linecap", WEB_UI)
        self.assertNotIn("stroke-linejoin", WEB_UI)
        for primitive in ("<rect", "<circle", "<line", "<polyline", "<polygon", "<ellipse"):
            self.assertNotIn(primitive, WEB_UI, primitive)

    def test_every_svg_is_monochrome_phosphor_geometry(self) -> None:
        tags = re.findall(r"<svg\b[^>]*>", WEB_UI)
        self.assertGreaterEqual(len(tags), 18)
        for tag in tags:
            self.assertIn('viewBox="0 0 256 256"', tag)
            self.assertIn('fill="currentColor"', tag)
            self.assertIn('aria-hidden="true"', tag)
            self.assertNotIn("stroke=", tag)
            self.assertNotIn("fill=\"none\"", tag)
            self.assertIsNone(
                re.search(r"#[0-9a-fA-F]{3,8}|rgb\(|hsl\(|url\(|gradient", tag, re.I),
                tag,
            )
            size = re.search(r'width="(\d+)"\s+height="(\d+)"', tag)
            if size:
                self.assertEqual(size.group(1), size.group(2), tag)
                self.assertIn(int(size.group(1)), {13, 14, 15, 16, 18})

    def test_phosphor_paths_are_vendored_inline(self) -> None:
        for glyph, signature in PHOSPHOR_GLYPHS.items():
            self.assertIn(signature, WEB_UI, glyph)

    def test_dynamic_icons_use_the_same_helper_and_geometry(self) -> None:
        self.assertIn("function ic(p,s)", WEB_UI)
        self.assertIn('viewBox="0 0 256 256" fill="currentColor"', WEB_UI)
        for key in ("star", "starf", "back", "reply", "archive", "trash"):
            self.assertIn(f"{key}:ic(", WEB_UI, key)

    def test_theme_toggle_swaps_sun_and_moon(self) -> None:
        self.assertIn('class="ico-sun"', WEB_UI)
        self.assertIn('class="ico-moon"', WEB_UI)
        self.assertIn(".themebtn .ico-moon{display:none}", WEB_UI)
        self.assertIn('html[data-theme="light"] .themebtn .ico-sun{display:none}', WEB_UI)
        self.assertIn('html[data-theme="light"] .themebtn .ico-moon{display:block}', WEB_UI)

    def test_no_emoji_or_colour_literals_added_to_icon_markup(self) -> None:
        for ch in WEB_UI:
            code = ord(ch)
            self.assertFalse(0x1F300 <= code <= 0x1FAFF, f"emoji U+{code:04X}")
            self.assertNotEqual(code, 0xFE0F, "emoji variation selector")


if __name__ == "__main__":
    unittest.main()
