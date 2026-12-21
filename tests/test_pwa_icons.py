"""DakYak mascot PWA icons: palette, transparency, maskable safe zone, SW bump."""
from __future__ import annotations

import struct
import unittest
import zlib

from inbox.pwa import SERVICE_WORKER, THEME_COLOR, icon_png, manifest, png_dimensions

BG = (0x0A, 0x0A, 0x0B, 255)  # THEME_COLOR #0a0a0b


def _rgba(data: bytes) -> tuple[int, int, list[tuple[int, int, int, int]]]:
    """Decode a filter-0 RGBA PNG (the format icon_png guarantees) to pixels."""
    width, height = png_dimensions(data)
    idat = b""
    offset = 8
    while offset < len(data):
        length = struct.unpack(">I", data[offset:offset + 4])[0]
        if data[offset + 4:offset + 8] == b"IDAT":
            idat += data[offset + 8:offset + 8 + length]
        offset += 12 + length
    raw = zlib.decompress(idat)
    stride = width * 4
    pixels = []
    for y in range(height):
        row = raw[y * (stride + 1):(y + 1) * (stride + 1)]
        if row[0] != 0:
            raise AssertionError("icon PNG must use filter 0")
        pixels.extend(tuple(row[1 + i:1 + i + 4]) for i in range(0, stride, 4))
    return width, height, pixels


class TestDakYakIcons(unittest.TestCase):
    def test_theme_colour_matches_icon_background(self) -> None:
        self.assertEqual(THEME_COLOR, "#0a0a0b")

    def test_mascot_palette_present_in_every_icon(self) -> None:
        # DakYak's own colours from assets/dakyak.svg: cream badge, brown fur, red postbox.
        for args in ((192, False), (512, False), (512, True)):
            _w, _h, px = _rgba(icon_png(*args))
            colours = set(px)
            self.assertIn((0xFB, 0xF5, 0xEA, 255), colours, args)  # cream badge
            self.assertIn((0x6B, 0x4A, 0x33, 255), colours, args)  # shaggy head
            self.assertIn((0xC0, 0x39, 0x2B, 255), colours, args)  # postbox
            self.assertIn(BG, colours, args)  # dark theme background

    def test_any_icons_have_transparent_rounded_corners(self) -> None:
        for size in (192, 512):
            w, h, px = _rgba(icon_png(size))
            self.assertEqual((w, h), (size, size))
            self.assertEqual(px[0][3], 0)  # top-left corner is outside the rounded square
            self.assertEqual(px[-1][3], 0)  # bottom-right too
            self.assertEqual(px[(size // 2) * size + 2][3], 255)  # mid-left edge is solid

    def test_maskable_is_full_bleed_with_mascot_in_safe_zone(self) -> None:
        w, h, px = _rgba(icon_png(512, True))
        self.assertTrue(all(p[3] == 255 for p in px), "maskable icon must be fully opaque")
        # Central 80% safe zone: everything outside it is pure theme background.
        lo, hi = 51, 461  # 512 * 0.10 .. 512 * 0.90
        for y in range(h):
            row = y * w
            for x in range(w):
                if x < lo or x >= hi or y < lo or y >= hi:
                    if px[row + x] != BG:
                        self.fail(f"mascot pixel outside safe zone at ({x},{y})")

    def test_embedded_icons_replace_envelope_and_keep_fallback(self) -> None:
        # Fallback generator still serves non-standard sizes deterministically.
        self.assertEqual(png_dimensions(icon_png(64)), (64, 64))
        self.assertEqual(icon_png(64), icon_png(64))
        self.assertNotEqual(icon_png(64), icon_png(64, True))
        with self.assertRaises(ValueError):
            icon_png(8)

    def test_manifest_lists_dakyak_icon_paths(self) -> None:
        icons = {icon["src"]: icon for icon in manifest()["icons"]}
        self.assertEqual(icons["/icon-192.png"]["sizes"], "192x192")
        self.assertEqual(icons["/icon-192.png"]["purpose"], "any")
        self.assertEqual(icons["/icon-512.png"]["sizes"], "512x512")
        self.assertEqual(icons["/icon-512.png"]["purpose"], "any")
        self.assertEqual(icons["/icon-512-maskable.png"]["sizes"], "512x512")
        self.assertEqual(icons["/icon-512-maskable.png"]["purpose"], "maskable")
        for icon in icons.values():
            self.assertEqual(icon["type"], "image/png")

    def test_service_worker_cache_version_bumped(self) -> None:
        self.assertIn('const SHELL_CACHE = "inbox-shell-v4";', SERVICE_WORKER)
        shell = next(line for line in SERVICE_WORKER.splitlines() if line.strip().startswith("const SHELL ="))
        for path in ("/", "/manifest.webmanifest", "/icon-192.png", "/icon-512.png", "/icon-512-maskable.png"):
            self.assertIn(f'"{path}"', shell)


if __name__ == "__main__":
    unittest.main()
