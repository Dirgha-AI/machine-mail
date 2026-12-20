"""PWA manifest, deterministic icons, service-worker cache boundary and routes."""
from __future__ import annotations

import json
import struct
import threading
import unittest
import urllib.error
import urllib.request
import zlib

from inbox.auth import AuthPolicy
from inbox.pwa import SERVICE_WORKER, icon_png, manifest, png_dimensions
from inbox.server import InboxHTTPServer
from inbox.store import InboxStore


def _png_rgba(data: bytes) -> bytes:
    """Decode our filter-0 PNGs back to raw RGBA bytes (test helper)."""
    width, height = png_dimensions(data)
    idat = b""
    offset = 8
    while offset < len(data):
        length = struct.unpack(">I", data[offset:offset + 4])[0]
        tag = data[offset + 4:offset + 8]
        if tag == b"IDAT":
            idat += data[offset + 8:offset + 8 + length]
        offset += 12 + length
    raw = zlib.decompress(idat)
    stride = width * 4
    return b"".join(raw[y * (stride + 1) + 1:(y + 1) * (stride + 1)] for y in range(height))


class TestManifestAndIcons(unittest.TestCase):
    def test_manifest_is_installable(self) -> None:
        m = manifest()
        self.assertEqual(m["start_url"], "/")
        self.assertEqual(m["scope"], "/")
        self.assertEqual(m["display"], "standalone")
        self.assertTrue(m["name"] and m["short_name"])
        sizes = {icon["sizes"] for icon in m["icons"]}
        self.assertIn("192x192", sizes)
        self.assertIn("512x512", sizes)
        self.assertTrue(any(icon["purpose"] == "maskable" for icon in m["icons"]))
        json.dumps(m)  # must be JSON serialisable

    def test_icons_are_deterministic_valid_pngs(self) -> None:
        self.assertEqual(png_dimensions(icon_png(192)), (192, 192))
        self.assertEqual(png_dimensions(icon_png(512)), (512, 512))
        self.assertEqual(png_dimensions(icon_png(512, True)), (512, 512))
        self.assertEqual(icon_png(192), icon_png(192))
        self.assertNotEqual(icon_png(192), icon_png(512))
        self.assertNotEqual(icon_png(512), icon_png(512, True))
        # The standard icon has transparent rounded corners; the maskable one
        # is full-bleed so an Android mask can crop it safely.
        self.assertIn(0, _png_rgba(icon_png(192))[3::4])
        self.assertTrue(all(a == 255 for a in _png_rgba(icon_png(512, True))[3::4]))

    def test_service_worker_never_caches_mail_content(self) -> None:
        sw = SERVICE_WORKER
        shell = next(line for line in sw.splitlines() if line.strip().startswith("const SHELL ="))
        self.assertNotIn("/api/", shell)
        # Non-GET requests are left to the network, and API paths return early.
        self.assertIn('if (req.method !== "GET") return;', sw)
        self.assertIn('url.pathname.startsWith("/api/")', sw)
        # Only the shell is written to the cache.
        self.assertIn('cache.put("/"', sw)
        self.assertNotIn("cache.put(req", sw)
        self.assertIn("offline", sw.lower())


class TestPWARoutes(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InboxStore()
        # Auth enabled: installable-app assets must still be public.
        self.httpd = InboxHTTPServer(
            ("127.0.0.1", 0), self.store, auth=AuthPolicy({"a" * 64: "admin"})
        )
        self.host, self.port = self.httpd.server_address
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.httpd.server_close)
        self.addCleanup(self.httpd.shutdown)

    def _get(self, path: str):
        try:
            with urllib.request.urlopen(f"http://{self.host}:{self.port}{path}", timeout=5) as resp:
                return resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read()

    def test_api_still_requires_auth(self) -> None:
        status, _headers, _body = self._get("/api/state")
        self.assertEqual(status, 401)

    def test_manifest_route_is_public(self) -> None:
        status, headers, body = self._get("/manifest.webmanifest")
        self.assertEqual(status, 200)
        self.assertIn("manifest", headers.get("Content-Type", ""))
        self.assertEqual(json.loads(body)["display"], "standalone")

    def test_service_worker_route(self) -> None:
        status, headers, body = self._get("/sw.js")
        self.assertEqual(status, 200)
        self.assertIn("javascript", headers.get("Content-Type", ""))
        self.assertEqual(headers.get("Service-Worker-Allowed"), "/")
        self.assertIn(b"addEventListener", body)

    def test_icon_routes(self) -> None:
        for path, size in (
            ("/icon-192.png", 192),
            ("/icon-512.png", 512),
            ("/icon-512-maskable.png", 512),
        ):
            status, headers, body = self._get(path)
            self.assertEqual(status, 200)
            self.assertEqual(headers.get("Content-Type"), "image/png")
            self.assertEqual(png_dimensions(body), (size, size))

    def test_console_html_links_manifest_and_registers_worker(self) -> None:
        status, _headers, body = self._get("/")
        self.assertEqual(status, 200)
        html = body.decode("utf-8")
        self.assertIn('rel="manifest"', html)
        self.assertIn("/manifest.webmanifest", html)
        self.assertIn("serviceWorker.register('/sw.js'", html)
        self.assertIn('name="theme-color"', html)


if __name__ == "__main__":
    unittest.main()
