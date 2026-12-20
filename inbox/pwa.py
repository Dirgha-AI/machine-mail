"""Installable web-app assets for the Inbox console (stdlib only).

Serves the pieces a browser needs to install the console as an app:

* ``/manifest.webmanifest`` - name, icons, standalone display;
* ``/sw.js`` - a service worker whose offline cache boundary is deliberately
  narrow: the app shell is cached, mail content (``/api/*``) and every
  non-GET request are never cached;
* ``/icon-192.png`` / ``/icon-512.png`` - deterministic PNG icons generated
  here (no image dependency, no binary asset in the repo).

Installability requires a secure context: ``https://`` or ``localhost``.
On a plain-HTTP LAN address the manifest is still served but Android/Chrome
will not offer installation and the service worker will not register.
"""
from __future__ import annotations

import struct
import zlib
from functools import lru_cache

APP_NAME = "Dirgha Mail — Inbox"
APP_SHORT_NAME = "Dirgha Mail"
THEME_COLOR = "#0a0a0b"
BACKGROUND_COLOR = "#0a0a0b"


def manifest() -> dict:
    return {
        "name": APP_NAME,
        "short_name": APP_SHORT_NAME,
        "description": "Agent mail console for machines: threads, trust badges and gated actions.",
        "id": "/",
        "start_url": "/",
        "scope": "/",
        "display": "standalone",
        "orientation": "any",
        "background_color": BACKGROUND_COLOR,
        "theme_color": THEME_COLOR,
        "icons": [
            {"src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any"},
            {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any"},
            {"src": "/icon-512-maskable.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable"},
        ],
    }


# Offline read cache boundary (documented in docs/29):
#   cached     : the app shell ("/"), manifest and icons;
#   not cached : /api/* responses (mail bodies/flags), SSE, attachments;
#   not cached : any non-GET request (compose/send/actions need the network).
# Offline therefore means "shell + an explicit offline notice", never stale
# mail content on the device.
SERVICE_WORKER = r"""/* Inbox service worker - offline read cache boundary.
 * Cached: app shell, manifest, icons.
 * Never cached: /api/* (mail content), /api/events (SSE), non-GET requests.
 * Bump SHELL_CACHE when shipping a new shell.
 */
const SHELL_CACHE = "inbox-shell-v1";
const SHELL = ["/", "/manifest.webmanifest", "/icon-192.png", "/icon-512.png", "/icon-512-maskable.png"];
const OFFLINE_HTML = "<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>Offline - Dirgha Mail</title><body style='font:14px system-ui;background:#0a0a0b;color:#f5f5f7;padding:2rem'><h1 style='font-size:1.1rem'>Offline</h1><p>The console shell is cached, but mail content is never cached on this device. Reconnect to read or send mail.</p>";

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(SHELL_CACHE)
      .then((cache) => cache.addAll(SHELL))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== SHELL_CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  const url = new URL(req.url);
  // Network-only: non-GET, cross-origin, and every mail API/stream path.
  if (req.method !== "GET") return;
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith("/api/")) return;

  if (req.mode === "navigate") {
    // Network-first so a deployed shell update is picked up; shell on failure.
    event.respondWith(
      fetch(req)
        .then((resp) => {
          const copy = resp.clone();
          caches.open(SHELL_CACHE).then((cache) => cache.put("/", copy)).catch(() => {});
          return resp;
        })
        .catch(() =>
          caches.match("/").then((hit) => hit || new Response(OFFLINE_HTML, { headers: { "Content-Type": "text/html" } }))
        )
    );
    return;
  }

  event.respondWith(caches.match(req).then((hit) => hit || fetch(req)));
});
"""


def service_worker() -> str:
    return SERVICE_WORKER


def _chunk(tag: bytes, data: bytes) -> bytes:
    return (
        struct.pack(">I", len(data))
        + tag
        + data
        + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    )


def _seg_distance(px: float, py: float, ax: float, ay: float, bx: float, by: float) -> float:
    dx, dy = bx - ax, by - ay
    length2 = dx * dx + dy * dy
    t = 0.0 if length2 == 0 else max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / length2))
    cx, cy = ax + t * dx, ay + t * dy
    return ((px - cx) ** 2 + (py - cy) ** 2) ** 0.5


@lru_cache(maxsize=8)
def icon_png(size: int = 192, maskable: bool = False) -> bytes:
    """Deterministic dark icon with a light envelope glyph.

    ``maskable=True`` fills the whole square (a platform mask may crop the
    edges); the glyph already sits inside the central safe zone.
    """
    if size < 16 or size > 1024:
        raise ValueError("icon size out of range")
    s = float(size)
    radius = s * 0.22
    rows: list[bytes] = []
    for y in range(size):
        row = bytearray()
        for x in range(size):
            px, py = x + 0.5, y + 0.5
            if not maskable:
                # Rounded-square mask.
                cx = min(max(px, radius), s - radius)
                cy = min(max(py, radius), s - radius)
                if (px - cx) ** 2 + (py - cy) ** 2 > radius * radius:
                    row += b"\x00\x00\x00\x00"
                    continue
            r, g, b, a = 0x0A, 0x0A, 0x0B, 255
            # Envelope outline: body rectangle + flap.
            bx0, bx1 = s * 0.20, s * 0.80
            by0, by1 = s * 0.30, s * 0.70
            edge = s * 0.030
            on_body = (
                (bx0 <= px <= bx1 and (abs(py - by0) <= edge or abs(py - by1) <= edge))
                or (by0 <= py <= by1 and (abs(px - bx0) <= edge or abs(px - bx1) <= edge))
            )
            on_flap = _seg_distance(px, py, bx0, by0, s * 0.5, s * 0.56) <= edge or _seg_distance(
                px, py, s * 0.5, s * 0.56, bx1, by0
            ) <= edge
            if on_body or on_flap:
                r, g, b = 0xF5, 0xF5, 0xF7
            row += bytes((r, g, b, a))
        rows.append(bytes(row))
    raw = b"".join(b"\x00" + row for row in rows)
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", zlib.compress(raw, 9))
        + _chunk(b"IEND", b"")
    )


def png_dimensions(data: bytes) -> tuple[int, int]:
    """Read (width, height) from a PNG IHDR - used by tests and handlers."""
    if not data.startswith(b"\x89PNG\r\n\x1a\n") or data[12:16] != b"IHDR":
        raise ValueError("not a PNG")
    width, height = struct.unpack(">II", data[16:24])
    return width, height
