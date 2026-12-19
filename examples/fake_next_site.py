"""A small fake Next.js application used by the tests and the demo.

It reproduces the observable behaviour the scanner relies on: __NEXT_DATA__,
_next/static assets, a build id, x-nextjs-cache and a middleware-protected route
that is vulnerable to CVE-2025-29927 in ``vulnerable=True`` mode.
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

_BUILD_ID = "nExTh4wKt3stBui1d"
_BYPASS_HEADER = "x-middleware-subrequest"


@dataclass
class FakeNextConfig:
    """Knobs that change the simulated deployment."""

    version: str = "15.1.0"
    vulnerable_middleware: bool = False
    powered_by: bool = True
    dev_mode: bool = False
    expose_source_map: bool = False
    expose_env: bool = False
    reflected_error_page: bool = False
    static_traversal: bool = False
    missing_headers: list[str] = field(
        default_factory=lambda: [
            "content-security-policy",
            "x-frame-options",
            "x-content-type-options",
            "referrer-policy",
            "permissions-policy",
            "strict-transport-security",
        ]
    )


def _root_html(version: str, build_id: str) -> str:
    payload = {
        "props": {"pageProps": {}},
        "page": "/",
        "query": {},
        "buildId": build_id,
        "runtimeConfig": {},
        "isFallback": False,
    }
    return (
        "<!DOCTYPE html><html><head>"
        f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(payload)}</script>'
        '<script src="/_next/static/chunks/webpack-abc123.js"></script>'
        f'<script src="/_next/static/{build_id}/_buildManifest.js"></script>'
        "</head><body><main>Home</main></body></html>"
    )


class _Handler(BaseHTTPRequestHandler):
    config: FakeNextConfig

    def log_message(self, *args: Any) -> None:
        return

    def _send(self, status: int, body: str, headers: dict[str, str] | None = None) -> None:
        payload = body.encode("utf-8")
        self.send_response(status)
        merged = {"Content-Type": "text/html; charset=utf-8"}
        if self.config.powered_by:
            merged["X-Powered-By"] = "Next.js"
        merged.update(headers or {})
        lowered = {key.lower() for key in merged}
        for header in self.config.missing_headers:
            lowered.discard(header)
        for key, value in merged.items():
            if key.lower() in lowered:
                self.send_header(key, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def do_GET(self) -> None:  # noqa: N802 - http.server API
        path = self.path.split("?", 1)[0]
        config = self.config

        if path == "/":
            extra = {"x-nextjs-cache": "HIT"}
            self._send(200, _root_html(config.version, _BUILD_ID), extra)
            return
        if path == "/admin":
            if config.vulnerable_middleware and self.headers.get(_BYPASS_HEADER):
                self._send(200, "<html><body><h1>Admin dashboard</h1>Sign out</body></html>")
                return
            self._send(307, "Redirecting to /login", {"Location": "/login"})
            return
        if path == "/login":
            self._send(200, "<html><body>Please sign in</body></html>")
            return
        if path in {"/_next/webpack-hmr", "/_next/webpack-hmr/" }:
            if config.dev_mode:
                self._send(200, "self.__next_f=[]", {"Content-Type": "text/javascript"})
            else:
                self._send(404, "not found")
            return
        if path.startswith("/_next/static/") and path.endswith(".js"):
            self._send(200, "console.log('chunk')", {"Content-Type": "text/javascript"})
            return
        if path == "/_next/static/chunks/webpack.js.map":
            if config.expose_source_map:
                self._send(
                    200,
                    json.dumps({"version": 3, "sources": ["webpack://app/src/index.ts"], "mappings": "AAAA"}),
                    {"Content-Type": "application/json"},
                )
            else:
                self._send(404, "not found")
            return
        if path == "/_next/static/chunks/webpack.js":
            self._send(200, "console.log('webpack')", {"Content-Type": "text/javascript"})
            return
        if path.startswith("/_next/data/"):
            if path == f"/_next/data/{_BUILD_ID}/index.json":
                self._send(
                    200,
                    json.dumps({"pageProps": {}, "page": "/", "buildId": _BUILD_ID}),
                    {"Content-Type": "application/json"},
                )
            else:
                self._send(404, "not found")
            return
        if path == "/_next/image":
            self._send(200, "GIF89a", {"Content-Type": "image/gif"})
            return
        if path == "/api/auth/session":
            self._send(
                200,
                json.dumps({"user": None, "expires": "2099-01-01"}),
                {"Content-Type": "application/json"},
            )
            return
        if path == "/api/auth/csrf":
            self._send(200, json.dumps({"csrfToken": "t"}), {"Content-Type": "application/json"})
            return
        if path == "/.env":
            if config.expose_env:
                self._send(200, "DATABASE_URL=postgres://user:pass@db/app\nAUTH_SECRET=abc\n")
            else:
                self._send(404, "not found")
            return
        if path == "/build-manifest.json":
            self._send(200, json.dumps({"pages": {"/": ["static/chunks/main.js"]}}),
                       {"Content-Type": "application/json"})
            return
        if config.static_traversal and "package.json" in self.path:
            self._send(200, json.dumps({"dependencies": {"next": config.version}}),
                       {"Content-Type": "application/json"})
            return
        if config.reflected_error_page and "nexthawkxssprobe" in self.path:
            self._send(404, f"<html><body>Not found: <img src=x></body></html>")
            return
        if "/_next/static/" in self.path and "package.json" in self.path:
            self._send(404, "not found")
            return
        self._send(404, "This page could not be found")


class FakeNextSite:
    """Context manager that serves :class:`FakeNextConfig` on a random port."""

    def __init__(self, config: FakeNextConfig | None = None) -> None:
        self.config = config or FakeNextConfig()
        handler = type("Handler", (_Handler,), {"config": self.config})
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    def __enter__(self) -> "FakeNextSite":
        self._thread.start()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)
