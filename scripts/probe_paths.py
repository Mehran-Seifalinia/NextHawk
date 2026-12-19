"""Probe a handful of Next.js paths on a public target, for manual verification."""

from __future__ import annotations

import sys

import httpx

PATHS = [
    "/_next/static/chunks/webpack.js",
    "/build-manifest.json",
    "/app-build-manifest.json",
    "/robots.txt",
    "/manifest.json",
    "/favicon.ico",
    "/_next/static/chunks/main-app.js",
    "/api/health",
    "/.well-known/security.txt",
    "/_next/data/",
    "/_next/image?url=%2Ffavicon.ico&w=64&q=75",
]


def main() -> int:
    base = (sys.argv[1] if len(sys.argv) > 1 else "https://nextjs.org").rstrip("/")
    client = httpx.Client(headers={"User-Agent": "NextHawk"}, timeout=20, follow_redirects=False)
    for path in PATHS:
        try:
            response = client.get(base + path)
        except httpx.HTTPError as exc:
            print(f"ERR  {path}  {type(exc).__name__}")
            continue
        content_type = response.headers.get("content-type", "-")[:40]
        print(f"{response.status_code:>3}  {path:<48} {content_type}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
