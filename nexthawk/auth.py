"""Authentication support: bearer tokens, cookies, basic auth and custom headers."""

from __future__ import annotations

import base64
import http.cookiejar
from dataclasses import dataclass, field
from pathlib import Path


class AuthError(ValueError):
    """Raised when an authentication configuration is unusable."""


def _parse_raw_cookie(raw: str) -> dict[str, str]:
    cookies: dict[str, str] = {}
    for chunk in raw.split(";"):
        chunk = chunk.strip()
        if not chunk or "=" not in chunk:
            continue
        name, _, value = chunk.partition("=")
        cookies[name.strip()] = value.strip()
    return cookies


def load_netscape_cookies(path: Path) -> dict[str, str]:
    """Read a ``cookies.txt`` file in Netscape format and keep name/value pairs."""
    jar = http.cookiejar.MozillaCookieJar(str(path))
    try:
        jar.load(ignore_discard=True, ignore_expires=True)
    except (OSError, http.cookiejar.LoadError) as exc:
        raise AuthError(f"cannot read cookie file {path}: {exc}") from exc
    return {cookie.name: cookie.value for cookie in jar}


@dataclass
class AuthConfig:
    """Everything needed to replay an authenticated session."""

    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)

    @property
    def enabled(self) -> bool:
        return bool(self.headers or self.cookies)

    def apply_headers(self) -> dict[str, str]:
        """Return headers including a serialised ``Cookie`` header."""
        headers = dict(self.headers)
        if self.cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        return headers

    def to_dict(self) -> dict[str, object]:
        return {
            "header_names": sorted(self.headers),
            "cookie_count": len(self.cookies),
        }

    @classmethod
    def build(
        cls,
        *,
        token: str | None = None,
        cookie: str | None = None,
        cookie_file: Path | None = None,
        basic: str | None = None,
        headers: list[str] | None = None,
    ) -> "AuthConfig":
        config = cls()
        if token:
            config.headers["Authorization"] = f"Bearer {token}"
        if basic:
            if ":" not in basic:
                raise AuthError("--basic expects USER:PASSWORD")
            encoded = base64.b64encode(basic.encode("utf-8")).decode("ascii")
            config.headers["Authorization"] = f"Basic {encoded}"
        if cookie:
            config.cookies.update(_parse_raw_cookie(cookie))
        if cookie_file:
            if not cookie_file.exists():
                raise AuthError(f"cookie file not found: {cookie_file}")
            config.cookies.update(load_netscape_cookies(cookie_file))
        for raw in headers or []:
            if ":" not in raw:
                raise AuthError(f"custom header must be 'Name: value', got {raw!r}")
            name, _, value = raw.partition(":")
            config.headers[name.strip()] = value.strip()
        return config
