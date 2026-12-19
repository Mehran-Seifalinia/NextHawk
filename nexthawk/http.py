"""HTTP transport with scope enforcement, rate limiting and dry-run support.

Only the Python standard library is used so that the single-file build runs
without any installed package.
"""

from __future__ import annotations

import gzip
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from nexthawk.auth import AuthConfig
from nexthawk.policy import SafetyPolicy, Scope

MAX_BODY = 200_000


@dataclass
class ResponseRecord:
    """A trimmed record of one HTTP exchange, safe to serialise."""

    url: str
    method: str
    status: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    text: str = ""
    elapsed_ms: float = 0.0
    error: str | None = None
    request_headers: dict[str, str] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.status is not None and 200 <= self.status < 300

    def header(self, name: str, default: str = "") -> str:
        lowered = name.lower()
        for key, value in self.headers.items():
            if key.lower() == lowered:
                return value
        return default

    def describe(self, limit: int = 400) -> str:
        if self.error:
            return f"ERROR {self.error}"
        body = " ".join(self.text.split())[:limit]
        return f"HTTP {self.status} | {body}"


class RateLimiter:
    """Simple monotonic-interval limiter shared by a scan."""

    def __init__(self, max_per_second: float) -> None:
        self.min_interval = 0.0 if max_per_second <= 0 else 1.0 / max_per_second
        self._last = 0.0

    def wait(self) -> None:
        if self.min_interval <= 0:
            return
        now = time.monotonic()
        delta = now - self._last
        if delta < self.min_interval:
            time.sleep(self.min_interval - delta)
        self._last = time.monotonic()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Keep redirects visible so a check can inspect the Location header."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, D102
        return None


def _decode_body(raw: bytes, encoding: str) -> str:
    if not raw:
        return ""
    encoding = (encoding or "").lower()
    try:
        if encoding == "gzip":
            raw = gzip.decompress(raw)
        elif encoding == "deflate":
            raw = zlib.decompress(raw, -zlib.MAX_WBITS)
    except (OSError, zlib.error):
        pass
    for codec in ("utf-8", "latin-1"):
        try:
            return raw.decode(codec)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


@dataclass
class HttpClient:
    """Thin urllib wrapper that enforces scope and records traffic."""

    base_url: str
    scope: Scope
    policy: SafetyPolicy
    auth: AuthConfig = field(default_factory=AuthConfig)
    extra_headers: dict[str, str] = field(default_factory=dict)
    logger: Any = None
    progress: Any = None
    history: list[ResponseRecord] = field(default_factory=list)

    def __post_init__(self) -> None:
        self._limiter = RateLimiter(self.policy.max_requests_per_second)
        handlers: list[Any] = []
        if not self.policy.follow_redirects:
            handlers.append(_NoRedirect())
        self._opener = urllib.request.build_opener(*handlers)

    def _default_headers(self) -> dict[str, str]:
        headers = {
            "User-Agent": self.policy.user_agent,
            "Accept": "*/*",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "close",
        }
        headers.update(self.auth.apply_headers())
        headers.update(self.extra_headers)
        return headers

    def close(self) -> None:
        return

    def __enter__(self) -> HttpClient:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def request(
        self,
        method: str,
        path_or_url: str,
        *,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        content: bytes | str | None = None,
        allow_redirects: bool | None = None,
    ) -> ResponseRecord:
        url = self.absolute(path_or_url)
        if params:
            separator = "&" if "?" in url else "?"
            url = f"{url}{separator}{urllib.parse.urlencode(params)}"
        self.scope.check(url)
        if self.policy.dry_run:
            record = ResponseRecord(
                url=url,
                method=method.upper(),
                status=None,
                error="dry-run: request not sent",
                request_headers=dict(headers or {}),
            )
            self.history.append(record)
            if self.logger:
                self.logger.debug("DRY-RUN %s %s", method.upper(), url)
            return record

        self._limiter.wait()
        send_headers = self._default_headers()
        send_headers.update(headers or {})
        payload = content.encode("utf-8") if isinstance(content, str) else content
        request = urllib.request.Request(
            url, data=payload, headers=send_headers, method=method.upper()
        )
        started = time.monotonic()
        try:
            with self._opener.open(request, timeout=self.policy.timeout) as response:
                raw = response.read(MAX_BODY)
                record = ResponseRecord(
                    url=response.geturl(),
                    method=method.upper(),
                    status=response.status,
                    headers={key: value for key, value in response.headers.items()},
                    text=_decode_body(raw, response.headers.get("Content-Encoding", "")),
                    elapsed_ms=(time.monotonic() - started) * 1000,
                    request_headers=send_headers,
                )
        except urllib.error.HTTPError as exc:
            raw = exc.read(MAX_BODY) if hasattr(exc, "read") else b""
            record = ResponseRecord(
                url=url,
                method=method.upper(),
                status=exc.code,
                headers={key: value for key, value in (exc.headers or {}).items()},
                text=_decode_body(raw, (exc.headers or {}).get("Content-Encoding", "")),
                elapsed_ms=(time.monotonic() - started) * 1000,
                request_headers=send_headers,
            )
        except (urllib.error.URLError, OSError, ValueError) as exc:
            reason = getattr(exc, "reason", exc)
            record = ResponseRecord(
                url=url,
                method=method.upper(),
                error=f"{type(exc).__name__}: {reason}",
                elapsed_ms=(time.monotonic() - started) * 1000,
                request_headers=send_headers,
            )
        self.history.append(record)
        if self.progress is not None:
            self.progress.advance()
        if self.logger:
            self.logger.debug(
                "%s %s -> %s (%d ms)",
                method.upper(),
                url,
                record.status or record.error,
                int(record.elapsed_ms),
            )
        return record

    def get(self, path_or_url: str, **kwargs: Any) -> ResponseRecord:
        return self.request("GET", path_or_url, **kwargs)

    def head(self, path_or_url: str, **kwargs: Any) -> ResponseRecord:
        return self.request("HEAD", path_or_url, **kwargs)

    def options(self, path_or_url: str, **kwargs: Any) -> ResponseRecord:
        return self.request("OPTIONS", path_or_url, **kwargs)

    def absolute(self, path_or_url: str) -> str:
        if path_or_url.startswith(("http://", "https://")):
            return path_or_url
        if not path_or_url.startswith("/"):
            path_or_url = "/" + path_or_url
        return self.base_url.rstrip("/") + path_or_url


def resolve_target(target: str) -> str:
    """Return a normalised base URL for a user supplied target."""
    if "://" not in target:
        target = f"https://{target}"
    parsed = urlparse(target)
    if not parsed.hostname:
        raise ValueError(f"cannot determine host from target: {target!r}")
    if not parsed.scheme:
        raise ValueError(f"cannot determine scheme from target: {target!r}")
    return target.rstrip("/")
