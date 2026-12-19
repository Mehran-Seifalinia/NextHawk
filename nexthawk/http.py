"""HTTP transport with scope enforcement, rate limiting and dry-run support."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

import httpx

from nexthawk.auth import AuthConfig
from nexthawk.policy import SafetyPolicy, Scope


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


@dataclass
class HttpClient:
    """Thin httpx wrapper that enforces scope and records traffic."""

    base_url: str
    scope: Scope
    policy: SafetyPolicy
    auth: AuthConfig = field(default_factory=AuthConfig)
    extra_headers: dict[str, str] = field(default_factory=dict)
    logger: Any = None
    history: list[ResponseRecord] = field(default_factory=list)

    def __post_init__(self) -> None:
        self._limiter = RateLimiter(self.policy.max_requests_per_second)
        self._client = httpx.Client(
            timeout=self.policy.timeout,
            follow_redirects=self.policy.follow_redirects,
            verify=True,
            headers=self._default_headers(),
        )

    def _default_headers(self) -> dict[str, str]:
        headers = {
            "User-Agent": self.policy.user_agent,
            "Accept": "*/*",
        }
        headers.update(self.auth.apply_headers())
        headers.update(self.extra_headers)
        return headers

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "HttpClient":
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
        send_headers = dict(headers or {})
        started = time.monotonic()
        try:
            response = self._client.request(
                method.upper(),
                url,
                params=params,
                headers=send_headers,
                content=content,
                follow_redirects=allow_redirects,
            )
            elapsed = (time.monotonic() - started) * 1000
            record = ResponseRecord(
                url=str(response.url),
                method=method.upper(),
                status=response.status_code,
                headers=dict(response.headers),
                text=response.text[:200_000],
                elapsed_ms=elapsed,
                request_headers=send_headers,
            )
        except httpx.HTTPError as exc:
            elapsed = (time.monotonic() - started) * 1000
            record = ResponseRecord(
                url=url,
                method=method.upper(),
                error=f"{type(exc).__name__}: {exc}",
                elapsed_ms=elapsed,
                request_headers=send_headers,
            )
        self.history.append(record)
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
