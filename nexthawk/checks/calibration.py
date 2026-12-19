"""Detect a catch-all target before any path check trusts a status code.

Many Next.js deployments answer every unknown path with the application shell
and HTTP 200, either through a Next.js catch-all route, a client-rendered 404 or
a misconfigured proxy. A status code alone therefore proves nothing: the same
document comes back for ``/_next/webpack-hmr`` and for a path that cannot exist.

The calibration probes two impossible paths once per scan and records how the
target answers them. Every check that tests a path consults the result.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field

from nexthawk.http import HttpClient, ResponseRecord

# These two paths cannot exist on any real deployment, so whatever comes back is
# the target's answer to a missing path.
CALIBRATION_PATHS = (
    "/nexthawk-calibration-7f3a1c9e",
    "/nexthawk-calibration-2b8d4f11.html",
)

# Markers that identify a real Next.js artifact rather than an application page.
_ARTIFACT_MARKERS = (
    "self.__next_f",
    "__NEXT_DATA__",
    "webpackChunk",
    "self.webpackChunk",
    '"dependencies"',
    '"mappings"',
    "sourceMappingURL",
)


def signature(record: ResponseRecord) -> str:
    """Fingerprint a response so a per-route nonce does not defeat the match."""
    body = record.text or ""
    if not body:
        return f"empty:{record.status}"
    normalised = re.sub(r"\s+", " ", body).strip()
    normalised = re.sub(
        r'"(buildId|nonce|requestId|traceId)"\s*:\s*"[^"]*"', r'"\1":""', normalised
    )
    digest = hashlib.sha256(normalised[:40_000].encode("utf-8", "replace")).hexdigest()
    return f"{record.status}:{len(body)}:{digest[:16]}"


@dataclass
class Calibration:
    """How the target answers a path that cannot exist."""

    signatures: set[str] = field(default_factory=set)
    statuses: set[int] = field(default_factory=set)
    catch_all: bool = False
    note: str = ""

    def is_generic(self, record: ResponseRecord) -> bool:
        """True when this response is the target's generic answer to any path."""
        if record.status is None:
            return True
        if not self.catch_all:
            return False
        if record.status in self.statuses:
            return True
        return signature(record) in self.signatures

    def is_missing(self, record: ResponseRecord) -> bool:
        """Alias kept for readability at call sites."""
        return self.is_generic(record)


def looks_like_app_page(body: str) -> bool:
    """True when a body is an HTML application page rather than an artifact."""
    lowered = (body or "").lstrip().lower()
    if not lowered.startswith(("<!doctype html", "<html")):
        return False
    return not any(marker.lower() in lowered for marker in _ARTIFACT_MARKERS)


def first_line(body: str, limit: int = 90) -> str:
    """The first meaningful line of a body, for compact evidence."""
    for line in (body or "").splitlines():
        stripped = line.strip()
        if stripped:
            return stripped[:limit]
    return ""


def calibrate(client: HttpClient) -> Calibration:
    """Probe the impossible paths and describe the target's behaviour."""
    records = [client.get(path) for path in CALIBRATION_PATHS]
    usable = [item for item in records if item.status is not None]
    if not usable:
        return Calibration(note="calibration failed, every request errored")
    signatures = {signature(item) for item in usable}
    statuses = {item.status for item in usable if item.status is not None}
    catch_all = any(
        (item.status is not None and item.status < 400)
        or (item.status is not None and item.status >= 400 and len(item.text) > 2000)
        for item in usable
    )
    note = f"missing paths answer HTTP {sorted(statuses)}"
    if catch_all:
        note += ", catch-all page detected"
    return Calibration(signatures=signatures, statuses=statuses, catch_all=catch_all, note=note)
