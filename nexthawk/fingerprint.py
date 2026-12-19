"""Next.js fingerprinting: presence, router mode, build id and version hints."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from nexthawk.http import HttpClient, ResponseRecord
from nexthawk.models import Confidence, Fingerprint
from nexthawk.version import Version, parse_version

_NEXT_DATA_RE = re.compile(
    r'<script[^>]+id="__NEXT_DATA__"[^>]*>(?P<json>.*?)</script>', re.DOTALL
)
_BUILD_ID_RE = re.compile(r'/_next/static/(?P<build>[A-Za-z0-9_\-~]{4,})/_buildManifest\.js')
_STATIC_CHUNK_RE = re.compile(r'/_next/static/(chunks|css|media)/[A-Za-z0-9_\-./~]+\.(?:js|css)')
_WEBPACK_HASH_RE = re.compile(r'/_next/static/chunks/webpack-(?P<hash>[A-Za-z0-9]+)\.js')
_IMMUTABLE_CHUNK_RE = re.compile(r'/_next/static/immutable/chunks/')
_VERSION_IN_TEXT_RE = re.compile(r'Next\.js[ /]v?(\d+\.\d+(?:\.\d+)?(?:-[A-Za-z0-9.]+)?)')
_CLIENT_ERROR_RE = re.compile(r"Application error: a client-side exception has occurred")
_FLIGHT_BUILD_ID_RE = re.compile(r'\\?"buildId\\?"\s*:\s*\\?"(?P<build>[A-Za-z0-9_\-~]{4,})\\?"')
_POLYFILLS_RE = re.compile(r'/_next/static/chunks/polyfills-(?P<hash>[A-Za-z0-9]+)\.js')
_SEVERITY_HEADERS = (
    "x-powered-by",
    "x-nextjs-cache",
    "x-nextjs-prerender",
    "x-nextjs-stale-time",
    "x-nextjs-matched-path",
    "x-middleware-rewrite",
    "x-middleware-next",
    "vary",
)


def extract_next_data(html: str) -> dict[str, Any]:
    """Return the parsed ``__NEXT_DATA__`` payload, or an empty dict."""
    match = _NEXT_DATA_RE.search(html or "")
    if not match:
        return {}
    try:
        payload = json.loads(match.group("json"))
    except (json.JSONDecodeError, ValueError):
        return {}
    return payload if isinstance(payload, dict) else {}


def extract_build_id(html: str, headers: dict[str, str] | None = None) -> str | None:
    """Find the Next.js build id from markup or asset paths."""
    data = extract_next_data(html)
    build_id = data.get("buildId")
    if isinstance(build_id, str) and build_id:
        return build_id
    # App Router ships the build id inside the flight payload, not in __NEXT_DATA__.
    flight = _FLIGHT_BUILD_ID_RE.search(html or "")
    if flight:
        return flight.group("build")
    match = _BUILD_ID_RE.search(html or "")
    if match:
        return match.group("build")
    for key, value in (headers or {}).items():
        if key.lower() == "x-nextjs-build-id" and value:
            return value
    return None


def collect_signals(record: ResponseRecord) -> dict[str, str]:
    """Gather every header and body marker that implies Next.js."""
    signals: dict[str, str] = {}
    for name in _SEVERITY_HEADERS:
        value = record.header(name)
        if value:
            signals[name] = value
    body = record.text or ""
    if "__NEXT_DATA__" in body:
        signals["__NEXT_DATA__"] = "present"
    if "/_next/static/" in body:
        signals["_next_static"] = "present"
    if _WEBPACK_HASH_RE.search(body):
        signals["webpack_chunk"] = _WEBPACK_HASH_RE.search(body).group("hash")  # type: ignore[union-attr]
    if _IMMUTABLE_CHUNK_RE.search(body):
        signals["turbopack"] = "immutable chunks"
    polyfills = _POLYFILLS_RE.search(body)
    if polyfills:
        signals["polyfills_hash"] = polyfills.group("hash")
    vary = record.header("vary")
    if vary:
        # Capitalisation and the presence of next-router-segment-prefetch separate
        # the 15+ App Router from the 13/14 generation.
        lowered = vary.lower()
        if "next-router-segment-prefetch" in lowered:
            signals["vary_generation"] = "15+"
        elif "next-router-state-tree" in lowered:
            signals["vary_generation"] = "13-14"
    if _CLIENT_ERROR_RE.search(body):
        signals["client_error_page"] = "present"
    if "text/x-component" in record.header("content-type"):
        signals["rsc"] = "component payload"
    elif 'href="/?_rsc' in body or "?_rsc=" in body:
        signals["rsc"] = "rsc link present"
    return signals


# Signals that only a Next.js deployment produces. ``vary`` and a bare ``rsc``
# marker are excluded because a gateway or a CDN can emit them too.
_STRONG_SIGNALS = frozenset(
    {
        "x-powered-by",
        "x-nextjs-cache",
        "x-nextjs-prerender",
        "x-nextjs-stale-time",
        "x-nextjs-matched-path",
        "x-middleware-rewrite",
        "x-middleware-next",
        "__NEXT_DATA__",
        "_next_static",
        "webpack_chunk",
        "polyfills_hash",
        "turbopack",
    }
)


def _has_strong_signal(signals: dict[str, str]) -> bool:
    """True when at least one signal can only come from Next.js."""
    return any(name in signals for name in _STRONG_SIGNALS)


def infer_version_from_text(text: str) -> str | None:
    """Look for an explicit ``Next.js <version>`` mention (error pages, docs)."""
    if not text:
        return None
    match = _VERSION_IN_TEXT_RE.search(text)
    if match:
        return match.group(1)
    return None


def infer_router(html: str, headers: dict[str, str]) -> str | None:
    """Distinguish App Router from the legacy Pages Router."""
    content_type = ""
    for key, value in headers.items():
        if key.lower() == "content-type":
            content_type = value.lower()
    if "text/x-component" in content_type or "next-router-state-tree" in {
        k.lower() for k in headers
    }:
        return "app"
    if "__NEXT_DATA__" in (html or ""):
        return "pages"
    if re.search(r'/_next/static/(?:chunks|css)/app/', html or ""):
        return "app"
    if _IMMUTABLE_CHUNK_RE.search(html or ""):
        return "app"
    if "_rsc" in (html or ""):
        return "app"
    return None


@dataclass
class Fingerprinter:
    """Probes the target root and a few asset paths to identify Next.js."""

    client: HttpClient

    def scan(self, target: str) -> Fingerprint:
        fingerprint = Fingerprint(url=target)
        root = self.client.get("/")
        fingerprint.headers = {
            key: value
            for key, value in root.headers.items()
            if key.lower() in {*_SEVERITY_HEADERS, "server", "content-type", "set-cookie", "via"}
        }
        fingerprint.signals = collect_signals(root)
        # Only a signal that Next.js itself produces proves the framework. A
        # gateway can echo a Vary header or redirect an unknown path to a fixed
        # host, which used to be enough to claim Next.js on a non-Next.js site.
        fingerprint.is_nextjs = _has_strong_signal(fingerprint.signals) or self._probe_static()
        if not fingerprint.is_nextjs:
            return fingerprint

        html = root.text or ""
        fingerprint.build_id = extract_build_id(html, root.headers)
        fingerprint.next_data = extract_next_data(html)
        fingerprint.router = infer_router(html, root.headers)

        explicit = infer_version_from_text(html)
        if explicit:
            fingerprint.version = explicit
            fingerprint.version_confidence = Confidence.FIRM
        else:
            guessed = self._guess_version_from_assets(html)
            if guessed:
                fingerprint.version = guessed
                fingerprint.version_confidence = Confidence.TENTATIVE

        if fingerprint.build_id and fingerprint.router == "pages":
            probe = self.client.get(f"/_next/data/{fingerprint.build_id}/index.json")
            if probe.ok and "application/json" in probe.header("content-type").lower():
                fingerprint.signals["next_data_endpoint"] = fingerprint.build_id
                if not fingerprint.version:
                    fingerprint.version = self._version_from_json(probe.text)
                fingerprint.version_confidence = (
                    Confidence.FIRM if fingerprint.version else fingerprint.version_confidence
                )
        if fingerprint.build_id:
            fingerprint.source_maps = self._discover_maps(html, fingerprint.build_id)
        fingerprint.signals.update(self._generation_signals())
        return fingerprint

    def _generation_signals(self) -> dict[str, str]:
        """Distinguish the App Router generations from their RSC behaviour.

        Next.js 16 rejects a bare ``RSC: 1`` request with a redirect that adds the
        ``_rsc`` cache-buster, while 13/14/15 answer with the component payload.
        """
        probe = self.client.get("/", headers={"RSC": "1"})
        if probe.status == 307 and "_rsc" in probe.header("location"):
            return {"rsc_generation": "16+", "rsc_hint": "redirects to _rsc"}
        if probe.status == 200 and "text/x-component" in probe.header("content-type"):
            return {"rsc_generation": "15 or earlier", "rsc_hint": "bare RSC accepted"}
        return {}

    def _probe_static(self) -> bool:
        """Confirm Next.js from an asset response, not from a redirect.

        A gateway that answers every unknown path with a redirect to a fixed
        host looks identical to a real asset route if only the status is read.
        Only a response that actually carries JavaScript, or a redirect that
        stays on the target host, counts as evidence.
        """
        probe = self.client.get("/_next/static/chunks/webpack.js")
        if probe.error or probe.status is None:
            return False
        if 300 <= probe.status < 400:
            # A redirect means nothing here. It counts only when it points back at
            # the same host, which a real static route never needs to do.
            location = probe.header("location").strip()
            if not location or not self._same_origin(location):
                return False
            return True
        if probe.status in {401, 403}:
            return True
        if probe.status != 200:
            return False
        content_type = probe.header("content-type").lower()
        body = probe.text or ""
        if "javascript" in content_type or "ecmascript" in content_type:
            return True
        return "webpack" in body.lower() or "__next" in body.lower()

    def _same_origin(self, location: str) -> bool:
        """True when a Location header points at the scanned host."""
        from urllib.parse import urlparse

        target = urlparse(self.client.base_url).hostname or ""
        candidate = urlparse(location).hostname or ""
        if not candidate:
            # A path-only location is same-origin by definition.
            return location.startswith("/")
        return candidate.lower() == target.lower()

    def _guess_version_from_assets(self, html: str) -> str | None:
        """Compare known chunk hashes when an explicit version is not published."""
        polyfills = _POLYFILLS_RE.search(html or "")
        if polyfills:
            version = version_from_polyfills_hash(polyfills.group("hash"))
            if version:
                return version
        webpack = _WEBPACK_HASH_RE.search(html or "")
        if not webpack:
            return None
        return version_from_webpack_hash(webpack.group("hash"))

    def _version_from_json(self, text: str) -> str | None:
        try:
            payload = json.loads(text)
        except (json.JSONDecodeError, ValueError):
            return None
        if isinstance(payload, dict):
            for key in ("version", "nextVersion"):
                value = payload.get(key)
                if isinstance(value, str) and parse_version(value):
                    return value
            runtime = payload.get("runtimeConfig")
            if isinstance(runtime, dict):
                for key, value in runtime.items():
                    if "version" in key.lower() and isinstance(value, str) and parse_version(value):
                        return value
        return None

    def _discover_maps(self, html: str, build_id: str) -> list[str]:
        maps: list[str] = []
        candidates = [
            f"/_next/static/{build_id}/_buildManifest.js.map",
            "/_next/static/chunks/webpack.js.map",
            "/app-build-manifest.json",
            "/build-manifest.json",
        ]
        for candidate in candidates:
            record = self.client.get(candidate)
            if record.ok:
                maps.append(candidate)
        for match in _STATIC_CHUNK_RE.finditer(html or ""):
            chunk = match.group(0)
            if len(maps) >= 25:
                break
            if f"{chunk}.map" not in maps:
                maps.append(f"{chunk}.map")
        return maps


def version_from_webpack_hash(webpack_hash: str) -> str | None:
    """Map a webpack chunk hash to a Next.js version when the mapping is known.

    The mapping lives in the advisory bundle. An unknown hash yields ``None``
    rather than a guess, because a wrong version silently changes CVE verdicts.
    """
    from nexthawk.cve import webpack_hash_index  # local import avoids a cycle

    return webpack_hash_index().get(webpack_hash)


def version_from_polyfills_hash(polyfills_hash: str) -> str | None:
    """Map the ``polyfills-<hash>.js`` asset to a Next.js version.

    Unlike the per-build chunk hashes, the polyfills hash is stable across builds
    of the same release line, so it is a usable version key.
    """
    if _POLYFILL_VERSIONS is not None:
        version = _POLYFILL_VERSIONS.get(polyfills_hash)
        return str(version) if version else None
    path = Path(__file__).resolve().parent / "data" / "polyfills_hashes.json"
    if not path.exists():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None
    version = payload.get(polyfills_hash)
    return str(version) if version else None


# The single-file build assigns the decoded mapping here.
_POLYFILL_VERSIONS: dict[str, str] | None = None


def annotate_version_confidence(fingerprint: Fingerprint, version: str | None) -> Version | None:
    """Parse the fingerprint version and downgrade confidence for weak evidence."""
    parsed = parse_version(version or fingerprint.version)
    if parsed and fingerprint.version_confidence is Confidence.TENTATIVE:
        fingerprint.signals["version_source"] = "asset-heuristic"
    return parsed
