"""Discovery of sensitive and well-known Next.js paths."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from nexthawk.http import HttpClient, ResponseRecord
from nexthawk.models import Category, Confidence, Evidence, Finding, Severity

DATA_DIR = Path(__file__).resolve().parents[1] / "data"
PATHS_PATH = DATA_DIR / "paths.json"

# The single-file build assigns a mapping here; see nexthawk/cve.py.
_EMBEDDED_DATA: dict[str, Any] | None = None

_JSON_MARKERS = ("application/json",)
_ENV_RE = re.compile(r"^[A-Z0-9_]{3,}=(.+)$", re.MULTILINE)
_SECRET_HINTS = re.compile(
    r"(STRIPE|DATABASE_URL|SECRET|PRIVATE_KEY|API_KEY|ACCESS_TOKEN|AUTH_SECRET|SMTP|MONGO)",
    re.IGNORECASE,
)

# A site that answers every unknown path with the same document (a catch-all or
# a client-rendered 404 served with 200) would otherwise produce a finding for
# every path in the list. Two impossible paths are probed first, and any path
# whose response matches one of them is treated as non-existent.
_CALIBRATION_PATHS = (
    "/nexthawk-calibration-7f3a1c9e",
    "/nexthawk-calibration-2b8d4f11.html",
)


@dataclass
class PathSpec:
    path: str
    method: str = "GET"
    category: Category = Category.SENSITIVE_PATH
    severity: Severity = Severity.INFO
    description: str = ""
    intrusive: bool = False
    router: str | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> PathSpec:
        return cls(
            path=str(raw["path"]),
            method=str(raw.get("method", "GET")).upper(),
            category=Category(str(raw.get("category", "sensitive_path"))),
            severity=Severity(str(raw.get("severity", "info"))),
            description=str(raw.get("description", "")),
            intrusive=bool(raw.get("intrusive", False)),
            router=raw.get("router"),
        )


def load_paths(path: Path | None = None) -> list[PathSpec]:
    if path is None and _EMBEDDED_DATA is not None:
        payload = _EMBEDDED_DATA.get("paths") or {}
        return [PathSpec.from_dict(item) for item in payload.get("paths", [])]
    resolved = path or PATHS_PATH
    if resolved.suffix != ".json":
        resolved = resolved.with_suffix(".json")
    payload = json.loads(resolved.read_text(encoding="utf-8"))
    return [PathSpec.from_dict(item) for item in payload.get("paths", [])]


def build_data_paths(build_id: str | None, routes: list[str] | None = None) -> list[str]:
    """Build ``/_next/data`` URLs for known routes when a build id is available."""
    if not build_id:
        return []
    routes = routes or ["/", "/api/health", "/sitemap"]
    results: list[str] = []
    seen: set[str] = set()
    for route in routes:
        trimmed = route.strip("/")
        suffix = f"{trimmed}.json" if trimmed else "index.json"
        candidate = f"/_next/data/{build_id}/{suffix}"
        if candidate not in seen:
            seen.add(candidate)
            results.append(candidate)
    return results


def discover_routes(client: HttpClient, limit: int = 40) -> list[str]:
    """Collect internal routes from robots.txt and sitemap.xml."""
    routes: list[str] = []
    seen: set[str] = set()

    def add(candidate: str) -> None:
        candidate = candidate.strip()
        if not candidate.startswith("/"):
            return
        if candidate in seen or len(routes) >= limit:
            return
        seen.add(candidate)
        routes.append(candidate)

    robots = client.get("/robots.txt")
    if robots.ok:
        for line in (robots.text or "").splitlines():
            if line.lower().startswith("disallow:"):
                add(line.split(":", 1)[1])
            elif line.lower().startswith("allow:"):
                add(line.split(":", 1)[1])
            elif line.lower().startswith("sitemap:"):
                add(_path_of(line.split(":", 1)[1]))

    sitemap = client.get("/sitemap.xml")
    if sitemap.ok:
        for match in re.finditer(r"<loc>\s*(?P<url>[^<\s]+)\s*</loc>", sitemap.text or ""):
            add(_path_of(match.group("url")))
    return routes


def _path_of(url: str) -> str:
    from urllib.parse import urlparse

    parsed = urlparse(url.strip())
    return parsed.path or "/"


def _looks_like_artifact(body: str, spec: PathSpec) -> bool:
    """True when a short body still looks like leaked file content."""
    if spec.path.endswith((".map", ".json")):
        stripped = body.strip()
        return stripped.startswith(("{", "["))
    if spec.path.endswith((".js", ".mjs")):
        return any(token in body for token in ("module.exports", "export ", "function"))
    if spec.path.startswith("/.env"):
        return _ENV_RE.search(body) is not None
    return False


def _body_signature(record: ResponseRecord) -> str:
    """Fingerprint a response so a catch-all document can be recognised.

    Length alone is fragile because a per-request nonce changes it, so the
    digest covers the normalised text with a few volatile tokens removed.
    """
    body = record.text or ""
    if not body:
        return f"empty:{record.status}"
    normalised = re.sub(r"\s+", " ", body).strip()
    # Strip values that change per request but not per route.
    normalised = re.sub(r'"(buildId|nonce|requestId)"\s*:\s*"[^"]*"', r'"\1":""', normalised)
    digest = hashlib.sha256(normalised[:40_000].encode("utf-8", "replace")).hexdigest()
    return f"{record.status}:{len(body)}:{digest[:16]}"


@dataclass
class Calibration:
    """What the target returns for a path that certainly does not exist."""

    signatures: set[str]
    statuses: set[int]
    catch_all: bool = False
    note: str = ""

    def is_missing(self, record: ResponseRecord) -> bool:
        """True when a 2xx answers with the same document as a missing path."""
        if record.status is None:
            return True
        if record.status in self.statuses:
            return True
        if self.catch_all and _body_signature(record) in self.signatures:
            return True
        return False


def calibrate(client: HttpClient) -> Calibration:
    """Probe two impossible paths and record how the target answers them."""
    records = [client.get(path) for path in _CALIBRATION_PATHS]
    usable = [item for item in records if item.status is not None]
    if not usable:
        return Calibration(signatures=set(), statuses=set(), note="calibration failed")
    signatures = {_body_signature(item) for item in usable}
    statuses = {item.status for item in usable if item.status is not None}
    # A catch-all is present when the target answers a nonsense path with a
    # successful status, or with a full HTML page on a 4xx.
    catch_all = any(
        (item.status is not None and item.status < 400)
        or (item.status is not None and item.status >= 400 and len(item.text) > 2000)
        for item in usable
    )
    note = (
        f"missing paths answer with HTTP {sorted(statuses)}"
        + (", catch-all page detected" if catch_all else "")
    )
    return Calibration(signatures=signatures, statuses=statuses, catch_all=catch_all, note=note)


def classify(
    record: ResponseRecord,
    spec: PathSpec,
    calibration: Calibration | None = None,
) -> Finding | None:
    """Turn a probe into a finding, suppressing generic 404s."""
    if record.error or record.status is None:
        return None
    # The target answers this path exactly like a path that cannot exist, so the
    # document is a catch-all or a client-rendered 404, not an exposed file.
    if calibration is not None and calibration.catch_all and calibration.is_missing(record):
        return None
    if record.status in {404, 410}:
        return None
    # A 5xx means the route exists but the handler failed; that is a server
    # error, not an exposed path, so it is not reported as a discovery.
    if 500 <= record.status < 600:
        return None
    # A redirect or a client error only proves that something answered. It does
    # not prove that a file or route is exposed, so those are not findings.
    if 300 <= record.status < 400:
        return None
    if 400 <= record.status < 500 and not record.text.strip():
        return None
    if record.status in {401, 403} and spec.severity.rank <= Severity.LOW.rank:
        return None

    body = record.text or ""
    lowered = body.lower()
    # A full HTML document where a build artifact was expected is the application
    # page, not the artifact. Real artifacts never start with a doctype.
    expected_file = spec.path.endswith(
        (".map", ".json", ".js", ".mjs", ".d.ts", ".env", ".BUILD_ID")
    ) or spec.path in {"/.next/BUILD_ID", "/next-env.d.ts"}
    if expected_file and lowered.lstrip().startswith(("<!doctype html", "<html")):
        return None
    # A short error payload ("Bad request", "INVALID_IMAGE_OPTIMIZE_REQUEST") is
    # a rejection, not exposure, regardless of the configured severity.
    if record.status >= 400 and len(body.strip()) < 120 and not _looks_like_artifact(body, spec):
        return None
    evidence = [
        Evidence(
            request=f"{spec.method} {record.url}",
            response=record.describe(300),
            note="reachable and returned content",
        )
    ]

    severity = spec.severity
    confidence = Confidence.FIRM
    category = spec.category

    if lowered.strip().startswith("<!doctype html") and spec.path.endswith((".env", ".js", ".json")):
        return None
    if spec.path.endswith((".env", ".env.local", ".env.production")):
        keys = _ENV_RE.findall(body)
        if not keys:
            return None
        severity = Severity.CRITICAL
        confidence = Confidence.CONFIRMED
        evidence.append(
            Evidence(note=f"exposed variables: {', '.join(sorted(set(_ENV_RE.findall(body)))[:5])}")
        )
    if spec.path in {"/next.config.js", "/next.config.mjs", "/middleware.js", "/instrumentation.js"}:
        if not re.search(r"(module\.exports|export default|defineConfig|NextResponse)", body):
            return None
        confidence = Confidence.CONFIRMED
    if spec.path.endswith(".map"):
        if '"sources"' not in body and '"mappings"' not in body:
            return None
        severity = Severity.MEDIUM
        confidence = Confidence.CONFIRMED
    if spec.path.endswith(".json") and not any(k in body for k in ('"', "{")):
        return None
    if spec.path.endswith(".json") and any(marker in record.header("content-type") for marker in _JSON_MARKERS):
        confidence = Confidence.FIRM
    if spec.path == "/_next/data/" and record.status == 404:
        return None
    if spec.path == "/_next/webpack-hmr" and record.status == 200:
        severity = Severity.MEDIUM
        category = Category.MISCONFIG
        confidence = Confidence.FIRM
        evidence.append(Evidence(note="development HMR endpoint is exposed in production"))
    if spec.path in {"/api/auth/providers", "/api/auth/csrf", "/api/auth/session"}:
        try:
            import json as _json

            payload = _json.loads(body)
        except ValueError:
            return None
        if not isinstance(payload, (dict, list)):
            return None
        severity = max(severity, Severity.LOW, key=lambda s: s.rank)
        confidence = Confidence.CONFIRMED

    return Finding(
        id=f"path:{spec.path}",
        title=f"Exposed Next.js path {spec.path}",
        category=category,
        severity=severity,
        confidence=confidence,
        description=spec.description or "A Next.js specific path responded with content.",
        impact="Depends on the content: configuration, source or route metadata becomes public.",
        remediation="Block the path at the reverse proxy or CDN and keep build artifacts out of the public bundle.",
        evidence=evidence,
        tags=["path", spec.path.strip("/").split("/")[0] or "root"],
    )


@dataclass
class PathScanner:
    client: HttpClient

    def scan(
        self,
        build_id: str | None = None,
        routes: list[str] | None = None,
        router: str | None = None,
    ) -> list[Finding]:
        findings: list[Finding] = []
        specs = load_paths()
        calibration = calibrate(self.client)
        if self.client.logger:
            self.client.logger.debug("path calibration: %s", calibration.note)
        for spec in specs:
            if spec.router and router and spec.router != router:
                continue
            if spec.intrusive and self.client.policy and not self.client.policy.allow_intrusive:
                continue
            record = self.client.request(spec.method, spec.path)
            # An empty OPTIONS/HEAD answer with the same status the server gives
            # an impossible path is generic behaviour, not an existing endpoint.
            if spec.method in {"OPTIONS", "HEAD"} and not (record.text or "").strip():
                if calibration.catch_all or record.status in calibration.statuses:
                    continue
                if record.status in {204, 200}:
                    continue
            finding = classify(record, spec, calibration)
            if finding:
                findings.append(finding)
        data_paths = build_data_paths(build_id, routes) if router in {None, "pages"} else []
        for path in data_paths:
            spec = PathSpec(
                path=path,
                category=Category.SENSITIVE_PATH,
                severity=Severity.LOW,
                description="Pages Router data endpoint exposing the route payload as JSON.",
            )
            finding = classify(self.client.get(path), spec, calibration)
            if finding:
                findings.append(finding)
        return findings
