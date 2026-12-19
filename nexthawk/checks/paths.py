"""Discovery of sensitive and well-known Next.js paths."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from nexthawk.checks.calibration import Calibration, calibrate, looks_like_app_page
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


def _options_proves_a_route(record: ResponseRecord, calibration) -> bool:
    """Decide whether an OPTIONS or HEAD answer proves the route exists.

    A reverse proxy commonly rejects the method itself: nginx answers ``405 Not
    Allowed`` with its own error page for any path, and some servers answer an
    empty ``204``. Neither says anything about the application route, so an
    answer is only accepted when it carries route-specific content.
    """
    if record.status is None:
        return False
    body = (record.text or "").strip()
    # A proxy error page is not the application speaking.
    if "nginx" in body.lower() or "<title>405" in body.lower():
        return False
    if record.status in {405, 501}:
        return False
    # An empty 204 or 200 is the generic answer of many servers.
    if not body:
        return False
    if calibration is not None and calibration.is_generic(record):
        return False
    # Route-specific evidence: an Allow header, or a JSON/HTML body the
    # application produced rather than the generic shell.
    if record.header("allow"):
        return True
    return not looks_like_app_page(body)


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
            if spec.method in {"OPTIONS", "HEAD"} and not _options_proves_a_route(
                record, calibration
            ):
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
