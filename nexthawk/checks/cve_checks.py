"""Live CVE probes.

Every probe here is non-destructive: it compares two responses that the target
already answers, and never writes data. Probes that could change state are
gated behind :class:`~nexthawk.policy.SafetyPolicy.require_intrusive`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from nexthawk.cve import Advisory, CveResult, ProbeOutcome
from nexthawk.http import HttpClient
from nexthawk.models import Confidence, Verdict
from nexthawk.policy import PolicyError

_BYPASS_HEADER = "x-middleware-subrequest"
_BYPASS_VALUE = "middleware:middleware:middleware:middleware:middleware"


def _protected_candidates() -> list[str]:
    """Paths that middleware commonly protects on real Next.js apps."""
    return ["/admin", "/dashboard", "/account", "/profile", "/api/me", "/api/user"]


def _looks_authenticated(record) -> bool:
    body = (record.text or "").lower()
    if record.status in {200, 204}:
        return True
    markers = ("sign out", "logout", "dashboard", "my account", "profile")
    return any(marker in body for marker in markers)


def _looks_denied(record) -> bool:
    if record.status in {401, 403}:
        return True
    body = (record.text or "").lower()
    return any(marker in body for marker in ("login", "sign in", "unauthorized", "forbidden"))


def probe_middleware_bypass(client: HttpClient, advisory: Advisory) -> ProbeOutcome:
    """CVE-2025-29927: compare a protected route with and without the bypass header."""
    detection = advisory.detection or {}
    paths = list(detection.get("protected_paths") or _protected_candidates())
    header = detection.get("marker_header", _BYPASS_HEADER)
    value = detection.get("marker_value", _BYPASS_VALUE)
    evidence: list[dict[str, str]] = []

    for path in paths:
        baseline = client.get(path)
        if baseline.error:
            continue
        if not _looks_denied(baseline):
            continue
        attempt = client.get(path, headers={header: value})
        if attempt.error:
            continue
        evidence.append(
            {
                "request": f"GET {path} (baseline)",
                "response": baseline.describe(200),
                "note": "no bypass header",
            }
        )
        evidence.append(
            {
                "request": f"GET {path} with {header}: {value}",
                "response": attempt.describe(200),
                "note": "bypass header applied",
            }
        )
        if _looks_authenticated(attempt):
            return ProbeOutcome(
                verdict=Verdict.VULNERABLE,
                confidence=Confidence.CONFIRMED,
                reason=(
                    f"Middleware protected {path} without the header but served protected "
                    "content when x-middleware-subrequest was present."
                ),
                evidence=evidence,
            )
        if attempt.status == baseline.status and attempt.text == baseline.text:
            return ProbeOutcome(
                verdict=Verdict.NOT_VULNERABLE,
                confidence=Confidence.FIRM,
                reason=f"The bypass header did not change the response for {path}.",
                evidence=evidence,
            )
    if not evidence:
        return ProbeOutcome(
            verdict=Verdict.INCONCLUSIVE,
            confidence=Confidence.TENTATIVE,
            reason="No middleware-protected path could be identified to compare against.",
        )
    return ProbeOutcome(
        verdict=Verdict.INCONCLUSIVE,
        confidence=Confidence.TENTATIVE,
        reason="Responses differed but the protected content could not be confirmed.",
        evidence=evidence,
    )


def probe_image_ssrf(client: HttpClient, advisory: Advisory) -> ProbeOutcome:
    """Image optimiser reachability; never points the optimiser at a foreign host."""
    probe = client.get("/_next/image?url=%2Ffavicon.ico&w=64&q=75")
    if probe.error:
        return ProbeOutcome(Verdict.INCONCLUSIVE, Confident(), "Image endpoint unreachable.")
    if probe.status in {200, 304} and "image/" in probe.header("content-type"):
        return ProbeOutcome(
            verdict=Verdict.INCONCLUSIVE,
            confidence=Confidence.FIRM,
            reason=(
                "_next/image answered with an optimised image. The optimiser is reachable, "
                "so the version-based verdict for this advisory applies; no foreign URL was fetched."
            ),
            evidence=[{"request": f"GET {probe.url}", "response": probe.describe(160), "note": ""}],
        )
    return ProbeOutcome(
        verdict=Verdict.NOT_VULNERABLE,
        confidence=Confidence.TENTATIVE,
        reason=f"_next/image returned {probe.status}; the optimiser appears disabled.",
        evidence=[{"request": f"GET {probe.url}", "response": probe.describe(160), "note": ""}],
    )


def probe_cache_header(client: HttpClient, advisory: Advisory) -> ProbeOutcome:
    """Use x-nextjs-cache presence as a hint that ISR caching is active."""
    probe = client.get("/")
    cache = probe.header("x-nextjs-cache")
    if not cache:
        return ProbeOutcome(
            verdict=Verdict.INCONCLUSIVE,
            confidence=Confidence.TENTATIVE,
            reason="No x-nextjs-cache header, so ISR caching could not be observed.",
        )
    return ProbeOutcome(
        verdict=Verdict.INCONCLUSIVE,
        confidence=Confidence.TENTATIVE,
        reason=(
            f"x-nextjs-cache reported {cache!r}; confirm the advisory's affected range "
            "before treating the target as vulnerable."
        ),
        evidence=[{"request": f"GET {probe.url}", "response": f"x-nextjs-cache: {cache}", "note": ""}],
    )


def probe_host_header_ssrf(client: HttpClient, advisory: Advisory) -> ProbeOutcome:
    """Detect Server Action endpoints without redirecting them anywhere."""
    actions = client.get("/")
    found = bool(re.search(r'["\']\$ACTION_ID_', actions.text or "")) or "$ACTION_" in (
        actions.text or ""
    )
    if not found:
        return ProbeOutcome(
            verdict=Verdict.INCONCLUSIVE,
            confidence=Confidence.TENTATIVE,
            reason="No Server Action identifiers were found in the served markup.",
        )
    return ProbeOutcome(
        verdict=Verdict.INCONCLUSIVE,
        confidence=Confidence.TENTATIVE,
        reason=(
            "Server Actions are present. The Host-based SSRF requires a redirect inside an "
            "action; code review is needed, so the version range is the deciding signal."
        ),
        evidence=[{"request": f"GET {actions.url}", "response": "Server Action ids present", "note": ""}],
    )


_XSS_MARKER = "nexthawkxssprobe"


def probe_error_page_xss(client: HttpClient, advisory: Advisory) -> ProbeOutcome:
    """CVE-2018-18282 family: is the request path reflected into the error page unescaped?

    The probe sends a path that contains a harmless marker inside HTML syntax and
    checks whether the server echoes it back without escaping. No script is
    executed and nothing is stored; a reflected marker is the only signal.
    """
    payload = f"/{_XSS_MARKER}%3Cimg%20src%3Dx%3E"
    probe = client.get(payload)
    if probe.error:
        return ProbeOutcome(Verdict.INCONCLUSIVE, Confidence.TENTATIVE, "Error page unreachable.")
    body = probe.text or ""
    if "<img src=x>" in body:
        return ProbeOutcome(
            verdict=Verdict.VULNERABLE,
            confidence=Confidence.CONFIRMED,
            reason=(
                "The error page reflected the request path as live markup instead of "
                "HTML-escaping it."
            ),
            evidence=[
                {
                    "request": f"GET {payload}",
                    "response": "response contained a live <img src=x> element",
                    "note": "reflected markup, no script executed",
                }
            ],
        )
    if _XSS_MARKER in body:
        return ProbeOutcome(
            verdict=Verdict.NOT_VULNERABLE,
            confidence=Confidence.FIRM,
            reason="The marker was reflected but HTML-escaped, so the error page is safe.",
            evidence=[
                {
                    "request": f"GET {payload}",
                    "response": "marker present but escaped",
                    "note": "",
                }
            ],
        )
    return ProbeOutcome(
        verdict=Verdict.INCONCLUSIVE,
        confidence=Confidence.TENTATIVE,
        reason="The error page did not reflect the request path at all.",
    )


def probe_static_traversal(client: HttpClient, advisory: Advisory) -> ProbeOutcome:
    """Directory traversal in the static namespace without reading a real secret.

    The probe walks up from a static path towards a file that must exist and must
    not be served over HTTP. A 200 with file content is the signal; a 400/404 is
    the expected safe answer.
    """
    traversal = "/_next/static/..%2f..%2fpackage.json"
    probe = client.get(traversal)
    if probe.error:
        return ProbeOutcome(Verdict.INCONCLUSIVE, Confidence.TENTATIVE, "Static namespace unreachable.")
    body = probe.text or ""
    if probe.status == 200 and '"dependencies"' in body:
        return ProbeOutcome(
            verdict=Verdict.VULNERABLE,
            confidence=Confidence.CONFIRMED,
            reason="A traversal path escaped the static directory and returned package.json.",
            evidence=[
                {
                    "request": f"GET {traversal}",
                    "response": probe.describe(200),
                    "note": "package.json content returned",
                }
            ],
        )
    if probe.status in {400, 403, 404}:
        return ProbeOutcome(
            verdict=Verdict.NOT_VULNERABLE,
            confidence=Confidence.FIRM,
            reason=f"The traversal attempt was rejected with HTTP {probe.status}.",
            evidence=[{"request": f"GET {traversal}", "response": probe.describe(120), "note": ""}],
        )
    return ProbeOutcome(
        verdict=Verdict.INCONCLUSIVE,
        confidence=Confidence.TENTATIVE,
        reason=f"Traversal returned HTTP {probe.status}, which needs manual review.",
        evidence=[{"request": f"GET {traversal}", "response": probe.describe(120), "note": ""}],
    )


def Confident() -> Confidence:
    """Small alias used above to keep probe bodies readable."""
    return Confidence.TENTATIVE


PROBES = {
    "middleware_bypass": probe_middleware_bypass,
    "image_ssrf": probe_image_ssrf,
    "image_optimizer": probe_image_ssrf,
    "cache_header": probe_cache_header,
    "host_header_ssrf": probe_host_header_ssrf,
    "error_page_xss": probe_error_page_xss,
    "static_traversal": probe_static_traversal,
}


@dataclass
class CveScanner:
    """Evaluate every advisory against a fingerprint, then run live probes."""

    client: HttpClient
    database: Any

    def scan(self, version, findings_factory) -> list[CveResult]:
        results: list[CveResult] = []
        if version is None:
            # Without a version no advisory can be attributed to this target.
            # Emitting one result per advisory would drown the report in noise,
            # so the engine reports the single blocker instead.
            return results

        for advisory in self.database.matching(version):
            probe_type = (advisory.detection or {}).get("type", "version_only")
            probe = PROBES.get(probe_type)
            if probe is None:
                matched = [item.to_dict() for item in advisory.ranges if item.contains(version)]
                window = matched[0] if matched else advisory.ranges[0].to_dict()
                results.append(
                    CveResult(
                        advisory=advisory,
                        verdict=Verdict.VULNERABLE,
                        confidence=Confidence.FIRM,
                        reason=(
                            f"Version {version} is at or after {window.get('introduced')} and "
                            f"before {window.get('fixed') or 'an unpatched release'}, and the "
                            "advisory has no safe automated probe."
                        ),
                    )
                )
                continue
            if probe_type in {"middleware_bypass", "host_header_ssrf"} and not self.client.policy.allow_intrusive:
                results.append(
                    CveResult(
                        advisory=advisory,
                        verdict=Verdict.VULNERABLE,
                        confidence=Confidence.TENTATIVE,
                        reason=(
                            f"Version {version} is inside the affected range, but the confirming "
                            "probe is intrusive and was skipped (pass --allow-intrusive)."
                        ),
                    )
                )
                continue
            try:
                outcome = probe(self.client, advisory)
            except PolicyError as exc:
                results.append(
                    CveResult(
                        advisory=advisory,
                        verdict=Verdict.INCONCLUSIVE,
                        confidence=Confidence.TENTATIVE,
                        reason=str(exc),
                    )
                )
                continue
            results.append(
                CveResult(
                    advisory=advisory,
                    verdict=outcome.verdict,
                    confidence=outcome.confidence,
                    reason=outcome.reason,
                    evidence=outcome.evidence,
                )
            )

        for advisory in self.database.advisories:
            if advisory.affects(version):
                continue
            results.append(
                CveResult(
                    advisory=advisory,
                    verdict=Verdict.NOT_VULNERABLE,
                    confidence=Confidence.FIRM,
                    reason=f"Version {version} is outside the affected range.",
                )
            )
        return results
