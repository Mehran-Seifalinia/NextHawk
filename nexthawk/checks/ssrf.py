"""SSRF-specific checks, reported separately from CVEs and misconfigurations."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import quote

from nexthawk.http import HttpClient
from nexthawk.models import Category, Confidence, Evidence, Finding, Severity


@dataclass
class SsrfScanner:
    """Detect endpoints that make the server fetch a URL on the caller's behalf.

    The scanner never points the target at a foreign host without explicit
    authorisation. It first establishes that the endpoint is an active fetcher
    by using a same-origin resource, then reports the capability.
    """

    client: HttpClient

    def scan(self) -> list[Finding]:
        findings: list[Finding] = []
        findings.extend(self._image_optimizer())
        findings.extend(self._open_redirect_candidates())
        return findings

    def _image_optimizer(self) -> list[Finding]:
        local = "/favicon.ico"
        probe = self.client.get(f"/_next/image?url={quote(local, safe='')}&w=64&q=75")
        if probe.error or probe.status not in {200, 304}:
            return []
        content_type = probe.header("content-type").lower()
        if "image/" not in content_type:
            return []
        return [
            Finding(
                id="ssrf:image-optimizer",
                title="Image optimiser is reachable and fetches server-side",
                category=Category.SSRF,
                severity=Severity.LOW,
                confidence=Confidence.FIRM,
                description=(
                    "The /_next/image endpoint returns an optimised image, which means the "
                    "server performs the fetch. Whether it can be pointed at an arbitrary host "
                    "depends on images.remotePatterns and on the Next.js version."
                ),
                impact=(
                    "A permissive remotePatterns configuration turns this endpoint into a "
                    "server-side request proxy for internal services."
                ),
                remediation=(
                    "Keep images.remotePatterns to explicit hosts and paths, and upgrade past "
                    "the advisories that bypass the allow-list."
                ),
                evidence=[
                    Evidence(
                        request=f"GET {probe.url}",
                        response=probe.describe(160),
                        note="same-origin resource, no foreign host was contacted",
                    )
                ],
                references=["https://nextjs.org/docs/app/api-reference/components/image#remotepatterns"],
                tags=["image", "ssrf", "fetch"],
                false_positive_notes=(
                    "Reachability alone does not prove an arbitrary-host fetch; confirm the "
                    "remotePatterns configuration or run the version-based CVE check."
                ),
            )
        ]

    def _open_redirect_candidates(self) -> list[Finding]:
        """Look for redirect parameters that could carry an absolute URL."""
        probe = self.client.get("/?next=https://example.org/")
        if probe.error or not probe.status:
            return []
        location = probe.header("location")
        if not location:
            return []
        return [
            Finding(
                id="ssrf:redirect-parameter",
                title="Redirect parameter is reflected into a Location header",
                category=Category.SSRF,
                severity=Severity.MEDIUM,
                confidence=Confidence.TENTATIVE,
                description=(
                    "A query parameter influenced the Location header. If the server follows "
                    "the redirect itself, for example inside a Server Action, this becomes an "
                    "SSRF vector (see CVE-2024-34351)."
                ),
                impact="Server-side requests to arbitrary hosts when the redirect is followed server-side.",
                remediation="Allow-list redirect targets and never follow a redirect derived from user input.",
                evidence=[
                    Evidence(
                        request=f"GET {probe.url}",
                        response=f"Location: {location[:200]}",
                        note="candidate only, manual confirmation required",
                    )
                ],
                tags=["redirect", "ssrf"],
                false_positive_notes="A reflected Location header alone is not an SSRF proof.",
            )
        ]
