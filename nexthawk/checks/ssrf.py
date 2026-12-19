"""SSRF-specific checks, reported separately from CVEs and misconfigurations."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import quote, urlparse

from nexthawk.http import HttpClient
from nexthawk.models import Category, Confidence, Evidence, Finding, Severity


def _is_cross_origin(location: str) -> bool:
    """True when a Location header would send the browser to another origin.

    A relative path stays on the same host no matter what is appended to it, so
    ``/normal/?next=//evil.example/`` is not an open redirect: the browser
    requests ``/normal/`` from the original origin. Only an absolute URL or a
    scheme-relative ``//host`` form can cross the origin boundary.
    """
    value = location.strip()
    if not value:
        return False
    if value.startswith(("//", "\\\\", "/\\")):
        return True
    parsed = urlparse(value)
    return bool(parsed.scheme and parsed.netloc)


@dataclass
class SsrfScanner:
    """Detect endpoints that make the server fetch a URL on the caller's behalf.

    The scanner never points the target at a foreign host without explicit
    authorisation. It first establishes that the endpoint is an active fetcher
    by using a same-origin resource, then reports the capability.
    """

    client: HttpClient

    def _same_host(self, location: str) -> bool:
        """True when an absolute Location points back at the scanned host."""
        target = urlparse(self.client.base_url).hostname or ""
        candidate = urlparse(location).hostname or ""
        if not candidate or not target:
            return False
        return candidate.lower().lstrip(".") == target.lower().lstrip(".")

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
        """Detect a redirect whose target is actually taken from a parameter.

        A bare ``Location`` header proves nothing: many sites redirect every
        request to a canonical host, a login page or a trailing-slash variant
        regardless of the query string. The parameter must change the target
        for the finding to mean anything, so the baseline request without the
        parameter is compared first.
        """
        marker = "nexthawk-redirect-probe.example"
        # The value is sent as a scheme-relative URL, because that is what an
        # open redirect actually needs to reach a foreign host.
        hostile = f"//{marker}/"
        variants = tuple(
            f"/?{name}={hostile}"
            for name in ("next", "redirect", "returnTo", "callbackUrl", "returnUrl", "url")
        )
        baseline = self.client.get("/")
        baseline_location = baseline.header("location").strip()

        for path in variants:
            probe = self.client.get(path)
            if probe.error or not probe.status:
                continue
            location = probe.header("location").strip()
            if not location:
                continue
            # The parameter must appear in the target; otherwise the redirect is
            # unrelated to it.
            if marker not in location:
                continue
            # A relative Location never leaves the origin, even when the value is
            # appended to it. "/normal/?next=//evil/" sends the browser to
            # /normal/ on the same host, which is not an open redirect.
            if not _is_cross_origin(location):
                continue
            # A host of the target itself, spelled out in absolute form, is not a
            # foreign destination either.
            if self._same_host(location):
                continue
            # And it must differ from the answer the same request gets without
            # the parameter, so a fixed canonical redirect is not reported.
            if location == baseline_location:
                continue
            return [
                Finding(
                    id="ssrf:redirect-parameter",
                    title="Redirect target is taken from a query parameter",
                    category=Category.SSRF,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.FIRM,
                    description=(
                        f"GET {path} answered with a Location header that contains "
                        f"the supplied value, while GET / did not redirect there. If the "
                        "server follows this redirect itself, for example inside a Server "
                        "Action, it becomes an SSRF vector (see CVE-2024-34351)."
                    ),
                    impact=(
                        "Server-side requests to an attacker-chosen host when the redirect "
                        "is followed on the server rather than by the browser."
                    ),
                    remediation=(
                        "Allow-list redirect targets, reject absolute URLs and never follow "
                        "a redirect derived from user input."
                    ),
                    evidence=[
                        Evidence(
                            request=f"GET {self.client.absolute(path)}",
                            response=f"Location: {location[:200]}",
                            note=f"the supplied value appears in the target; GET {self.client.absolute('/')} returned {baseline_location[:80] or 'no Location'}",
                        )
                    ],
                    references=["https://github.com/advisories/GHSA-fr5h-rqp8-mj6g"],
                    tags=["redirect", "ssrf"],
                    false_positive_notes=(
                        "Confirmed only when the parameter value reaches the Location header "
                        "and changes it, so a fixed canonical redirect is not reported."
                    ),
                )
            ]
        return []
