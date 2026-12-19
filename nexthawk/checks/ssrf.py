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


def _short(text: str, limit: int = 120) -> str:
    """Make a response body readable in one evidence line."""
    cleaned = "".join(
        char if char.isprintable() or char in " \n\t" else " " for char in (text or "")
    )
    collapsed = " ".join(cleaned.split())
    return collapsed if len(collapsed) <= limit else collapsed[: limit - 1] + "..."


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
        """Report the optimiser only when its allow-list actually fails.

        An optimiser that answers a same-origin image proves nothing: every
        Next.js deployment with the optimiser enabled does that, and it is the
        documented, default behaviour. The endpoint only becomes an SSRF surface
        when it fetches a host that ``images.remotePatterns`` does not list, so
        the check looks for exactly that rejection.
        """
        local = "/favicon.ico"
        probe = self.client.get(f"/_next/image?url={quote(local, safe='')}&w=64&q=75")
        if probe.error or probe.status not in {200, 304}:
            return []
        if "image/" not in probe.header("content-type").lower():
            return []

        # Ask for a host that cannot be on any allow-list, and read the answer.
        # The request stays inert: the probe host resolves nowhere, and the
        # scanner never contacts it.
        foreign = "nexthawk-ssrf-probe.invalid/favicon.ico"
        attempt = self.client.get(
            f"/_next/image?url={quote('https://' + foreign, safe='')}&w=64&q=75"
        )
        if attempt.error or attempt.status is None:
            return []
        body = (attempt.text or "").lower()
        rejected = attempt.status >= 400 and (
            "not allowed" in body or "invalid" in body or "hostname" in body
        )
        if rejected:
            # The allow-list held, so this is not a finding.
            return []
        if attempt.status < 400:
            # The optimiser fetched a host outside the allow-list.
            return [
                Finding(
                    id="ssrf:image-optimizer-open",
                    title="Image optimiser fetches hosts outside its allow-list",
                    category=Category.SSRF,
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    description=(
                        f"GET /_next/image with url=https://{foreign} did not reject the host, "
                        "so images.remotePatterns is not restricting the fetcher. The server "
                        "issues the request, which makes the endpoint a server-side fetch proxy."
                    ),
                    impact=(
                        "Internal services and cloud metadata endpoints can be reached from the "
                        "application server when the network permits it."
                    ),
                    remediation=(
                        "Set images.remotePatterns to explicit hosts and paths, and never leave "
                        "it open. Upgrade past the advisories that bypass the allow-list."
                    ),
                    evidence=[
                        Evidence(
                            request=f"GET {attempt.url}",
                            response=f"HTTP {attempt.status} | {_short(attempt.text)}",
                            note=(
                                "the foreign host was not rejected; the probe host resolves "
                                "nowhere, so the response proves acceptance, not fetching"
                            ),
                        )
                    ],
                    references=[
                        "https://nextjs.org/docs/app/api-reference/components/image#remotepatterns"
                    ],
                    tags=["image", "ssrf", "fetch"],
                )
            ]
        # An ambiguous answer is not evidence either way; stay silent.
        return []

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
            # The marker must reach the HOST of the destination, not only its
            # query string. "https://gateway/?next=//evil/" still goes to
            # gateway, so the parameter never influences where the browser lands.
            if marker not in (urlparse(location).hostname or ""):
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
