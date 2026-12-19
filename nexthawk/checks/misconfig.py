"""Misconfiguration checks: headers, cookies, error verbosity and dev mode."""

from __future__ import annotations

from dataclasses import dataclass
from http.cookies import SimpleCookie

from nexthawk.http import HttpClient
from nexthawk.models import Category, Confidence, Evidence, Finding, Severity

_REQUIRED_HEADERS = [
    (
        "content-security-policy",
        "Missing Content-Security-Policy",
        Severity.MEDIUM,
        "Without a CSP an injected script runs with full page privileges.",
        "Define a Content-Security-Policy and ship it from next.config.js headers() or the proxy.",
    ),
    (
        "x-frame-options",
        "Missing X-Frame-Options / frame-ancestors",
        Severity.LOW,
        "The application can be framed, enabling clickjacking against authenticated users.",
        "Send X-Frame-Options: DENY or set frame-ancestors in the Content-Security-Policy.",
    ),
    (
        "x-content-type-options",
        "Missing X-Content-Type-Options",
        Severity.LOW,
        "Browsers may MIME-sniff responses away from the declared type.",
        "Send X-Content-Type-Options: nosniff.",
    ),
    (
        "referrer-policy",
        "Missing Referrer-Policy",
        Severity.INFO,
        "Sensitive URL fragments may leak through the Referer header to third parties.",
        "Send Referrer-Policy: strict-origin-when-cross-origin or stricter.",
    ),
    (
        "permissions-policy",
        "Missing Permissions-Policy",
        Severity.INFO,
        "Powerful browser features stay enabled for embedded content.",
        "Send Permissions-Policy to disable camera, microphone and geolocation by default.",
    ),
]

_DEV_ERROR_MARKERS = (
    "next/dist/",
    "at Object.<anonymous>",
    "webpack-internal://",
    "Server Error",
    "This page could not be found",
)


@dataclass
class MisconfigScanner:
    client: HttpClient

    def scan(self) -> list[Finding]:
        findings: list[Finding] = []
        root = self.client.get("/")
        if root.error:
            return findings
        findings.extend(self._headers(root.url, root.headers))
        findings.extend(self._powered_by(root))
        findings.extend(self._hsts(root))
        findings.extend(self._cookies(root))
        findings.extend(self._cors())
        findings.extend(self._error_verbosity())
        findings.extend(self._dev_mode())
        findings.extend(self._source_maps())
        return findings

    def _headers(self, url: str, headers: dict[str, str]) -> list[Finding]:
        lowered = {key.lower(): value for key, value in headers.items()}
        findings: list[Finding] = []
        for name, title, severity, impact, remediation in _REQUIRED_HEADERS:
            if name in lowered and lowered[name].strip():
                continue
            findings.append(
                Finding(
                    id=f"header:{name}",
                    title=title,
                    category=Category.MISCONFIG,
                    severity=severity,
                    confidence=Confidence.CONFIRMED,
                    description=f"The response for {url} does not include the {name} header.",
                    impact=impact,
                    remediation=remediation,
                    evidence=[Evidence(request=f"GET {url}", response=", ".join(sorted(lowered)))],
                    tags=["headers"],
                )
            )
        return findings

    def _powered_by(self, root) -> list[Finding]:
        value = root.header("x-powered-by")
        if "next.js" not in value.lower():
            return []
        return [
            Finding(
                id="header:x-powered-by",
                title="Next.js version disclosure via X-Powered-By",
                category=Category.MISCONFIG,
                severity=Severity.LOW,
                confidence=Confidence.CONFIRMED,
                description="The X-Powered-By header advertises the framework and its version.",
                impact="Helps an attacker pick a matching exploit without any active probing.",
                remediation="Set poweredByHeader: false in next.config.js and remove the header at the proxy.",
                evidence=[Evidence(request=f"GET {root.url}", response=f"x-powered-by: {value}")],
                tags=["headers", "fingerprint"],
            )
        ]

    def _hsts(self, root) -> list[Finding]:
        if not root.url.startswith("https://"):
            return []
        if root.header("strict-transport-security"):
            return []
        return [
            Finding(
                id="header:strict-transport-security",
                title="Missing Strict-Transport-Security",
                category=Category.MISCONFIG,
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                description="An HTTPS deployment does not pin the browser to HTTPS.",
                impact="First-visit downgrade and cookie theft over plain HTTP remain possible.",
                remediation="Send Strict-Transport-Security: max-age=63072000; includeSubDomains; preload.",
                evidence=[Evidence(request=f"GET {root.url}", response=root.describe(160))],
                tags=["headers", "tls"],
            )
        ]

    def _cookies(self, root) -> list[Finding]:
        raw = root.header("set-cookie")
        if not raw:
            return []
        findings: list[Finding] = []
        for chunk in raw.split(","):
            jar: SimpleCookie = SimpleCookie()
            try:
                jar.load(chunk.strip())
            except Exception:  # noqa: BLE001 - malformed cookies are expected in the wild
                continue
            for name, morsel in jar.items():
                flags = {
                    "HttpOnly": bool(morsel["httponly"]),
                    "Secure": bool(morsel["secure"]),
                    "SameSite": (morsel["samesite"] or "").lower() in {"lax", "strict"},
                }
                missing = [flag for flag, present in flags.items() if not present]
                if not missing:
                    continue
                severity = Severity.MEDIUM if "session" in name.lower() else Severity.LOW
                findings.append(
                    Finding(
                        id=f"cookie:{name}",
                        title=f"Cookie {name} is missing {', '.join(missing)}",
                        category=Category.MISCONFIG,
                        severity=severity,
                        confidence=Confidence.CONFIRMED,
                        description=f"Cookie {name} was set without {', '.join(missing)}.",
                        impact="Session theft through script access, plain-HTTP transport or cross-site submissions.",
                        remediation="Set httpOnly, secure and sameSite when writing the cookie, and prefer the __Host- prefix.",
                        evidence=[Evidence(request=f"GET {root.url}", response=chunk.strip()[:300])],
                        tags=["cookies"],
                    )
                )
        return findings

    def _cors(self) -> list[Finding]:
        probe = self.client.get("/api/auth/session")
        if probe.error or not probe.status or probe.status >= 500:
            return []
        origin = probe.header("access-control-allow-origin")
        credentials = probe.header("access-control-allow-credentials").lower() == "true"
        if origin.strip() == "*" and not credentials:
            return [
                Finding(
                    id="cors:wildcard",
                    title="Permissive CORS policy on an API route",
                    category=Category.MISCONFIG,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.FIRM,
                    description="An API route answers with Access-Control-Allow-Origin: *.",
                    impact="Any website can read unauthenticated responses from this endpoint.",
                    remediation="Echo an explicit allow-list of origins and never combine a wildcard with credentials.",
                    evidence=[Evidence(request=f"GET {probe.url}", response=f"access-control-allow-origin: {origin}")],
                    tags=["cors", "api"],
                )
            ]
        return []

    def _error_verbosity(self) -> list[Finding]:
        probe = self.client.get("/this-route-does-not-exist-nexthawk")
        body = probe.text or ""
        hits = [marker for marker in _DEV_ERROR_MARKERS if marker in body]
        stack = "next/dist/" in body or "webpack-internal://" in body
        if not stack:
            return []
        return [
            Finding(
                id="error:verbose-stack",
                title="Verbose Next.js stack trace on a missing route",
                category=Category.INFO_DISCLOSURE,
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                description="An unknown route returned internal module paths or a stack trace.",
                impact="Source layout, module versions and internal paths leak to unauthenticated users.",
                remediation="Build for production (next build && next start) and serve a generic error page.",
                evidence=[Evidence(request=f"GET {probe.url}", response=", ".join(hits) or probe.describe(200))],
                tags=["errors", "debug"],
            )
        ]

    def _dev_mode(self) -> list[Finding]:
        probe = self.client.get("/_next/webpack-hmr")
        if probe.status != 200:
            return []
        return [
            Finding(
                id="dev:hmr-exposed",
                title="Next.js development server exposed",
                category=Category.MISCONFIG,
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                description="The webpack hot module reload endpoint answered with 200.",
                impact="Development builds expose source, disable optimisations and may allow remote module loading.",
                remediation="Never deploy next dev to a public host; run next build and next start behind the proxy.",
                evidence=[Evidence(request=f"GET {probe.url}", response=probe.describe(200))],
                tags=["dev", "exposure"],
            )
        ]

    def _source_maps(self) -> list[Finding]:
        probe = self.client.get("/_next/static/chunks/webpack.js.map")
        if not probe.ok or '"sources"' not in (probe.text or ""):
            return []
        return [
            Finding(
                id="exposure:source-map",
                title="Source map publicly served",
                category=Category.INFO_DISCLOSURE,
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                description="A JavaScript source map is downloadable from the static bundle.",
                impact="Original client and sometimes server code becomes readable, easing further exploitation.",
                remediation="Set productionBrowserSourceMaps: false and remove .map files from the deployed output.",
                evidence=[Evidence(request=f"GET {probe.url}", response=probe.describe(200))],
                tags=["source-map", "exposure"],
            )
        ]
