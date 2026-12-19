"""Misconfiguration checks: headers, cookies, error verbosity and dev mode."""

from __future__ import annotations

from dataclasses import dataclass, field
from http.cookies import SimpleCookie

from nexthawk.checks.calibration import (
    Calibration,
    calibrate,
    first_line,
    looks_like_app_page,
)
from nexthawk.http import HttpClient
from nexthawk.models import Category, Confidence, Evidence, Finding, Severity

# Only headers that Next.js itself manages, or that its own documentation tells
# operators to set, belong here. Generic web-server hardening such as
# Referrer-Policy, Permissions-Policy, Expect-CT or a bare X-Frame-Options is not
# a Next.js concern and is deliberately left out: reporting it would say nothing
# about the framework and would flag every site that does not set it.
#
# ``next.config.js`` exposes ``headers()`` in both the Pages and the App Router,
# and the Content-Security-Policy entry is the one the Next.js docs demonstrate.

_DEV_ERROR_MARKERS = (
    "next/dist/",
    "at Object.<anonymous>",
    "webpack-internal://",
    "Server Error",
    "This page could not be found",
)

# Cookie names written by Next.js itself, by NextAuth/Auth.js, or by the
# session helpers those libraries document. Anything else (a WAF cookie such as
# ``cookiesession1``, a CDN cookie, a load-balancer cookie) is not the
# application's responsibility and is left alone.
_NEXTJS_COOKIE_PATTERNS = (
    "__host-next-auth.",
    "__secure-next-auth.",
    "next-auth.",
    "__host-authjs.",
    "__secure-authjs.",
    "authjs.",
    "__next_hmr_refresh_hash__",
    "__prerender_bypass",
    "__next_preview_data",
)


def _is_nextjs_cookie(name: str) -> bool:
    lowered = name.lower()
    return any(lowered.startswith(prefix) for prefix in _NEXTJS_COOKIE_PATTERNS)


@dataclass
class MisconfigScanner:
    client: HttpClient
    calibration: Calibration | None = field(default=None)

    def scan(self) -> list[Finding]:
        findings: list[Finding] = []
        # One calibration for the whole run: two impossible paths, then every
        # path check consults it so a catch-all cannot fake an exposure.
        if self.calibration is None:
            self.calibration = calibrate(self.client)
        root = self.client.get("/")
        if root.error:
            return findings
        findings.extend(self._powered_by(root))
        findings.extend(self._cookies(root))
        findings.extend(self._cors())
        findings.extend(self._error_verbosity())
        findings.extend(self._dev_mode())
        findings.extend(self._source_maps())
        return findings


    def _powered_by(self, root) -> list[Finding]:
        value = root.header("x-powered-by")
        if "next.js" not in value.lower():
            return []
        has_version = any(char.isdigit() for char in value)
        return [
            Finding(
                id="header:x-powered-by",
                title="Next.js is advertised through the X-Powered-By header",
                category=Category.MISCONFIG,
                severity=Severity.LOW,
                confidence=Confidence.CONFIRMED,
                description=(
                    f"GET {root.url} returned `x-powered-by: {value}`. Next.js sets this header "
                    "by default; it confirms the framework"
                    + (" and includes a version number." if has_version else " but carries no version.")
                    + " Its absence would also mean `poweredByHeader: false`."
                ),
                impact=(
                    "An attacker learns the framework without probing."
                    if has_version
                    else "An attacker learns the framework without probing; the version still "
                    "has to be obtained elsewhere."
                ),
                remediation="Set poweredByHeader: false in next.config.js and remove the header at the proxy.",
                evidence=[
                    Evidence(
                        request=f"GET {root.url}",
                        response=f"x-powered-by: {value}",
                        note="framework disclosure only"
                        if not has_version
                        else "framework and version disclosure",
                    )
                ],
                tags=["headers", "fingerprint"],
            )
        ]


    def _cookies(self, root) -> list[Finding]:
        """Report only cookies that Next.js or its auth libraries set.

        A cookie named ``cookiesession1`` belongs to the WAF or the gateway, not
        to the application, so flagging it would describe the proxy. The names
        below are the ones Next.js, NextAuth/Auth.js and its session helpers
        actually write.
        """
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
                if not _is_nextjs_cookie(name):
                    continue
                flags = {
                    "HttpOnly": bool(morsel["httponly"]),
                    "Secure": bool(morsel["secure"]),
                    "SameSite": (morsel["samesite"] or "").lower() in {"lax", "strict"},
                }
                missing = [flag for flag, present in flags.items() if not present]
                if not missing:
                    continue
                severity = Severity.MEDIUM
                findings.append(
                    Finding(
                        id=f"cookie:{name}",
                        title=f"Next.js session cookie {name} lacks {', '.join(missing)}",
                        category=Category.MISCONFIG,
                        severity=severity,
                        confidence=Confidence.CONFIRMED,
                        description=(
                            f"The application set the cookie {name} without {', '.join(missing)}. "
                            "This cookie belongs to the Next.js session layer."
                        ),
                        impact="Session theft through script access, plain-HTTP transport or cross-site submissions.",
                        remediation="Set httpOnly, secure and sameSite when writing the cookie, and prefer the __Host- prefix.",
                        evidence=[
                            Evidence(
                                request=f"GET {root.url}",
                                response=chunk.strip()[:200],
                                note="set-cookie header on the root response",
                            )
                        ],
                        tags=["cookies"],
                    )
                )
        return findings

    def _cors(self) -> list[Finding]:
        probe = self.client.get("/api/auth/session")
        if probe.error or not probe.status or probe.status >= 500:
            return []
        # On a catch-all site this path returns the application page, so the
        # header would describe the shell rather than an API response.
        assert self.calibration is not None
        if self.calibration.is_generic(probe) or looks_like_app_page(probe.text or ""):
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
        assert self.calibration is not None
        # The app page is the normal answer on a catch-all site; only a stack
        # trace counts, and that is checked below on the module markers.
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
        # A catch-all site answers every unknown path with 200, so the status
        # alone proves nothing. The body must look like the webpack runtime, not
        # like the application page.
        context = self.calibration or calibrate(self.client)
        self.calibration = context
        if context.is_generic(probe):
            return []
        if looks_like_app_page(probe.text or ""):
            return []
        body = probe.text or ""
        # The HMR endpoint serves the webpack runtime, never a page.
        if "webpack" not in body.lower() and "__next" not in body.lower():
            return []
        return [
            Finding(
                id="dev:hmr-exposed",
                title="Next.js development server is running",
                category=Category.MISCONFIG,
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                description=(
                    "GET /_next/webpack-hmr returned the webpack hot-module-replacement "
                    "runtime instead of a production 404. Only `next dev` serves it."
                ),
                impact="Development builds expose source, disable optimisations and may allow remote module loading.",
                remediation="Never deploy next dev to a public host; run next build and next start behind the proxy.",
                evidence=[
                    Evidence(
                        request=f"GET {probe.url}",
                        response=f"HTTP {probe.status} | {first_line(probe.text)}",
                        note=(
                            "false if the site answers every unknown path with the same page; "
                            "the scanner checks that separately"
                        ),
                    )
                ],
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
