"""Next.js best-practice evaluation.

Each rule maps a documented recommendation to an observable signal so that the
report can score the deployment without guesswork.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from nexthawk.http import HttpClient
from nexthawk.models import Category, Confidence, Evidence, Finding, Fingerprint, Severity


@dataclass
class Rule:
    """One evaluable best-practice rule."""

    id: str
    title: str
    severity: Severity
    recommendation: str
    rationale: str
    evaluate: Callable[[RuleContext], list[Finding]] = field(repr=False, default=None)  # type: ignore[assignment]


@dataclass
class RuleContext:
    client: HttpClient
    fingerprint: Fingerprint
    root_headers: dict[str, str]
    root_body: str


def _rule_powered_by(ctx: RuleContext) -> list[Finding]:
    value = ctx.fingerprint.headers.get("x-powered-by") or ""
    if "next.js" not in value.lower():
        return []
    return [
        _fail(
            "bp:powered-by",
            "Keep poweredByHeader disabled",
            Severity.LOW,
            "next.config.js sets poweredByHeader: false so the framework header is not sent.",
            "The X-Powered-By header still advertises Next.js and its version.",
            "Set poweredByHeader: false in next.config.js.",
            Evidence(note=f"x-powered-by: {value}"),
        )
    ]


def _rule_source_maps(ctx: RuleContext) -> list[Finding]:
    if not ctx.fingerprint.source_maps:
        return []
    reachable = [path for path in ctx.fingerprint.source_maps if path.endswith(".map")]
    if not reachable:
        return []
    return [
        _fail(
            "bp:source-maps",
            "Do not publish browser source maps in production",
            Severity.MEDIUM,
            "productionBrowserSourceMaps stays false and .map files are not deployed.",
            f"{len(reachable)} source map(s) are downloadable.",
            "Set productionBrowserSourceMaps: false and strip .map files from the build output.",
            Evidence(note=", ".join(reachable[:5])),
        )
    ]


def _rule_hsts(ctx: RuleContext) -> list[Finding]:
    if not ctx.client.base_url.startswith("https://"):
        return []
    lowered = {key.lower(): value for key, value in ctx.root_headers.items()}
    value = lowered.get("strict-transport-security", "")
    if value:
        return []
    return [
        _fail(
            "bp:hsts",
            "Serve HSTS on HTTPS deployments",
            Severity.MEDIUM,
            "Strict-Transport-Security is present with a long max-age.",
            "The deployment answers over HTTPS without pinning browsers to it.",
            "Add Strict-Transport-Security: max-age=63072000; includeSubDomains.",
            Evidence(note="header absent"),
        )
    ]


def _rule_dev_mode(ctx: RuleContext) -> list[Finding]:
    probe = ctx.client.get("/_next/webpack-hmr")
    if probe.status != 200:
        return []
    return [
        _fail(
            "bp:dev-mode",
            "Run the production server",
            Severity.HIGH,
            "Production is started with next build and next start, never next dev.",
            "The development server answers on the public host.",
            "Deploy the output of next build and never expose next dev.",
            Evidence(note=probe.describe(160)),
        )
    ]


def _rule_cache_control(ctx: RuleContext) -> list[Finding]:
    lowered = {key.lower(): value for key, value in ctx.root_headers.items()}
    if lowered.get("cache-control"):
        return []
    if "no-store" in lowered.get("x-nextjs-cache", "").lower():
        return []
    return [
        _fail(
            "bp:cache-control",
            "Set explicit Cache-Control on dynamic routes",
            Severity.LOW,
            "Dynamic or authenticated routes send an explicit Cache-Control policy.",
            "The root response has no Cache-Control header, so intermediaries decide the policy.",
            "Set Cache-Control: private, no-store on routes that depend on the session.",
            Evidence(note="cache-control absent"),
        )
    ]


def _rule_build_id(ctx: RuleContext) -> list[Finding]:
    if not ctx.fingerprint.build_id:
        return []
    return [
        Finding(
            id="bp:build-id",
            title="Build id is publicly visible",
            category=Category.BEST_PRACTICE,
            severity=Severity.INFO,
            confidence=Confidence.CONFIRMED,
            description=(
                "The build id is published in __NEXT_DATA__, which is expected for the Pages "
                "Router; it is listed as informational because it enables /_next/data route probing."
            ),
            impact="An attacker can enumerate Pages Router data endpoints for known routes.",
            remediation="Keep authorization inside each route; never rely on route secrecy.",
            evidence=[Evidence(note=ctx.fingerprint.build_id)],
            tags=["fingerprint"],
        )
    ]


def _rule_csp(ctx: RuleContext) -> list[Finding]:
    lowered = {key.lower(): value for key, value in ctx.root_headers.items()}
    csp = lowered.get("content-security-policy", "")
    if csp:
        return []
    return [
        _fail(
            "bp:csp",
            "Ship a Content-Security-Policy",
            Severity.MEDIUM,
            "A CSP is configured, ideally with a nonce generated per request.",
            "No Content-Security-Policy header was returned.",
            "Define a nonce-based CSP in middleware or proxy and add it to next.config.js headers().",
            Evidence(note="header absent"),
        )
    ]


def _rule_middleware_auth(ctx: RuleContext) -> list[Finding]:
    probe = ctx.client.get("/api/auth/session")
    if probe.error or probe.status != 200:
        return []
    return [
        Finding(
            id="bp:middleware-auth",
            title="Authorization appears to be enforced outside route handlers",
            category=Category.BEST_PRACTICE,
            severity=Severity.INFO,
            confidence=Confidence.TENTATIVE,
            description=(
                "A NextAuth session endpoint was detected. If authorization is only enforced in "
                "middleware, historical bypasses such as CVE-2025-29927 become critical."
            ),
            impact="Middleware-only authorization has been bypassed in the past.",
            remediation="Re-check the session inside each route handler or server action.",
            evidence=[Evidence(note=probe.describe(160))],
            tags=["auth"],
        )
    ]


def _rule_xcto(ctx: RuleContext) -> list[Finding]:
    lifted = {key.lower(): value for key, value in ctx.root_headers.items()}
    if lifted.get("x-content-type-options", "").lower() == "nosniff":
        return []
    return [
        _fail(
            "bp:nosniff",
            "Send X-Content-Type-Options: nosniff",
            Severity.LOW,
            "All responses carry X-Content-Type-Options: nosniff.",
            "MIME sniffing is still allowed by the browser.",
            "Add the header in next.config.js headers() or at the proxy.",
            Evidence(note="header absent"),
        )
    ]


RULES: list[Rule] = [
    Rule("bp:powered-by", "Disable poweredByHeader", Severity.LOW, "poweredByHeader: false", "", _rule_powered_by),
    Rule("bp:source-maps", "No public source maps", Severity.MEDIUM, "productionBrowserSourceMaps: false", "", _rule_source_maps),
    Rule("bp:hsts", "HSTS enabled", Severity.MEDIUM, "Strict-Transport-Security", "", _rule_hsts),
    Rule("bp:dev-mode", "Production server", Severity.HIGH, "next build && next start", "", _rule_dev_mode),
    Rule("bp:cache-control", "Explicit cache policy", Severity.LOW, "Cache-Control", "", _rule_cache_control),
    Rule("bp:csp", "Content-Security-Policy", Severity.MEDIUM, "nonce-based CSP", "", _rule_csp),
    Rule("bp:nosniff", "nosniff enabled", Severity.LOW, "X-Content-Type-Options", "", _rule_xcto),
    Rule("bp:build-id", "Build id disclosure", Severity.INFO, "route-level authorization", "", _rule_build_id),
    Rule("bp:middleware-auth", "Route-level authorization", Severity.INFO, "authorize in handlers", "", _rule_middleware_auth),
]


def _fail(
    rule_id: str,
    title: str,
    severity: Severity,
    recommendation: str,
    reason: str,
    remediation: str,
    evidence: Evidence,
) -> Finding:
    return Finding(
        id=rule_id,
        title=title,
        category=Category.BEST_PRACTICE,
        severity=severity,
        confidence=Confidence.CONFIRMED,
        description=f"{reason} Recommendation: {recommendation}.",
        impact="Deviates from the documented Next.js production guidance.",
        remediation=remediation,
        evidence=[evidence],
        tags=["best-practice"],
    )


@dataclass
class BestPracticeScanner:
    client: HttpClient

    def scan(self, fingerprint: Fingerprint) -> list[Finding]:
        root = self.client.get("/")
        ctx = RuleContext(
            client=self.client,
            fingerprint=fingerprint,
            root_headers=root.headers,
            root_body=root.text or "",
        )
        findings: list[Finding] = []
        for rule in RULES:
            try:
                findings.extend(rule.evaluate(ctx))
            except Exception:  # noqa: BLE001 - one broken rule must not stop the scan
                continue
        return findings
