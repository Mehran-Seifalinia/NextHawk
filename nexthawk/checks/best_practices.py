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


def _rule_middleware_auth(ctx: RuleContext) -> list[Finding]:
    """Note when a NextAuth session endpoint is genuinely present.

    A catch-all site answers this path with the application page, so the body
    must actually be a JSON session object before anything is reported.
    """
    probe = ctx.client.get("/api/auth/session")
    if probe.error or probe.status != 200:
        return []
    body = (probe.text or "").strip()
    if not body.startswith(("{", "[")):
        return []
    try:
        import json as _json

        payload = _json.loads(body)
    except ValueError:
        return []
    if not isinstance(payload, dict) or not ({"user", "expires"} & set(payload)):
        return []
    return [
        Finding(
            id="bp:middleware-auth",
            title="NextAuth session endpoint is present",
            category=Category.BEST_PRACTICE,
            severity=Severity.INFO,
            confidence=Confidence.TENTATIVE,
            description=(
                "GET /api/auth/session returned a NextAuth session object. This is informational: "
                "if authorization is enforced only in middleware, historical bypasses such as "
                "CVE-2025-29927 apply. The scanner cannot see the handler code to confirm that."
            ),
            impact="Middleware-only authorization has been bypassed in the past.",
            remediation="Re-check the session inside each route handler or server action.",
            evidence=[
                Evidence(
                    request=f"GET {probe.url}",
                    response=f"HTTP {probe.status} | {probe.text.strip()[:120]}",
                    note="NextAuth-shaped JSON, manual code review required to judge authorization",
                )
            ],
            tags=["auth"],
        )
    ]


RULES: list[Rule] = [
    # Every rule below maps to a documented Next.js setting or a framework
    # behaviour. Generic web-server hardening (HSTS, nosniff, Referrer-Policy,
    # Permissions-Policy) is intentionally absent: it is the operator's concern,
    # not Next.js, and flagging it would describe the proxy rather than the app.
    Rule(
        "bp:powered-by",
        "Disable poweredByHeader",
        Severity.LOW,
        "poweredByHeader: false in next.config.js",
        "",
        _rule_powered_by,
    ),
    Rule(
        "bp:source-maps",
        "No public source maps",
        Severity.MEDIUM,
        "productionBrowserSourceMaps: false",
        "",
        _rule_source_maps,
    ),
    Rule(
        "bp:build-id",
        "Authorize routes instead of relying on route secrecy",
        Severity.INFO,
        "check the session inside each route handler and server action",
        "",
        _rule_build_id,
    ),
    Rule(
        "bp:middleware-auth",
        "Do not rely on middleware alone for authorization",
        Severity.INFO,
        "re-check the session in the handler",
        "",
        _rule_middleware_auth,
    ),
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
