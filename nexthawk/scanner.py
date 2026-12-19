"""Scan orchestration: fingerprint first, then the enabled check modules."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from nexthawk.auth import AuthConfig
from nexthawk.checks import (
    BestPracticeScanner,
    CveScanner,
    MisconfigScanner,
    PathScanner,
    SsrfScanner,
)
from nexthawk.checks.paths import discover_routes
from nexthawk.cve import AdvisoryDatabase
from nexthawk.fingerprint import Fingerprinter
from nexthawk.http import HttpClient
from nexthawk.models import Category, Confidence, Evidence, Finding, Fingerprint, Verdict
from nexthawk.policy import SafetyPolicy, Scope
from nexthawk.report import Report
from nexthawk.version import parse_version

DEFAULT_CHECKS = ("paths", "misconfig", "cve", "best-practice", "ssrf")


@dataclass
class ScanOptions:
    """User-facing scan configuration."""

    target: str
    checks: tuple[str, ...] = DEFAULT_CHECKS
    policy: SafetyPolicy = field(default_factory=SafetyPolicy)
    auth: AuthConfig = field(default_factory=AuthConfig)
    scope: Scope | None = None
    headers: dict[str, str] = field(default_factory=dict)
    db_path: Path | None = None
    version_override: str | None = None
    logger: Any = None
    progress: Any = None


def _poc_for(finding: Finding, base_url: str) -> list[str]:
    """Build copy-paste commands that reproduce the observation."""
    if finding.category is Category.CVE and finding.cve_id:
        lines = [f"# Reproduce {finding.cve_id} against {base_url}"]
        if "middleware" in " ".join(finding.tags):
            lines += [
                f"curl -s -o /dev/null -w '%{{http_code}}\\n' {base_url}/admin",
                f"curl -s -o /dev/null -w '%{{http_code}}\\n' -H "
                f"'x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware' "
                f"{base_url}/admin",
                "# a 200 on the second request where the first returned 307/401 means bypass",
            ]
        else:
            lines += [
                "npx --yes next@latest --version  # compare with the detected version",
                f"# advisory: {finding.references[0] if finding.references else 'see report'}",
            ]
        return lines
    for evidence in finding.evidence:
        request = evidence.request.split(" ", 1)
        if len(request) == 2 and request[0] in {"GET", "HEAD", "OPTIONS", "POST"}:
            return [f"curl -i -X {request[0]} {request[1]}"]
    return [f"curl -i {base_url}{finding.id.replace('path:', '')}" if finding.id.startswith("path:") else ""]


def _undetermined_version_note(database: AdvisoryDatabase) -> str:
    """Explain, without raising a finding, why the CVE engine produced nothing.

    Hiding the framework version is a hardening choice, not a weakness, so this is
    a note on the report rather than a row in the findings table.
    """
    return (
        f"the Next.js version was not disclosed, so none of the {len(database)} bundled "
        "advisories could be attributed. This is normal for a hardened deployment and is "
        "not a weakness. Re-run with --version-override VERSION for a real CVE verdict."
    )


def _cve_to_finding(result, fingerprint: Fingerprint) -> Finding:
    advisory = result.advisory
    vulnerable = result.verdict is Verdict.VULNERABLE
    suggested = advisory.fixed_hint(parse_version(fingerprint.version) or parse_version("0.0.0"))
    severity = advisory.severity if vulnerable or result.verdict is Verdict.INCONCLUSIVE else advisory.severity
    finding = Finding(
        id=advisory.id,
        title=advisory.title,
        category=Category.CVE,
        severity=severity,
        confidence=result.confidence,
        description=advisory.description,
        impact=advisory.impact,
        remediation=advisory.remediation,
        references=list(advisory.references),
        cve_id=advisory.cve_id,
        cvss=advisory.cvss,
        cvss_vector=advisory.cvss_vector,
        verdict=result.verdict,
        detected_version=fingerprint.version,
        tags=list(advisory.tags),
        evidence=[Evidence(**item) for item in result.evidence],
    )
    # Every CVE finding must say where the decision came from, otherwise a row
    # in the table is unverifiable. The version fingerprint is the location.
    if not finding.evidence:
        finding.evidence.append(
            Evidence(
                request=f"GET {fingerprint.url}/",
                response=(
                    f"next.js: yes, version {fingerprint.version} "
                    f"({fingerprint.version_confidence.value}), "
                    f"router {fingerprint.router or 'unknown'}"
                ),
                note=(
                    "the detected version falls inside the advisory range; "
                    "no HTTP probe can confirm this one safely"
                ),
            )
        )
    if advisory.detection_idea:
        finding.tags = list(dict.fromkeys([*finding.tags, "has-detection-idea"]))
        finding.evidence.append(
            Evidence(note=f"Manual verification path: {advisory.detection_idea}")
        )
    if result.reason:
        finding.false_positive_notes = result.reason
    if vulnerable and suggested:
        finding.remediation = f"{advisory.remediation.rstrip()} Suggested fix: {suggested} or later."
    finding.tags = list(dict.fromkeys([*finding.tags, advisory.id, advisory.cve_id or advisory.id]))
    return finding


@dataclass
class Scanner:
    """Owns the HTTP client and runs the requested check modules."""

    options: ScanOptions
    client: HttpClient | None = None

    def run(self) -> Report:
        options = self.options
        scope = options.scope or Scope.from_target(options.target)
        scope.check(options.target)
        base = options.target.rstrip("/")
        if not base.startswith(("http://", "https://")):
            base = f"https://{base}"
        progress = options.progress
        client = self.client or HttpClient(
            base_url=base,
            scope=scope,
            policy=options.policy,
            auth=options.auth,
            extra_headers=options.headers,
            logger=options.logger,
            progress=progress,
        )
        self.client = client
        started = datetime.now(UTC)
        findings: list[Finding] = []
        notes: list[str] = []

        if progress is not None:
            progress.start(base)
        progress and progress.step("fingerprinting the deployment")
        fingerprint = Fingerprinter(client).scan(base)
        progress and progress.done("fingerprint", 1 if fingerprint.is_nextjs else 0)
        if options.version_override:
            fingerprint.version = options.version_override
            fingerprint.version_confidence = (
                Confidence.FIRM if fingerprint.is_nextjs else Confidence.TENTATIVE
            )
            fingerprint.signals["version_source"] = "operator-override"
        if options.logger:
            options.logger.info(
                "fingerprint: nextjs=%s version=%s router=%s build_id=%s",
                fingerprint.is_nextjs,
                fingerprint.version,
                fingerprint.router,
                fingerprint.build_id,
            )

        if "paths" in options.checks and fingerprint.is_nextjs:
            progress and progress.step("probing Next.js paths")
            routes = discover_routes(client)
            path_findings = PathScanner(client).scan(
                fingerprint.build_id, routes, fingerprint.router
            )
            findings.extend(path_findings)
            progress and progress.done("paths", len(path_findings))
        if "misconfig" in options.checks:
            progress and progress.step("checking headers, cookies and CORS")
            misconfig_findings = MisconfigScanner(client).scan()
            findings.extend(misconfig_findings)
            progress and progress.done("misconfigurations", len(misconfig_findings))
        if "ssrf" in options.checks and fingerprint.is_nextjs:
            progress and progress.step("checking SSRF surfaces")
            ssrf_findings = SsrfScanner(client).scan()
            findings.extend(ssrf_findings)
            progress and progress.done("ssrf", len(ssrf_findings))
        if "best-practice" in options.checks and fingerprint.is_nextjs:
            progress and progress.step("evaluating best practices")
            practice_findings = BestPracticeScanner(client).scan(fingerprint)
            findings.extend(practice_findings)
            progress and progress.done("best practices", len(practice_findings))
        if "cve" in options.checks and fingerprint.is_nextjs:
            progress and progress.step("evaluating advisories and CVE probes")
            database = AdvisoryDatabase.load(options.db_path)
            scanner = CveScanner(client=client, database=database)
            results = scanner.scan(parse_version(fingerprint.version), None)
            cve_findings = 0
            for result in results:
                if result.verdict is Verdict.NOT_VULNERABLE:
                    continue
                findings.append(_cve_to_finding(result, fingerprint))
                cve_findings += 1
            confirmed_negative = [r for r in results if r.verdict is Verdict.NOT_VULNERABLE]
            if fingerprint.version is None:
                # Not a finding: the target is not unsafe because it hides its
                # version. It is recorded as a note so the report can explain why
                # the CVE engine produced nothing.
                notes.append(_undetermined_version_note(database))
            # Report how many advisories became findings, not how many were read:
            # "91 finding(s)" was misleading when most were unaffected.
            progress and progress.done("advisories", cve_findings)
            if options.logger:
                options.logger.info(
                    "cve engine: %d advisory(s) evaluated, %d unaffected",
                    len(results),
                    len(confirmed_negative),
                )

        findings = _deduplicate(findings)

        for finding in findings:
            if not finding.poc:
                finding.poc = [line for line in _poc_for(finding, base) if line]

        report = Report(
            target=base,
            fingerprint=fingerprint,
            findings=findings,
            started_at=started,
            finished_at=datetime.now(UTC),
            request_count=len(client.history),
            notes=notes,
            options={
                "checks": list(options.checks),
                "intrusive": options.policy.allow_intrusive,
                "dry_run": options.policy.dry_run,
                "authenticated": options.auth.enabled,
            },
        )
        return report


def _deduplicate(findings: list[Finding]) -> list[Finding]:
    """Drop duplicate ids, keeping the highest-severity instance of each."""
    aliases = {"bp:source-maps": "exposure:source-map"}
    best: dict[str, Finding] = {}
    order: list[str] = []
    for finding in findings:
        finding.id = aliases.get(finding.id, finding.id)
        current = best.get(finding.id)
        if current is None:
            best[finding.id] = finding
            order.append(finding.id)
            continue
        if finding.severity.rank > current.severity.rank:
            best[finding.id] = finding
        elif finding.severity.rank == current.severity.rank and len(finding.evidence) > len(
            current.evidence
        ):
            best[finding.id] = finding
    return [best[key] for key in order]
