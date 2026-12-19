"""Report rendering: JSON and Markdown with POC blocks and category grouping."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from nexthawk import __version__
from nexthawk.models import Category, Confidence, Finding, Fingerprint, Severity, Verdict

_CATEGORY_TITLES = {
    Category.CVE: "CVE findings",
    Category.MISCONFIG: "Misconfigurations",
    Category.SSRF: "SSRF",
    Category.SENSITIVE_PATH: "Sensitive paths",
    Category.INFO_DISCLOSURE: "Information disclosure",
    Category.BEST_PRACTICE: "Best practices",
}

_SEVERITY_ORDER = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
]


@dataclass
class Report:
    target: str
    fingerprint: Fingerprint
    findings: list[Finding]
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    finished_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    request_count: int = 0
    options: dict[str, Any] = field(default_factory=dict)

    def counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for finding in self.findings:
            counts[finding.severity.value] = counts.get(finding.severity.value, 0) + 1
        return counts

    def by_category(self) -> dict[Category, list[Finding]]:
        grouped: dict[Category, list[Finding]] = {category: [] for category in Category}
        for finding in self.findings:
            grouped[finding.category].append(finding)
        for items in grouped.values():
            items.sort(key=lambda item: item.sort_key())
        return {key: value for key, value in grouped.items() if value}

    def vulnerable_cves(self) -> list[Finding]:
        return [
            item
            for item in self.findings
            if item.category is Category.CVE and item.verdict is Verdict.VULNERABLE
        ]

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": {"name": "NextHawk", "version": __version__},
            "scan": {
                "target": self.target,
                "started_at": self.started_at.isoformat(),
                "finished_at": self.finished_at.isoformat(),
                "duration_seconds": round((self.finished_at - self.started_at).total_seconds(), 2),
                "requests": self.request_count,
                "options": self.options,
            },
            "fingerprint": self.fingerprint.to_dict(),
            "summary": {
                "total": len(self.findings),
                "severity": self.counts(),
                "categories": {
                    category.value: len(items) for category, items in self.by_category().items()
                },
                "vulnerable_cves": len(self.vulnerable_cves()),
            },
            "findings": [item.to_dict() for item in sorted(self.findings, key=lambda f: f.sort_key())],
        }


def render_json(report: Report, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def _version_line(fingerprint: Fingerprint) -> str:
    if not fingerprint.version:
        return "unknown (version-based CVEs stay inconclusive)"
    return f"{fingerprint.version} ({fingerprint.version_confidence.value})"


def _render_finding(finding: Finding, index: int) -> list[str]:
    lines = [
        f"### {index}. {finding.title}",
        "",
        f"- **Severity:** {finding.severity.value.upper()}",
        f"- **Category:** {finding.category.value}",
        f"- **Confidence:** {finding.confidence.value}",
    ]
    if finding.cve_id:
        lines.append(f"- **CVE:** {finding.cve_id}")
    if finding.cvss is not None:
        lines.append(f"- **CVSS:** {finding.cvss}")
    if finding.cvss_vector:
        lines.append(f"- **CVSS vector:** `{finding.cvss_vector}`")
    if finding.verdict:
        lines.append(f"- **Verdict:** {finding.verdict.value}")
    lines.append(f"- **Detected version:** {finding.detected_version or 'n/a'}")
    lines.append("")
    if finding.description:
        lines.extend([finding.description, ""])
    if finding.impact:
        lines.extend([f"**Impact.** {finding.impact}", ""])
    if finding.remediation:
        lines.extend([f"**Remediation.** {finding.remediation}", ""])
    for item in finding.evidence:
        block = ["**Evidence.**"]
        if item.request:
            block.append(f"```http\n{item.request}\n```")
        if item.response:
            block.append(f"```text\n{item.response}\n```")
        if item.note:
            block.append(f"_{item.note}_")
        lines.extend(block)
        lines.append("")
    if finding.poc:
        lines.append("**POC.**")
        lines.append("```bash")
        lines.extend(finding.poc)
        lines.append("```")
        lines.append("")
    if finding.references:
        lines.append("**References.**")
        lines.extend(f"- {reference}" for reference in finding.references)
        lines.append("")
    if finding.false_positive_notes:
        lines.extend([f"> {finding.false_positive_notes}", ""])
    return lines


def _render_cve_table(findings: list[Finding]) -> list[str]:
    """Collapse CVE verdicts into one table so the report stays readable."""
    lines = [
        "| # | Advisory | Severity | CVSS | Verdict | Confidence | Detected |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for position, finding in enumerate(findings, start=1):
        verdict = finding.verdict.value if finding.verdict else "unknown"
        cvss = f"{finding.cvss:g}" if finding.cvss is not None else "-"
        lines.append(
            f"| {position} | {finding.id} | {finding.severity.value} | {cvss} | "
            f"{verdict} | {finding.confidence.value} | {finding.detected_version or '-'} |"
        )
    lines.append("")
    return lines


def render_markdown(report: Report, path: Path) -> Path:
    lines: list[str] = [
        "# NextHawk report",
        "",
        f"- **Target:** {report.target}",
        f"- **Started:** {report.started_at.isoformat()}",
        f"- **Finished:** {report.finished_at.isoformat()}",
        f"- **Requests:** {report.request_count}",
        f"- **Tool:** NextHawk {__version__}",
        "",
        "## Fingerprint",
        "",
        f"- **Next.js detected:** {'yes' if report.fingerprint.is_nextjs else 'no'}",
        f"- **Version:** {_version_line(report.fingerprint)}",
        f"- **Router:** {report.fingerprint.router or 'unknown'}",
        f"- **Build id:** {report.fingerprint.build_id or 'n/a'}",
        "",
    ]
    if report.fingerprint.signals:
        lines.append("**Signals.**")
        lines.extend(f"- `{key}`: {value}" for key, value in report.fingerprint.signals.items())
        lines.append("")

    counts = report.counts()
    lines.extend(["## Summary", "", "| Severity | Count |", "| --- | --- |"])
    for severity in _SEVERITY_ORDER:
        lines.append(f"| {severity.value} | {counts.get(severity.value, 0)} |")
    lines.append("")

    grouped = report.by_category()
    if not grouped:
        lines.extend(["No findings matched the enabled checks.", ""])

    index = 0
    for category, items in grouped.items():
        lines.extend([f"## {_CATEGORY_TITLES.get(category, category.value)}", ""])
        if category is Category.CVE:
            confirmed = [item for item in items if item.verdict is Verdict.VULNERABLE]
            other = [item for item in items if item.verdict is not Verdict.VULNERABLE]
            lines.extend(_render_cve_table(confirmed or items))
            if confirmed:
                lines.extend(
                    [
                        "The advisory details, evidence and POC for the confirmed entries follow "
                        "below; the remaining advisory verdicts are listed in the JSON report.",
                        "",
                    ]
                )
                items_to_render = confirmed
            else:
                items_to_render = items
            for finding in items_to_render:
                index += 1
                lines.extend(_render_finding(finding, index))
            continue
        for finding in items:
            index += 1
            lines.extend(_render_finding(finding, index))

    if not report.vulnerable_cves():
        lines.extend(
            [
                "## CVE verdict note",
                "",
                "No CVE was confirmed on this target. The per-advisory results, including "
                "`not_vulnerable` and `inconclusive`, are kept in the JSON report so that the "
                "negative result is reproducible.",
                "",
            ]
        )

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def render(report: Report, output: Path, formats: list[str]) -> list[Path]:
    produced: list[Path] = []
    for fmt in formats:
        if fmt == "json":
            produced.append(render_json(report, output.with_suffix(".json")))
        elif fmt in {"md", "markdown"}:
            produced.append(render_markdown(report, output.with_suffix(".md")))
        elif fmt == "sarif":
            produced.append(render_sarif(report, output.with_suffix(".sarif")))
        else:
            raise ValueError(f"unsupported report format: {fmt}")
    return produced


_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def render_sarif(report: Report, path: Path) -> Path:
    """Render a SARIF 2.1.0 log for GitHub code scanning."""
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for finding in report.findings:
        if finding.id not in rules:
            rules[finding.id] = {
                "id": finding.id,
                "name": finding.title[:60].replace(" ", "_"),
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.description or finding.title},
                "helpUri": finding.references[0] if finding.references else report.target,
                "properties": {
                    "category": finding.category.value,
                    "severity": finding.severity.value,
                    "confidence": finding.confidence.value,
                    "tags": finding.tags,
                },
            }
        message = finding.description or finding.title
        if finding.verdict:
            message = f"[{finding.verdict.value}] {message}"
        results.append(
            {
                "ruleId": finding.id,
                "level": _SARIF_LEVEL.get(finding.severity, "note"),
                "message": {"text": message[:1000]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": report.target},
                        }
                    }
                ],
                "properties": {
                    "cve_id": finding.cve_id,
                    "cvss": finding.cvss,
                    "verdict": finding.verdict.value if finding.verdict else None,
                },
            }
        )
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "NextHawk",
                        "version": __version__,
                        "informationUri": "https://github.com/Mehran-Seifalinia/NextHawk",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return path
