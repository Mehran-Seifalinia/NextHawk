"""Terminal rendering with plain ANSI escapes, no third-party dependency."""

from __future__ import annotations

import os
import sys
from typing import TYPE_CHECKING

from nexthawk.models import Severity

if TYPE_CHECKING:
    from nexthawk.report import Report

_RESET = "\033[0m"
_COLORS = {
    Severity.CRITICAL: "\033[97;41m",  # white on red
    Severity.HIGH: "\033[1;31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[2m",
}


def supports_color(stream=None) -> bool:
    """True when the stream is a terminal and colours are not disabled."""
    stream = stream or sys.stdout
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return bool(getattr(stream, "isatty", lambda: False)())


def _paint(text: str, color: str, enabled: bool) -> str:
    return f"{color}{text}{_RESET}" if enabled and color else text


def _print_summary(report: Report) -> None:
    fingerprint = report.fingerprint
    print(f"target      : {report.target}")
    print(f"next.js     : {'yes' if fingerprint.is_nextjs else 'no'}")
    print(
        f"version     : {fingerprint.version or 'unknown'}"
        f" ({fingerprint.version_confidence.value})"
    )
    print(f"router      : {fingerprint.router or 'unknown'}")
    print(f"build id    : {fingerprint.build_id or 'n/a'}")
    print(f"requests    : {report.request_count}")


def _print_table(report: Report, color: bool, limit: int) -> None:
    findings = sorted(report.findings, key=lambda item: item.sort_key())
    if not findings:
        print(_paint("no finding matched the enabled checks", "\033[32m", color))
        return

    rows = []
    for finding in findings[:limit]:
        verdict = finding.verdict.value if finding.verdict else "-"
        rows.append(
            (
                finding.severity.value,
                finding.category.value,
                finding.id,
                verdict,
                _COLORS.get(finding.severity, ""),
            )
        )
    widths = [
        max(len("severity"), *(len(row[0]) for row in rows)),
        max(len("category"), *(len(row[1]) for row in rows)),
        max(len("id"), *(len(row[2]) for row in rows)),
        max(len("verdict"), *(len(row[3]) for row in rows)),
    ]
    line = "+" + "+".join("-" * (width + 2) for width in widths) + "+"

    def format_row(values: tuple[str, str, str, str], paint: str = "") -> str:
        cells = [
            f" {value.ljust(width)} " for value, width in zip(values[:4], widths, strict=False)
        ]
        joined = "|".join(cells)
        if paint and color:
            return f"|{paint}{joined}{_RESET}|"
        return f"|{joined}|"

    print(line)
    print(format_row(("severity", "category", "id", "verdict")))
    print(line)
    for row in rows:
        print(format_row((row[0], row[1], row[2], row[3]), row[4]))
    print(line)
    if len(findings) > limit:
        print(f"{len(findings) - limit} more finding(s) in the report")


def render_console(report: Report, *, plain: bool = False, limit: int = 25) -> None:
    """Print a summary and the highest severity findings."""
    color = not plain and supports_color()
    _print_summary(report)
    _print_table(report, color, limit)

    counts = report.counts()
    summary = ", ".join(f"{key}={value}" for key, value in sorted(counts.items()))
    print(f"summary     : {summary or 'no findings'}")
    vulnerable = report.vulnerable_cves()
    if vulnerable:
        print(_paint(f"{len(vulnerable)} confirmed CVE(s)", "\033[1;31m", color))
    else:
        print(_paint("no confirmed CVE on this target", "\033[32m", color))
