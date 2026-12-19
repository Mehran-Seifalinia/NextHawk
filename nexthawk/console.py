"""Terminal rendering with plain ANSI escapes, no third-party dependency."""

from __future__ import annotations

import os
import re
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
    """True when the stream can render ANSI escapes.

    Windows terminals are inconsistent: ``cmd`` needs virtual terminal processing
    enabled, and older builds print the escape bytes literally. When the platform
    is Windows and that mode cannot be enabled, colour is turned off so the user
    never sees ``<-[[1;31m`` in the output.
    """
    stream = stream or sys.stdout
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    if not bool(getattr(stream, "isatty", lambda: False)()):
        return False
    if os.name != "nt":
        return True
    return _enable_windows_ansi(stream)


def _enable_windows_ansi(stream) -> bool:
    """Turn on virtual terminal processing, or report that colour is unsafe."""
    if os.environ.get("WT_SESSION") or os.environ.get("TERM_PROGRAM"):
        # Windows Terminal and VS Code already render ANSI sequences.
        return True
    if os.environ.get("TERM") in {"xterm", "xterm-256color"}:
        return True
    try:
        import ctypes

        handle = ctypes.windll.kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_ulong()
        if not ctypes.windll.kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        enable_vt = 0x0004
        if mode.value & enable_vt:
            return True
        return bool(
            ctypes.windll.kernel32.SetConsoleMode(handle, mode.value | enable_vt)
        )
    except (AttributeError, OSError, ValueError):
        return False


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
    findings = _table_order(report.findings)
    if not findings:
        print(_paint("no finding matched the enabled checks", "\033[32m", color))
        return
    total = len(report.findings)
    if total > len(findings):
        print(
            f"{total} finding(s) in total; the highest severity of each category is shown. "
            "Use --verbose-report for the full list."
        )
        print()

    headers = ("severity", "category", "what was found", "confidence")
    rows: list[tuple[str, ...]] = []
    for finding in findings[:limit]:
        rows.append(
            (
                finding.severity.value,
                finding.category.value,
                _describe(finding),
                finding.confidence.value,
            )
        )
    widths = [
        max(len(headers[index]), *(len(row[index]) for row in rows))
        for index in range(len(headers))
    ]
    line = "+" + "+".join("-" * (width + 2) for width in widths) + "+"

    def emit(values: tuple[str, ...], paint: str = "") -> None:
        cells = [
            f" {value.ljust(width)} " for value, width in zip(values, widths, strict=False)
        ]
        body = "|".join(cells)
        print(f"|{_paint(body, paint, color)}|" if paint else f"|{body}|")

    print(line)
    emit(headers)
    print(line)
    for finding, row in zip(findings[:limit], rows, strict=False):
        # Paint only the severity cell so the rest of the line stays readable.
        paint = _COLORS.get(finding.severity, "")
        if paint and color:
            stripped = f" {row[0].ljust(widths[0])} "
            rest = "|".join(
                f" {value.ljust(width)} "
                for value, width in zip(row[1:], widths[1:], strict=False)
            )
            print(f"|{paint}{stripped}{_RESET}|{rest}|")
        else:
            emit(row)
    print(line)
    if len(findings) > limit:
        print(f"{len(findings) - limit} more finding(s) in the report")
        print("pass --verbose-report to list them all here")
    print()
    for position, finding in enumerate(findings[:limit], start=1):
        _print_detail(finding, position, color)


def _table_order(findings: list) -> list:
    """Keep the worst finding of every category, then sort by severity.

    Without this a target with forty CVE matches pushed every other finding off
    the table, so a misconfiguration or an exposed path was invisible.
    """
    best: dict[str, object] = {}
    for finding in sorted(findings, key=lambda item: item.sort_key()):
        key = finding.category.value
        if key not in best:
            best[key] = finding
    return sorted(best.values(), key=lambda item: item.sort_key())


def _print_detail(finding, position: int, color: bool) -> None:
    """Print where a finding was observed, what was sent and what came back."""
    paint = _COLORS.get(finding.severity, "")
    header = f"[{position}] {finding.severity.value.upper()} - {finding.title}"
    print(_paint(header, paint, color))
    evidence = finding.evidence[0] if finding.evidence else None
    if evidence is not None and evidence.request:
        print(f"    where : {_url_of(evidence.request)}")
        print(f"    sent  : {evidence.request}")
    if evidence is not None and evidence.response:
        print(f"    got   : {_shorten(evidence.response, 160)}")
    if finding.description:
        print(f"    why   : {_shorten(finding.description, 170)}")
    if evidence is not None and evidence.note:
        print(f"    note  : {_shorten(evidence.note, 150)}")
    if finding.remediation:
        print(f"    fix   : {_shorten(finding.remediation, 150)}")
    print()


def _url_of(request: str) -> str:
    parts = request.split(" ", 1)
    return parts[1] if len(parts) == 2 else request


def _shorten(text: str, limit: int) -> str:
    """Make a response readable: strip control bytes and collapse whitespace."""
    cleaned = "".join(char if char.isprintable() or char in " \n\t" else " " for char in text)
    collapsed = " ".join(cleaned.split())
    return collapsed if len(collapsed) <= limit else collapsed[: limit - 1] + "..."


def _describe(finding) -> str:
    """A short, concrete sentence about what the scanner observed."""
    evidence = finding.evidence[0] if finding.evidence else None
    observed = ""
    if evidence is not None and evidence.response:
        observed = " ".join(evidence.response.split())
    if finding.verdict is not None:
        head = f"{finding.cve_id or finding.id}: {finding.verdict.value}"
        if finding.detected_version:
            head += f" (detected {finding.detected_version})"
        return head
    title = finding.title
    if finding.id.startswith("path:"):
        path = finding.id.split(":", 1)[1]
        status = _status_of(observed)
        kind = _kind_of(observed)
        parts = [f"{path} is reachable"]
        if status:
            parts.append(status)
        if kind:
            parts.append(kind)
        return ", ".join(parts)
    return title[:78]


def _status_of(text: str) -> str:
    match = re.search(r"HTTP (\d{3})", text)
    return f"HTTP {match.group(1)}" if match else ""


def _kind_of(text: str) -> str:
    lowered = text.lower()
    for needle, label in (
        ("<!doctype html", "returns an HTML page"),
        ('"dependencies"', "returns package metadata"),
        ("application/json", "returns JSON"),
        ("image/", "returns an image"),
    ):
        if needle in lowered:
            return label
    return ""


def render_console(report: Report, *, plain: bool = False, limit: int = 25) -> None:
    """Print a summary and the highest severity findings."""
    color = not plain and supports_color()
    _print_summary(report)
    _print_table(report, color, limit)

    counts = report.counts()
    summary = ", ".join(f"{key}={value}" for key, value in sorted(counts.items()))
    print(f"summary     : {summary or 'no findings'}")
    for line in _cve_verdict(report, color):
        print(line)
    for line in _misconfig_note(report, color):
        print(line)


def _cve_verdict(report: Report, color: bool) -> list[str]:
    """Explain the CVE result instead of only saying vulnerable or clean."""
    cve_findings = [item for item in report.findings if item.category.value == "cve"]
    vulnerable = [
        item
        for item in cve_findings
        if item.verdict is not None and item.verdict.value == "vulnerable"
    ]
    lines: list[str] = []
    if vulnerable:
        lines.append(_paint(f"CVE         : {len(vulnerable)} confirmed", "\033[1;31m", color))
        for item in vulnerable[:5]:
            detected = item.detected_version or "unknown"
            reason = (item.false_positive_notes or "").strip().rstrip(".")
            if not reason:
                reason = "version falls inside the affected range"
            lines.append(f"              {item.cve_id or item.id} on {detected}")
            lines.append(f"                why: {reason[:100]}")
        if len(vulnerable) > 5:
            lines.append(f"              and {len(vulnerable) - 5} more in the report")
        return lines
    notes = [item for item in report.notes if "version was not disclosed" in item]
    if notes:
        lines.append(
            _paint("CVE         : not evaluated, the Next.js version is unknown", "\033[33m", color)
        )
        lines.append(
            "              why: no version string in the markup, no known chunk hash and no"
        )
        lines.append("              x-powered-by version. That is normal, not a weakness.")
        lines.append("              use --version-override VERSION for a real CVE verdict.")
        return lines
    lines.append(_paint("CVE         : none of the bundled advisories matched", "\033[32m", color))
    return lines


def _misconfig_note(report: Report, color: bool) -> list[str]:
    """State what a security header finding actually means, not just its name."""
    misconfig = [item for item in report.findings if item.category.value == "misconfig"]
    if not misconfig:
        return []
    lines = [f"misconfig   : {len(misconfig)} issue(s) detected"]
    for item in misconfig[:4]:
        observed = ""
        if item.evidence and item.evidence[0].response:
            observed = " ".join(item.evidence[0].response.split())[:60]
        lines.append(f"              {item.title}")
        if observed:
            lines.append(f"                observed: {observed}")
    if len(misconfig) > 4:
        lines.append(f"              {len(misconfig) - 4} more in the report")
    return lines
