"""Terminal rendering with rich, with a plain-text fallback."""

from __future__ import annotations

from typing import Any

try:  # pragma: no cover - the fallback is exercised when rich is absent
    from rich.console import Console
    from rich.table import Table

    _HAS_RICH = True
except ImportError:  # pragma: no cover
    Console = None  # type: ignore[assignment]
    Table = None  # type: ignore[assignment]
    _HAS_RICH = False

from typing import TYPE_CHECKING

from nexthawk.models import Severity

if TYPE_CHECKING:
    from nexthawk.report import Report

_SEVERITY_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


def _plain(report: "Report") -> None:
    fingerprint = report.fingerprint
    print(f"target      : {report.target}")
    print(f"next.js     : {'yes' if fingerprint.is_nextjs else 'no'}")
    print(f"version     : {fingerprint.version or 'unknown'}"
          f" ({fingerprint.version_confidence.value})")
    print(f"router      : {fingerprint.router or 'unknown'}")
    print(f"build id    : {fingerprint.build_id or 'n/a'}")
    print(f"requests    : {report.request_count}")
    counts = report.counts()
    print("findings    : " + ", ".join(f"{key}={value}" for key, value in sorted(counts.items())))
    for finding in sorted(report.findings, key=lambda item: item.sort_key()):
        print(f"  [{finding.severity.value:<8}] {finding.category.value:<16} {finding.title}")


def render_console(report: "Report", *, plain: bool = False, limit: int = 25) -> None:
    """Print a summary table followed by the highest severity findings."""
    if plain or not _HAS_RICH:
        _plain(report)
        return

    console = Console()  # type: ignore[misc]
    fingerprint = report.fingerprint
    header = Table.grid(padding=(0, 2))
    header.add_column(style="bold")
    header.add_column()
    header.add_row("target", report.target)
    header.add_row("next.js", "yes" if fingerprint.is_nextjs else "no")
    header.add_row(
        "version",
        f"{fingerprint.version or 'unknown'} ({fingerprint.version_confidence.value})",
    )
    header.add_row("router", fingerprint.router or "unknown")
    header.add_row("build id", fingerprint.build_id or "n/a")
    header.add_row("requests", str(report.request_count))
    console.print(header)

    findings = sorted(report.findings, key=lambda item: item.sort_key())
    if findings:
        table = Table(title="findings", show_lines=False, header_style="bold")
        table.add_column("severity", no_wrap=True)
        table.add_column("category", no_wrap=True)
        table.add_column("id")
        table.add_column("verdict", no_wrap=True)
        for finding in findings[:limit]:
            verdict = finding.verdict.value if finding.verdict else "-"
            style = _SEVERITY_STYLE.get(finding.severity, "")
            table.add_row(
                f"[{style}]{finding.severity.value}[/]" if style else finding.severity.value,
                finding.category.value,
                finding.title[:70],
                verdict,
            )
        console.print(table)
        if len(findings) > limit:
            console.print(f"[dim]{len(findings) - limit} more finding(s) in the report[/]")
    else:
        console.print("[green]no finding matched the enabled checks[/]")

    counts = report.counts()
    console.print(
        "summary     : "
        + ", ".join(f"{key}={value}" for key, value in sorted(counts.items()))
    )
    vulnerable = report.vulnerable_cves()
    if vulnerable:
        console.print(f"[bold red]{len(vulnerable)} confirmed CVE(s)[/]")
    else:
        console.print("[green]no confirmed CVE on this target[/]")
