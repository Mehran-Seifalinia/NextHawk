"""Run NextHawk against the bundled fake Next.js site and print the report paths.

Usage: python examples/demo.py [--vulnerable] [--intrusive]
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from examples.fake_next_site import FakeNextConfig, FakeNextSite  # noqa: E402
from nexthawk.auth import AuthConfig  # noqa: E402
from nexthawk.policy import SafetyPolicy, Scope  # noqa: E402
from nexthawk.report import render  # noqa: E402
from nexthawk.scanner import Scanner, ScanOptions  # noqa: E402


def main() -> int:
    vulnerable = "--vulnerable" in sys.argv
    intrusive = "--intrusive" in sys.argv
    config = FakeNextConfig(
        version="15.1.0",
        vulnerable_middleware=vulnerable,
        dev_mode="--dev" in sys.argv,
        expose_source_map="--maps" in sys.argv,
        expose_env="--env" in sys.argv,
    )
    with FakeNextSite(config) as site:
        print(f"fake target: {site.url}")
        options = ScanOptions(
            target=site.url,
            checks=("paths", "misconfig", "cve", "best-practice"),
            policy=SafetyPolicy(
                allow_intrusive=intrusive,
                force_private=True,
                max_requests_per_second=0,
                timeout=5.0,
            ),
            auth=AuthConfig(),
            scope=Scope.from_target(site.url),
            version_override=config.version,
        )
        report = Scanner(options).run()
    output = Path("reports/demo")
    paths = render(report, output, ["json", "md"])
    print(f"requests    : {report.request_count}")
    print(f"findings    : {len(report.findings)}")
    for finding in sorted(report.findings, key=lambda item: item.sort_key()):
        verdict = finding.verdict.value if finding.verdict else "-"
        print(f"  [{finding.severity.value:<8}] {finding.category.value:<16} "
              f"{finding.id:<40} {verdict}")
    for path in paths:
        print(f"report      : {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
