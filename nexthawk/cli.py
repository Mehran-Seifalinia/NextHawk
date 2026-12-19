"""Command line interface for NextHawk."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from nexthawk import BANNER, __version__
from nexthawk.auth import AuthConfig, AuthError
from nexthawk.checks.cve_checks import CveScanner
from nexthawk.cve import AdvisoryDatabase, ProbeOutcome
from nexthawk.http import HttpClient
from nexthawk.models import Confidence, Verdict
from nexthawk.policy import PolicyError, SafetyPolicy, Scope, ScopeError
from nexthawk.report import render
from nexthawk.scanner import DEFAULT_CHECKS, ScanOptions, Scanner
from nexthawk.version import parse_version

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

_EPILOG = """examples:
  nexthawk scan https://example.com
  nexthawk scan https://example.com --version 15.1.0
  nexthawk scan https://example.com -H 'x-api-key: secret' --checks cve,misconfig
  nexthawk scan https://example.com --dry-run --output reports/example
  nexthawk cves --version 14.2.20
  nexthawk cves --cve CVE-2025-29927
  nexthawk update-db --from-nvd --dry-run
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nexthawk",
        description=f"{BANNER}. Scans a live Next.js application for CVEs, "
        "misconfigurations, SSRF and exposed paths, and writes a POC report.",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"NextHawk {__version__}")
    parser.add_argument("-v", "--verbose", action="count", default=0, help="increase log verbosity")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser(
        "scan",
        help="scan a Next.js target",
        description="Fingerprint the target, run the selected checks and write a report.",
    )
    scan.add_argument("target", help="base URL or host, for example https://example.com")
    scan.add_argument(
        "--checks",
        default=",".join(DEFAULT_CHECKS),
        help=f"comma separated list of checks (default: {','.join(DEFAULT_CHECKS)})",
    )
    scan.add_argument("--output", default="reports/nexthawk", help="output path without extension")
    scan.add_argument(
        "--format",
        dest="formats",
        default="json,md",
        help="comma separated report formats: json, md, sarif (default: json,md)",
    )
    scan.add_argument("--no-color", action="store_true", help="disable coloured terminal output")
    scan.add_argument("--version-override", dest="version_override", default=None,
                      help="force the Next.js version when fingerprinting is ambiguous")
    scan.add_argument("--db", dest="db_path", default=None, help="path to an advisory database file")
    scan.add_argument("--token", default=None, help="bearer token for authenticated scanning")
    scan.add_argument("--cookie", default=None, help="raw Cookie header value")
    scan.add_argument("--cookie-file", default=None, help="Netscape cookies.txt file")
    scan.add_argument("--basic", default=None, help="HTTP basic credentials as USER:PASSWORD")
    scan.add_argument("--header", "-H", action="append", default=[], help="custom header 'Name: value'")
    scan.add_argument("--scope", action="append", default=[], help="extra allowed host pattern")
    scan.add_argument("--allow-intrusive", action="store_true", help="enable state-changing CVE probes")
    scan.add_argument("--allow-private", action="store_true", help="allow private and loopback targets")
    scan.add_argument("--dry-run", action="store_true", help="print the plan without sending requests")
    scan.add_argument("--rate", type=float, default=5.0, help="max requests per second (default: 5)")
    scan.add_argument("--timeout", type=float, default=10.0, help="request timeout in seconds")
    scan.add_argument("--fail-on", default="high",
                      choices=["critical", "high", "medium", "low", "info", "never"],
                      help="exit 1 when a finding reaches this severity (default: high)")

    cves = sub.add_parser("cves", help="list or query the advisory database")
    cves.add_argument("--version", dest="version", default=None, help="list advisories for this version")
    cves.add_argument("--cve", default=None, help="show one advisory by CVE or id")
    cves.add_argument("--json", action="store_true", help="emit JSON")

    update = sub.add_parser("update-db", help="refresh the advisory database")
    update.add_argument("--from-nvd", action="store_true", help="fetch recent entries from the NVD API")
    update.add_argument("--dry-run", action="store_true", help="show what would be fetched, without network")
    update.add_argument("--output", default=None, help="write the refreshed database to this path")

    return parser


def _logger(verbose: int) -> logging.Logger:
    logger = logging.getLogger("nexthawk")
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
        logger.addHandler(handler)
    logger.setLevel(logging.DEBUG if verbose >= 2 else logging.INFO if verbose else logging.WARNING)
    return logger


def _print_summary(report, logger: logging.Logger) -> None:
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
    confirmed = report.vulnerable_cves()
    print(f"cve verdict : {len(confirmed)} vulnerable, "
          f"{sum(1 for f in report.findings if f.category.value == 'cve')} reported")


def _cmd_scan(args: argparse.Namespace, logger: logging.Logger) -> int:
    checks = tuple(part.strip() for part in args.checks.split(",") if part.strip())
    unknown = [item for item in checks if item not in DEFAULT_CHECKS]
    if unknown:
        print(f"unknown checks: {', '.join(unknown)}", file=sys.stderr)
        return EXIT_ERROR

    try:
        auth = AuthConfig.build(
            token=args.token,
            cookie=args.cookie,
            cookie_file=Path(args.cookie_file) if args.cookie_file else None,
            basic=args.basic,
            headers=args.header,
        )
    except AuthError as exc:
        print(f"authentication error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    policy = SafetyPolicy(
        allow_intrusive=args.allow_intrusive,
        force_private=args.allow_private,
        max_requests_per_second=args.rate,
        timeout=args.timeout,
        dry_run=args.dry_run,
    )
    try:
        scope = Scope.from_target(args.target, args.scope or None)
        scope.check(args.target if "://" in args.target else f"https://{args.target}")
    except ScopeError as exc:
        print(f"scope error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if args.dry_run:
        print("dry run: no request will leave this host")
        print(f"target   : {args.target}")
        print(f"checks   : {', '.join(checks)}")
        print(f"auth     : {'enabled' if auth.enabled else 'disabled'}")
        print(f"intrusive: {policy.allow_intrusive}")
        print(f"output   : {args.output}.{{{','.join(args.formats.split(','))}}}")
        return EXIT_OK

    options = ScanOptions(
        target=args.target,
        checks=checks,
        policy=policy,
        auth=auth,
        scope=scope,
        headers={},
        db_path=Path(args.db_path) if args.db_path else None,
        version_override=args.version_override,
        logger=logger,
    )
    try:
        report = Scanner(options).run()
    except (ScopeError, PolicyError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return EXIT_ERROR

    outputs = render(report, Path(args.output), [fmt.strip() for fmt in args.formats.split(",")])
    from nexthawk.console import render_console

    render_console(report, plain=args.no_color)
    for path in outputs:
        print(f"report      : {path}")

    threshold = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "never": 0}[args.fail_on]
    if threshold and any(finding.severity.rank >= threshold for finding in report.findings):
        return EXIT_FINDINGS
    return EXIT_OK


def _cmd_cves(args: argparse.Namespace, logger: logging.Logger) -> int:
    database = AdvisoryDatabase.load()
    if args.cve:
        advisory = database.by_cve(args.cve)
        if not advisory:
            print(f"advisory not found: {args.cve}", file=sys.stderr)
            return EXIT_ERROR
        print(f"{advisory.id} [{advisory.severity.value}] {advisory.title}")
        print(f"affected : {[r.to_dict() for r in advisory.ranges]}")
        print(f"fixed    : {advisory.remediation}")
        print(f"refs     : {', '.join(advisory.references)}")
        return EXIT_OK

    version = parse_version(args.version) if args.version else None
    selected = database.matching(version) if version else database.advisories
    if args.json:
        import json

        print(json.dumps([item.__dict__ | {"severity": item.severity.value,
                                           "ranges": [r.to_dict() for r in item.ranges]}
                          for item in selected], indent=2, default=str))
        return EXIT_OK
    print(f"{len(selected)} advisory(ies) for version {version or 'any'}")
    for advisory in selected:
        print(f"- {advisory.id:>16} [{advisory.severity.value:<8}] {advisory.title}")
    return EXIT_OK


def _cmd_update_db(args: argparse.Namespace, logger: logging.Logger) -> int:
    source = "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=next.js"
    if args.dry_run:
        print(f"dry run: would fetch {source}")
        print("reminder: NVD rate limits anonymous callers; a key lifts the limit.")
        return EXIT_OK
    if not args.from_nvd:
        print("pass --from-nvd to refresh from the NVD API, or edit nexthawk/data/cves.yaml directly")
        return EXIT_ERROR
    from nexthawk.sync import sync_from_nvd

    try:
        count = sync_from_nvd(Path(args.output) if args.output else None, logger=logger)
    except RuntimeError as exc:
        print(f"update failed: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(f"database updated with {count} advisory(ies)")
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = _logger(args.verbose)
    handlers = {"scan": _cmd_scan, "cves": _cmd_cves, "update-db": _cmd_update_db}
    return handlers[args.command](args, logger)


if __name__ == "__main__":
    raise SystemExit(main())
