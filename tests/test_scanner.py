"""End-to-end tests against the fake Next.js site."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from examples.fake_next_site import FakeNextConfig, FakeNextSite  # noqa: E402
from nexthawk.auth import AuthConfig  # noqa: E402
from nexthawk.models import Category, Verdict  # noqa: E402
from nexthawk.policy import SafetyPolicy, Scope  # noqa: E402
from nexthawk.scanner import Scanner, ScanOptions  # noqa: E402


def _scan(
    site: FakeNextSite,
    *,
    intrusive: bool = False,
    checks=("paths", "misconfig", "cve", "best-practice"),
    version: str | None = None,
):
    options = ScanOptions(
        target=site.url,
        checks=tuple(checks),
        policy=SafetyPolicy(
            allow_intrusive=intrusive,
            force_private=True,
            max_requests_per_second=0,
            timeout=5.0,
        ),
        auth=AuthConfig(),
        scope=Scope.from_target(site.url),
        version_override=version,
    )
    return Scanner(options).run()


def test_fingerprint_detects_nextjs_and_version() -> None:
    with FakeNextSite(FakeNextConfig(version="15.1.0")) as site:
        report = _scan(site, checks=("misconfig",))
    assert report.fingerprint.is_nextjs
    assert report.fingerprint.build_id == "nExTh4wKt3stBui1d"
    assert report.fingerprint.router == "pages"


def test_misconfig_reports_version_disclosure() -> None:
    with FakeNextSite() as site:
        report = _scan(site, checks=("misconfig",))
    ids = {finding.id for finding in report.findings}
    assert "header:x-powered-by" in ids
    # Headers a reverse proxy owns are never reported.
    assert "header:content-security-policy" not in ids
    assert "header:strict-transport-security" not in ids
    assert "header:permissions-policy" not in ids


def test_generic_web_server_headers_are_not_reported() -> None:
    """Referrer-Policy, Permissions-Policy and X-Frame-Options are not Next.js.

    Reporting them would describe the reverse proxy rather than the framework,
    so the scanner deliberately stays silent about them.
    """
    with FakeNextSite() as site:
        report = _scan(site, checks=("misconfig", "best-practice"))
    ids = {finding.id for finding in report.findings}
    for generic in (
        "header:referrer-policy",
        "header:permissions-policy",
        "header:x-frame-options",
        "header:x-content-type-options",
        "bp:hsts",
        "bp:nosniff",
        "bp:csp",
    ):
        assert generic not in ids, f"{generic} is generic hardening, not Next.js"


def test_powered_by_is_reported() -> None:
    with FakeNextSite() as site:
        report = _scan(site, checks=("misconfig",))
    ids = {finding.id for finding in report.findings}
    assert "header:x-powered-by" in ids


def test_path_scanner_finds_build_manifest() -> None:
    with FakeNextSite() as site:
        report = _scan(site, checks=("paths",))
    ids = {finding.id for finding in report.findings}
    assert "path:/build-manifest.json" in ids


def test_env_exposure_is_critical() -> None:
    with FakeNextSite(FakeNextConfig(expose_env=True)) as site:
        report = _scan(site, checks=("paths",))
    env = [f for f in report.findings if f.id == "path:/.env"]
    assert env and env[0].category is Category.INFO_DISCLOSURE


def test_cve_engine_flags_vulnerable_version_range() -> None:
    with FakeNextSite(FakeNextConfig(version="15.1.0")) as site:
        report = _scan(site, checks=("cve",), version="15.1.0")
    cve_ids = {f.cve_id for f in report.findings if f.verdict is Verdict.VULNERABLE}
    assert "CVE-2025-29927" in cve_ids


def test_cve_engine_clears_patched_version() -> None:
    with FakeNextSite(FakeNextConfig(version="15.2.3")) as site:
        report = _scan(site, checks=("cve",), version="15.2.3")
    verdicts = {f.cve_id: f.verdict for f in report.findings if f.category is Category.CVE}
    assert verdicts.get("CVE-2025-29927") is not Verdict.VULNERABLE


def test_middleware_bypass_probe_requires_intrusive_flag() -> None:
    with FakeNextSite(FakeNextConfig(version="15.1.0", vulnerable_middleware=True)) as site:
        report = _scan(site, checks=("cve",), intrusive=False, version="15.1.0")
    target = [f for f in report.findings if f.cve_id == "CVE-2025-29927"]
    assert target
    assert "intrusive" in target[0].false_positive_notes.lower()


def test_middleware_bypass_probe_confirms_when_enabled() -> None:
    with FakeNextSite(FakeNextConfig(version="15.1.0", vulnerable_middleware=True)) as site:
        report = _scan(site, checks=("cve",), intrusive=True, version="15.1.0")
    target = [f for f in report.findings if f.cve_id == "CVE-2025-29927"]
    assert target
    assert target[0].verdict is Verdict.VULNERABLE


def test_unknown_version_is_a_note_not_a_finding() -> None:
    """A target that hides its version is hardened, not vulnerable.

    The engine must neither list one row per advisory nor invent a finding: it
    records a note that explains why no CVE verdict was produced.
    """
    with FakeNextSite() as site:
        report = _scan(site, checks=("cve",))
    cve_findings = [f for f in report.findings if f.category is Category.CVE]
    assert cve_findings == []
    assert any("version was not disclosed" in note for note in report.notes)


def test_source_map_exposure_detected() -> None:
    with FakeNextSite(FakeNextConfig(expose_source_map=True)) as site:
        report = _scan(site, checks=("misconfig", "best-practice"))
    ids = {finding.id for finding in report.findings}
    assert "exposure:source-map" in ids


def test_dev_mode_detected() -> None:
    with FakeNextSite(FakeNextConfig(dev_mode=True)) as site:
        report = _scan(site, checks=("misconfig",))
    ids = {finding.id for finding in report.findings}
    assert "dev:hmr-exposed" in ids


def test_report_serialises_to_json() -> None:
    with FakeNextSite() as site:
        report = _scan(site, checks=("misconfig",))
    payload = report.to_dict()
    assert payload["tool"]["name"] == "NextHawk"
    assert payload["scan"]["requests"] > 0
    assert payload["fingerprint"]["is_nextjs"] is True
    assert isinstance(payload["findings"], list)


def test_dry_run_sends_no_requests() -> None:
    with FakeNextSite() as site:
        options = ScanOptions(
            target=site.url,
            policy=SafetyPolicy(dry_run=True, force_private=True, max_requests_per_second=0),
            scope=Scope.from_target(site.url),
        )
        scanner = Scanner(options)
        report = scanner.run()
    assert scanner.client is not None
    assert scanner.client.history
    assert all(item.status is None for item in scanner.client.history)
    assert all(item.error and "dry-run" in item.error for item in scanner.client.history)
    assert not report.fingerprint.is_nextjs


def test_scope_blocks_foreign_host() -> None:
    from nexthawk.policy import ScopeError

    with FakeNextSite() as site:
        client_scope = Scope.from_target(site.url)
    with pytest.raises(ScopeError):
        client_scope.check("https://example.org/")


def _probe(site: FakeNextSite, function, cve_id: str):
    from nexthawk.cve import AdvisoryDatabase
    from nexthawk.http import HttpClient

    advisory = AdvisoryDatabase.load().get(cve_id)
    assert advisory is not None
    client = HttpClient(
        base_url=site.url,
        scope=Scope.from_target(site.url),
        policy=SafetyPolicy(force_private=True, max_requests_per_second=0, timeout=5.0),
    )
    return function(client, advisory)


def test_error_page_xss_probe_detects_reflected_markup() -> None:
    from nexthawk.checks.cve_checks import probe_error_page_xss

    with FakeNextSite(FakeNextConfig(reflected_error_page=True)) as site:
        outcome = _probe(site, probe_error_page_xss, "CVE-2018-18282")
    assert outcome.verdict is Verdict.VULNERABLE


def test_error_page_xss_probe_clears_an_escaping_target() -> None:
    from nexthawk.checks.cve_checks import probe_error_page_xss

    with FakeNextSite() as site:
        outcome = _probe(site, probe_error_page_xss, "CVE-2018-18282")
    assert outcome.verdict is not Verdict.VULNERABLE


def test_static_traversal_probe_detects_an_escape() -> None:
    from nexthawk.checks.cve_checks import probe_static_traversal

    with FakeNextSite(FakeNextConfig(static_traversal=True)) as site:
        outcome = _probe(site, probe_static_traversal, "CVE-2017-16877")
    assert outcome.verdict is Verdict.VULNERABLE


def test_static_traversal_probe_clears_a_rejecting_target() -> None:
    from nexthawk.checks.cve_checks import probe_static_traversal

    with FakeNextSite() as site:
        outcome = _probe(site, probe_static_traversal, "CVE-2017-16877")
    assert outcome.verdict is Verdict.NOT_VULNERABLE
