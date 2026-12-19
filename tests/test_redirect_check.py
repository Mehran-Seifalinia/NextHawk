"""The redirect check must only fire when the origin actually changes.

Two real targets produced false positives:

- one redirected every request to a canonical host, so any Location was reported;
- one appended the parameter to a relative path (``/normal/?next=//evil/``),
  which never leaves the origin.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

from nexthawk.checks.ssrf import SsrfScanner, _is_cross_origin  # noqa: E402
from nexthawk.http import HttpClient, ResponseRecord  # noqa: E402
from nexthawk.policy import SafetyPolicy, Scope  # noqa: E402


class _StubClient(HttpClient):
    """An HttpClient whose responses are scripted instead of sent."""

    def __init__(self, routes: dict[str, ResponseRecord]) -> None:
        self.routes = routes
        self.base_url = "https://app.example"
        self.scope = Scope.from_target(self.base_url)
        self.policy = SafetyPolicy(dry_run=True, max_requests_per_second=0)
        self.history = []
        self.logger = None
        self.progress = None

    def request(self, method: str, path_or_url: str, **kwargs):  # noqa: ANN003, ANN201
        key = path_or_url.split("?", 1)[0]
        record = self.routes.get(path_or_url) or self.routes.get(key)
        if record is None:
            return ResponseRecord(url=path_or_url, method=method, status=404, text="")
        return record

    def absolute(self, path_or_url: str) -> str:
        return self.base_url + path_or_url


def _redirect(location: str, status: int = 302) -> ResponseRecord:
    return ResponseRecord(
        url="https://app.example/",
        method="GET",
        status=status,
        headers={"location": location},
        text="",
    )


def _page() -> ResponseRecord:
    return ResponseRecord(
        url="https://app.example/",
        method="GET",
        status=200,
        headers={"content-type": "text/html"},
        text="<html><body>app</body></html>",
    )


@pytest.mark.parametrize(
    "location",
    [
        "/normal/?next=//nexthawk-redirect-probe.example/",
        "/normal/",
        "relative/path",
        "?query=1",
        "",
    ],
)
def test_relative_location_is_not_cross_origin(location: str) -> None:
    assert _is_cross_origin(location) is False


@pytest.mark.parametrize(
    "location",
    [
        "https://evil.example/",
        "//evil.example/",
        "http://evil.example/path",
        "\\\\evil.example\\path",
    ],
)
def test_absolute_and_schemeless_locations_are_cross_origin(location: str) -> None:
    assert _is_cross_origin(location) is True


def test_parameter_appended_to_a_relative_path_is_not_reported() -> None:
    """The exact case reported against assistantreporting.sandpod.ir."""
    client = _StubClient(
        {
            "/": _redirect("/normal/"),
            "/?next=//nexthawk-redirect-probe.example/": _redirect(
                "/normal/?next=//nexthawk-redirect-probe.example/"
            ),
        }
    )
    assert SsrfScanner(client)._open_redirect_candidates() == []


def test_fixed_canonical_redirect_is_not_reported() -> None:
    client = _StubClient(
        {
            "/": _redirect("https://canonical.example/"),
            "/?next=//nexthawk-redirect-probe.example/": _redirect(
                "https://canonical.example/"
            ),
        }
    )
    assert SsrfScanner(client)._open_redirect_candidates() == []


def test_absolute_location_to_the_same_host_is_not_reported() -> None:
    client = _StubClient(
        {
            "/": _redirect("/normal/"),
            "/?next=//nexthawk-redirect-probe.example/": _redirect(
                "https://app.example/nexthawk-redirect-probe.example/"
            ),
        }
    )
    assert SsrfScanner(client)._open_redirect_candidates() == []


def test_trailing_slash_redirect_without_the_marker_is_ignored() -> None:
    client = _StubClient(
        {
            "/": _redirect("/"),
            "/?next=//nexthawk-redirect-probe.example/": _redirect("/other/"),
        }
    )
    assert SsrfScanner(client)._open_redirect_candidates() == []


def test_a_genuine_open_redirect_is_reported() -> None:
    target = "https://nexthawk-redirect-probe.example/"
    client = _StubClient(
        {
            "/": _page(),
            "/?next=//nexthawk-redirect-probe.example/": _redirect(target),
        }
    )
    findings = SsrfScanner(client)._open_redirect_candidates()
    assert len(findings) == 1
    finding = findings[0]
    assert finding.id == "ssrf:redirect-parameter"
    assert "nexthawk-redirect-probe.example" in finding.evidence[0].response


def test_finding_evidence_carries_the_url_and_the_baseline() -> None:
    target = "https://nexthawk-redirect-probe.example/"
    client = _StubClient(
        {
            "/": _redirect("/home/"),
            "/?next=//nexthawk-redirect-probe.example/": _redirect(target),
        }
    )
    findings = SsrfScanner(client)._open_redirect_candidates()
    assert findings
    evidence = findings[0].evidence[0]
    assert "app.example" in evidence.request
    assert "Location:" in evidence.response
    assert "/home/" in evidence.note


def test_parameter_in_the_query_of_a_fixed_host_is_not_reported() -> None:
    """The exact case reported against sso-sandbox.sandpod.ir.

    The gateway always redirects to web-sso-sandbox and appends the parameter to
    its query string, so the destination host never changes.
    """
    client = _StubClient(
        {
            "/": _redirect("https://web-sso.example?"),
            "/?next=//nexthawk-redirect-probe.example/": _redirect(
                "https://web-sso.example?next=//nexthawk-redirect-probe.example/"
            ),
        }
    )
    assert SsrfScanner(client)._open_redirect_candidates() == []


def test_parameter_in_the_query_of_another_host_is_not_reported() -> None:
    client = _StubClient(
        {
            "/": _redirect("https://gateway.example"),
            "/?redirect=//nexthawk-redirect-probe.example/": _redirect(
                "https://gateway.example/?redirect=//nexthawk-redirect-probe.example/"
            ),
        }
    )
    assert SsrfScanner(client)._open_redirect_candidates() == []


def test_parameter_that_becomes_the_host_is_reported() -> None:
    """A real open redirect puts the supplied host where the host belongs."""
    client = _StubClient(
        {
            "/": _redirect("/home/"),
            "/?next=//nexthawk-redirect-probe.example/": _redirect(
                "https://nexthawk-redirect-probe.example/path"
            ),
        }
    )
    findings = SsrfScanner(client)._open_redirect_candidates()
    assert len(findings) == 1
    assert "nexthawk-redirect-probe.example" in findings[0].evidence[0].response
