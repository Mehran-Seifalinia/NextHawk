"""The image optimiser is only an SSRF surface when its allow-list fails.

Every Next.js deployment with the optimiser enabled answers a same-origin image
request. Reporting that as SSRF flags a correctly configured site, which is what
happened on a real target whose optimiser rejected every foreign host with
``"url" parameter is not allowed``.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from nexthawk.checks.ssrf import SsrfScanner  # noqa: E402
from nexthawk.http import HttpClient, ResponseRecord  # noqa: E402
from nexthawk.policy import SafetyPolicy, Scope  # noqa: E402

_LOCAL_IMAGE = ResponseRecord(
    url="https://app.example/_next/image?url=%2Ffavicon.ico&w=64&q=75",
    method="GET",
    status=200,
    headers={"content-type": "image/x-icon"},
    text="\x00\x00\x01\x00icon",
)

_BINARY = ResponseRecord(
    url="https://app.example/_next/image?url=foreign",
    method="GET",
    status=200,
    headers={"content-type": "image/png"},
    text="\x89PNG\r\n\x1a\n",
)


class _StubClient(HttpClient):
    """An HttpClient that returns a scripted answer for the foreign probe."""

    def __init__(self, foreign: ResponseRecord) -> None:
        self.base_url = "https://app.example"
        self.scope = Scope.from_target(self.base_url)
        self.policy = SafetyPolicy(dry_run=True, max_requests_per_second=0)
        self.history = []
        self.logger = None
        self.progress = None
        self.foreign = foreign

    def request(self, method: str, path_or_url: str, **kwargs):  # noqa: ANN003, ANN201
        if "nexthawk-ssrf-probe.invalid" in path_or_url:
            # Echo the real URL so the evidence matches what was requested.
            return ResponseRecord(
                url=self.absolute(path_or_url),
                method=method,
                status=self.foreign.status,
                headers=dict(self.foreign.headers),
                text=self.foreign.text,
            )
        if "_next/image" in path_or_url:
            return _LOCAL_IMAGE
        return ResponseRecord(url=path_or_url, method=method, status=404, text="")

    def absolute(self, path_or_url: str) -> str:
        return self.base_url + path_or_url


def _rejected(body: str, status: int = 400) -> ResponseRecord:
    return ResponseRecord(
        url="https://app.example/_next/image?url=foreign",
        method="GET",
        status=status,
        text=body,
    )


def test_a_rejecting_allow_list_is_not_reported() -> None:
    client = _StubClient(_rejected('"url" parameter is not allowed'))
    assert SsrfScanner(client)._image_optimizer() == []


def test_an_invalid_url_rejection_is_not_reported() -> None:
    client = _StubClient(_rejected('"url" parameter is invalid'))
    assert SsrfScanner(client)._image_optimizer() == []


def test_a_hostname_rejection_is_not_reported() -> None:
    client = _StubClient(_rejected("hostname is not configured", status=403))
    assert SsrfScanner(client)._image_optimizer() == []


def test_an_open_optimiser_is_reported() -> None:
    client = _StubClient(_BINARY)
    findings = SsrfScanner(client)._image_optimizer()
    assert len(findings) == 1
    finding = findings[0]
    assert finding.id == "ssrf:image-optimizer-open"
    assert finding.severity.value == "high"
    assert "nexthawk-ssrf-probe.invalid" in finding.evidence[0].request


def test_a_disabled_optimiser_produces_nothing() -> None:
    class _Disabled(_StubClient):
        def request(self, method, path_or_url, **kwargs):  # noqa: ANN001, ANN003, ANN201
            return ResponseRecord(url=path_or_url, method=method, status=404, text="")

    client = _Disabled(_BINARY)
    assert SsrfScanner(client)._image_optimizer() == []


def test_an_ambiguous_answer_is_not_reported() -> None:
    client = _StubClient(_rejected("something went wrong", status=502))
    assert SsrfScanner(client)._image_optimizer() == []
