"""False-positive tests: a catch-all site must not produce path findings.

The target that exposed these bugs answered every unknown path with the full
application HTML and a 200, and answered an unknown OPTIONS request with an
empty 204. Both looked like "the path exists" to a naive status check.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from nexthawk.checks.paths import calibrate, classify, load_paths  # noqa: E402
from nexthawk.http import HttpClient, ResponseRecord  # noqa: E402
from nexthawk.policy import SafetyPolicy, Scope  # noqa: E402

_APP_HTML = (
    "<!DOCTYPE html><html><head><title>App</title>"
    '<script src="/_next/static/chunks/0y4kuf1ogv4v-.js"></script></head>'
    "<body><main>landing page</main></body></html>"
)


def _record(path: str, status: int = 200, body: str = "") -> ResponseRecord:
    return ResponseRecord(
        url=f"http://127.0.0.1:9{path}",
        method="GET",
        status=status,
        headers={"content-type": "text/html; charset=utf-8"},
        text=body,
    )


def _client(dry_run: bool = True) -> HttpClient:
    return HttpClient(
        base_url="http://127.0.0.1:9",
        scope=Scope(host="127.0.0.1", patterns=["127.0.0.1"]),
        policy=SafetyPolicy(dry_run=dry_run, force_private=True, max_requests_per_second=0),
    )


def test_catch_all_page_is_not_a_finding() -> None:
    """A path answered with the application page is a catch-all, not exposure."""
    calibration = calibrate(_client())
    # The calibration probed nothing real, so build the calibration by hand the
    # way a catch-all site would report it.
    from nexthawk.checks.paths import Calibration, _body_signature

    record = _record("/.next/BUILD_ID", 200, _APP_HTML)
    catch_all = Calibration(
        signatures={_body_signature(record)},
        statuses={404},
        catch_all=True,
        note="catch-all",
    )
    spec = next(item for item in load_paths() if item.path == "/.next/BUILD_ID")
    assert classify(record, spec, catch_all) is None
    assert calibration is not None


def test_html_where_a_build_artifact_is_expected_is_rejected() -> None:
    """Even without calibration, HTML is never a legitimate BUILD_ID file."""
    spec = next(item for item in load_paths() if item.path == "/.next/BUILD_ID")
    record = _record("/.next/BUILD_ID", 200, _APP_HTML)
    assert classify(record, spec, None) is None


def test_real_build_id_file_is_still_reported() -> None:
    """A plain build id document must keep being a finding."""
    spec = next(item for item in load_paths() if item.path == "/.next/BUILD_ID")
    record = _record("/.next/BUILD_ID", 200, "abc123buildid")
    finding = classify(record, spec, None)
    assert finding is not None, "a genuine BUILD_ID file must be reported"


def test_real_package_json_is_still_reported() -> None:
    spec = next(item for item in load_paths() if item.path == "/package.json")
    record = ResponseRecord(
        url="http://127.0.0.1:9/package.json",
        method="GET",
        status=200,
        headers={"content-type": "application/json"},
        text='{"name":"app","dependencies":{"next":"15.1.0"}}',
    )
    assert classify(record, spec, None) is not None


def test_catch_all_status_is_treated_as_missing() -> None:
    from nexthawk.checks.paths import Calibration

    calibration = Calibration(signatures=set(), statuses={404}, catch_all=False)
    record = _record("/robots.txt", 404, _APP_HTML)
    spec = next(item for item in load_paths() if item.path == "/robots.txt")
    assert calibration.is_missing(record) is True
    assert classify(record, spec, calibration) is None
