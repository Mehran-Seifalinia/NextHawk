"""Advisory database integrity tests."""

from __future__ import annotations

from nexthawk.cve import AdvisoryDatabase
from nexthawk.models import Severity
from nexthawk.version import parse_version

DB = AdvisoryDatabase.load()


def test_database_is_not_empty() -> None:
    assert len(DB) >= 60


def test_every_advisory_has_id_title_and_range() -> None:
    for advisory in DB.advisories:
        assert advisory.id, "advisory without id"
        assert advisory.title, f"{advisory.id} without title"
        assert advisory.ranges, f"{advisory.id} without version ranges"
        for item in advisory.ranges:
            assert item.introduced or item.fixed, f"{advisory.id} has an empty range"


def test_severities_are_known() -> None:
    for advisory in DB.advisories:
        assert isinstance(advisory.severity, Severity)


def test_ids_are_unique() -> None:
    ids = [advisory.id.lower() for advisory in DB.advisories]
    assert len(ids) == len(set(ids))


def test_current_stable_is_not_flagged_as_affecting_everything() -> None:
    """The newest stable line must not match open canary ranges."""
    matches = DB.matching(parse_version("16.5.3"))
    assert len(matches) == 0, [item.id for item in matches]


def test_known_vulnerable_versions_match() -> None:
    assert DB.matching(parse_version("15.1.0")), "15.1.0 must match some advisory"
    assert DB.matching(parse_version("14.2.20")), "14.2.20 must match some advisory"


def test_known_patched_versions_are_clear_for_29927() -> None:
    advisory = DB.get("CVE-2025-29927")
    assert advisory is not None
    for version in ("12.3.5", "13.5.9", "14.2.25", "15.2.3"):
        assert not advisory.affects(parse_version(version)), version


def test_29927_affects_the_versions_before_each_fix() -> None:
    advisory = DB.get("CVE-2025-29927")
    assert advisory is not None
    for version in ("12.3.4", "13.5.8", "14.2.24", "15.1.0"):
        assert advisory.affects(parse_version(version)), version


def test_sentry_advisory_is_not_in_the_next_database() -> None:
    """CVE-2023-46729 belongs to @sentry/nextjs, not to the next package."""
    assert DB.get("CVE-2023-46729") is None


def test_curated_probe_survives_the_build() -> None:
    advisory = DB.get("CVE-2025-29927")
    assert advisory is not None
    assert advisory.detection.get("type") == "middleware_bypass"
    assert advisory.detection.get("marker_header") == "x-middleware-subrequest"


def test_every_advisory_carries_a_manual_detection_idea() -> None:
    """A version-only advisory must still tell a human how to verify it."""
    missing = [item.id for item in DB.advisories if not item.detection_idea]
    assert missing == [], f"advisories without a detection idea: {missing}"


def test_active_probes_are_registered() -> None:
    from nexthawk.checks.cve_checks import PROBES

    referenced = {
        (item.detection or {}).get("type")
        for item in DB.advisories
        if (item.detection or {}).get("type") not in {None, "version_only"}
    }
    unregistered = referenced - set(PROBES)
    assert unregistered == set(), f"detection types without a probe: {unregistered}"


def test_advisory_without_a_range_matches_nothing() -> None:
    """An NVD entry synced without an affected range must not match every version."""
    from nexthawk.cve import Advisory

    advisory = Advisory.from_dict(
        {
            "id": "CVE-9999-0001",
            "title": "Placeholder without a range",
            "severity": "medium",
            "affected": [{"introduced": None, "fixed": None}],
        }
    )
    assert advisory.ranges == []
    assert not advisory.affects(parse_version("15.1.0"))
    assert DB.matching(parse_version("15.1.0")) == [
        item for item in DB.matching(parse_version("15.1.0")) if item.ranges
    ]
