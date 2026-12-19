"""Version parsing and range-matching tests."""

from __future__ import annotations

import pytest

from nexthawk.cve import AdvisoryError, VersionRange, parse_ranges
from nexthawk.version import Version, parse_version


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("15.2.3", "15.2.3"),
        ("v14.2.25", "14.2.25"),
        ("13.5.7-canary.2", "13.5.7-canary.2"),
        ("15", "15.0.0"),
    ],
)
def test_parse_version(raw: str, expected: str) -> None:
    parsed = parse_version(raw)
    assert parsed is not None
    assert str(parsed) == expected


def test_parse_version_rejects_garbage() -> None:
    assert parse_version("not-a-version") is None
    assert parse_version("") is None
    assert parse_version(None) is None


def test_version_ordering_handles_prerelease() -> None:
    assert parse_version("15.2.3-canary.1") < parse_version("15.2.3")
    assert parse_version("14.2.25") < parse_version("15.0.0")
    assert parse_version("9.5.0") < parse_version("10.0.0")


def test_range_contains_half_open() -> None:
    item = VersionRange(introduced="14.0.0", fixed="14.2.25")
    assert item.contains(parse_version("14.0.0"))
    assert item.contains(parse_version("14.2.24"))
    assert not item.contains(parse_version("14.2.25"))
    assert not item.contains(parse_version("13.9.9"))


def test_parse_ranges_supports_union() -> None:
    ranges = parse_ranges(">=13.0.0 <13.5.9 || >=14.0.0 <14.2.25")
    assert len(ranges) == 2
    assert ranges[0].contains(parse_version("13.5.8"))
    assert not ranges[0].contains(parse_version("14.0.0"))
    assert ranges[1].contains(parse_version("14.2.24"))


def test_parse_ranges_rejects_unknown_token() -> None:
    with pytest.raises(AdvisoryError):
        parse_ranges("~>15.0")


def test_parse_ranges_list_form() -> None:
    ranges = parse_ranges([{"introduced": None, "fixed": "15.2.3"}])
    assert ranges[0].contains(parse_version("0.1.0"))
    assert not ranges[0].contains(parse_version("15.2.3"))


def test_open_canary_range_does_not_match_stable_releases() -> None:
    """A GitHub advisory with no upper bound lists canary lines, not stable ones."""
    ranges = parse_ranges(
        [
            {"introduced": "16.0.0-beta.0", "fixed": "16.1.5"},
            {"introduced": "15.0.0-canary.0", "fixed": None},
        ]
    )
    lower = ranges[-1]
    assert lower.contains(parse_version("15.0.0-canary.4"))
    assert not lower.contains(parse_version("15.5.31"))
    assert not lower.contains(parse_version("16.5.3"))


def test_open_range_without_prerelease_is_left_open() -> None:
    ranges = parse_ranges([{"introduced": "10.0.0", "fixed": None}])
    assert ranges[0].contains(parse_version("15.0.0"))
