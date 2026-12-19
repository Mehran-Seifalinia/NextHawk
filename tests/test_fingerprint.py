"""Fingerprint extraction tests that do not need a network."""

from __future__ import annotations

import pytest

from nexthawk.fingerprint import (
    extract_build_id,
    extract_next_data,
    infer_router,
    infer_version_from_text,
    version_from_polyfills_hash,
)

PAGES_HTML = (
    '<html><head><script id="__NEXT_DATA__" type="application/json">'
    '{"buildId":"abc123","page":"/","props":{}}</script></head></html>'
)

APP_HTML = (
    '<html><body><script>self.__next_f.push([1,"{\\"buildId\\":\\"fl1ghtBui1d\\"}"]);'
    '</script><script src="/_next/static/chunks/polyfills-42372ed130431b0a.js"></script>'
    "</body></html>"
)


def test_extract_next_data_parses_payload() -> None:
    payload = extract_next_data(PAGES_HTML)
    assert payload["buildId"] == "abc123"


def test_extract_next_data_returns_empty_for_garbage() -> None:
    assert extract_next_data("<html>no data</html>") == {}
    assert extract_next_data('<script id="__NEXT_DATA__">not json</script>') == {}


def test_build_id_from_pages_router() -> None:
    assert extract_build_id(PAGES_HTML) == "abc123"


def test_build_id_from_app_router_flight_payload() -> None:
    assert extract_build_id(APP_HTML) == "fl1ghtBui1d"


def test_router_detection_pages() -> None:
    assert infer_router(PAGES_HTML, {}) == "pages"


def test_router_detection_app_by_content_type() -> None:
    assert infer_router("", {"content-type": "text/x-component"}) == "app"


def test_router_unknown_for_plain_html() -> None:
    assert infer_router("<html><body>hello</body></html>", {}) is None


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Server error: Next.js 15.2.3 crashed", "15.2.3"),
        ("running Next.js v14.2.25", "14.2.25"),
        ("nothing here", None),
    ],
)
def test_infer_version_from_text(text: str, expected: str | None) -> None:
    assert infer_version_from_text(text) == expected


def test_polyfills_hash_maps_to_version() -> None:
    assert version_from_polyfills_hash("42372ed130431b0a") == "15.5.4"
    assert version_from_polyfills_hash("78c92fac7aa8fdd8") == "14.2.5"


def test_unknown_polyfills_hash_returns_none() -> None:
    assert version_from_polyfills_hash("does-not-exist") is None


def test_a_weak_signal_alone_does_not_prove_nextjs() -> None:
    """A gateway can echo Vary or an RSC marker on a non-Next.js site."""
    from nexthawk.fingerprint import _has_strong_signal

    assert _has_strong_signal({"vary": "RSC, Next-Router-State-Tree"}) is False
    assert _has_strong_signal({"vary_generation": "15+"}) is False
    assert _has_strong_signal({"rsc": "rsc link present"}) is False
    assert _has_strong_signal({"rsc_generation": "15 or earlier"}) is False
    assert _has_strong_signal({}) is False


def test_a_strong_signal_proves_nextjs() -> None:
    from nexthawk.fingerprint import _has_strong_signal

    for signal in (
        "x-powered-by",
        "x-nextjs-cache",
        "x-nextjs-prerender",
        "__NEXT_DATA__",
        "_next_static",
        "polyfills_hash",
        "turbopack",
    ):
        assert _has_strong_signal({signal: "x"}) is True, signal
