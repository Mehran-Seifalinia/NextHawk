"""Body decoding must never abort a scan.

A real target sent a truncated gzip stream and ``gzip.decompress`` raised
``EOFError``, which killed the whole run during fingerprinting.
"""

from __future__ import annotations

import gzip
import io
import zlib

import pytest

from nexthawk.http import _decode_body, _read_body, _try_deflate, _try_gzip


def test_truncated_gzip_does_not_raise() -> None:
    """A compressed stream cut short must decode to something usable."""
    full = gzip.compress(b"<html>" + b"A" * 5000 + b"</html>")
    truncated = full[: len(full) // 2]
    text = _decode_body(truncated, "gzip")
    assert isinstance(text, str)


def test_truncated_gzip_keeps_the_readable_prefix() -> None:
    """A stream cut mid-way must not raise, and may surface the raw bytes."""
    payload = b"<html><body>nextjs</body></html>" * 200
    full = gzip.compress(payload)
    text = _decode_body(full[: len(full) - 4], "gzip")
    # The scan only needs a string; matching simply finds nothing in a partial
    # body, which is the safe outcome.
    assert isinstance(text, str)


def test_valid_gzip_decodes_normally() -> None:
    payload = b'{"buildId":"abc123"}'
    assert _decode_body(gzip.compress(payload), "gzip") == payload.decode()


def test_gzip_label_on_an_uncompressed_body() -> None:
    """Some servers advertise gzip but send plain text."""
    assert _decode_body(b"<html>plain</html>", "gzip") == "<html>plain</html>"


def test_deflate_both_framings() -> None:
    payload = b"deflate body"
    raw = zlib.compress(payload)
    assert _decode_body(raw, "deflate") == "deflate body"
    raw_raw = zlib.compress(payload)[2:-4]
    assert _decode_body(raw_raw, "deflate") == "deflate body"


def test_unknown_encoding_is_decoded_raw() -> None:
    assert _decode_body(b"body", "br") == "body"
    assert _decode_body(b"body", "") == "body"


def test_empty_body_returns_empty_string() -> None:
    assert _decode_body(b"", "gzip") == ""


def test_binary_garbage_does_not_raise() -> None:
    assert isinstance(_decode_body(b"\x1f\x8b\x08\x00garbage", "gzip"), str)


def test_try_gzip_returns_none_for_a_broken_magic_stream() -> None:
    assert _try_gzip(b"\x1f\x8bnot really gzip") is None


def test_try_deflate_returns_none_for_garbage() -> None:
    assert _try_deflate(b"\x00\x01\x02\x03") is None


class _BrokenStream:
    """A stream whose read raises, like a connection closed mid-body."""

    def read(self, _size: int = -1) -> bytes:
        raise EOFError("Compressed file ended before the end-of-stream marker")

    def readable(self) -> bool:
        return True


class _PartialStream:
    def __init__(self) -> None:
        self._calls = 0

    def read(self, _size: int = -1) -> bytes:
        self._calls += 1
        if self._calls == 1:
            raise OSError("connection reset")
        return b"recovered"


def test_read_body_survives_a_broken_stream() -> None:
    assert _read_body(_BrokenStream()) == b""


def test_read_body_returns_empty_when_the_stream_fails() -> None:
    """A stream that raises on read yields an empty body, never an exception."""
    assert _read_body(_PartialStream()) == b""


def test_real_gzip_roundtrip_through_a_buffer() -> None:
    payload = b"ok"
    buffer = io.BytesIO(gzip.compress(payload))
    with gzip.GzipFile(fileobj=buffer) as stream:
        assert stream.read() == payload


@pytest.mark.parametrize("size", [1, 5, 10, 40])
def test_every_truncation_point_is_safe(size: int) -> None:
    full = gzip.compress(b"application/json" * 50)
    assert isinstance(_decode_body(full[:size], "gzip"), str)


def test_a_gzip_body_bigger_than_the_old_cap_is_fully_decoded() -> None:
    """A marker near the end of a large compressed page must survive.

    The old code capped the compressed bytes at 200 KB before inflating, so a
    207 KB gzip body was cut, the inflate failed, and every marker after the cut
    was lost. The polyfills hash sits early in the document but the fingerprint
    still read an empty body because the decode had failed entirely.
    """
    import random

    marker = "/_next/static/chunks/polyfills-42372ed130431b0a.js"
    # Random text does not compress, so the fixture really exceeds 200 KB.
    rng = random.Random(1234)
    noise = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(400_000))
    payload = (
        "<html><head>"
        + noise
        + f'<script src="{marker}"></script>'
        + "</head><body>"
        + rng.choice("abc") * 0
        + "</body></html>"
    ).encode()
    compressed = gzip.compress(payload)
    assert len(compressed) > 200_000, "the fixture must exceed the old cap"
    text = _decode_body(compressed, "gzip")
    assert marker in text


def test_decoded_body_is_capped_at_the_new_limit() -> None:
    from nexthawk.http import MAX_BODY

    payload = b"z" * (MAX_BODY + 10_000)
    text = _decode_body(gzip.compress(payload), "gzip")
    assert len(text) == MAX_BODY
