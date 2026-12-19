"""Semantic version parsing and comparison for Next.js releases.

Next.js versions are plain semver in practice (``15.2.3``, ``14.2.25``,
``13.5.7-canary.2``). We keep a small parser instead of pulling a dependency so
that the scanner can evaluate advisory ranges offline.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import total_ordering

_SEMVER_RE = re.compile(
    r"^\s*v?(?P<major>0|[1-9]\d*)"
    r"(?:\.(?P<minor>0|[1-9]\d*))?"
    r"(?:\.(?P<patch>0|[1-9]\d*))?"
    r"(?:-(?P<pre>[0-9A-Za-z.-]+))?"
    r"(?:\+(?P<build>[0-9A-Za-z.-]+))?\s*$"
)


@total_ordering
@dataclass(frozen=True)
class Version:
    """A comparable semantic version with optional pre-release identifiers."""

    major: int
    minor: int = 0
    patch: int = 0
    pre: tuple[str, ...] = field(default_factory=tuple)
    raw: str = ""

    @classmethod
    def parse(cls, text: str) -> "Version | None":
        if not text:
            return None
        match = _SEMVER_RE.match(text)
        if not match:
            return None
        pre = tuple((match.group("pre") or "").split(".")) if match.group("pre") else ()
        return cls(
            major=int(match.group("major")),
            minor=int(match.group("minor") or 0),
            patch=int(match.group("patch") or 0),
            pre=tuple(part for part in pre if part),
            raw=text.strip(),
        )

    def _pre_key(self) -> tuple[int, tuple[tuple[int, object], ...]]:
        if not self.pre:
            return (1, ())
        parts: list[tuple[int, object]] = []
        for part in self.pre:
            if part.isdigit():
                parts.append((0, int(part)))
            else:
                parts.append((1, part))
        return (0, tuple(parts))

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Version):
            return NotImplemented
        left = (self.major, self.minor, self.patch)
        right = (other.major, other.minor, other.patch)
        if left != right:
            return left < right
        return self._pre_key() < other._pre_key()

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Version):
            return NotImplemented
        return (
            self.major,
            self.minor,
            self.patch,
            self._pre_key(),
        ) == (
            other.major,
            other.minor,
            other.patch,
            other._pre_key(),
        )

    def __hash__(self) -> int:
        return hash((self.major, self.minor, self.patch, self.pre))

    def __str__(self) -> str:
        base = f"{self.major}.{self.minor}.{self.patch}"
        return f"{base}-{'.'.join(self.pre)}" if self.pre else base

    def bump(self, part: str) -> "Version":
        """Return a version with one component zeroed, for coarse matching."""
        if part == "major":
            return Version(self.major, 0, 0)
        if part == "minor":
            return Version(self.major, self.minor, 0)
        return Version(self.major, self.minor, self.patch)


def parse_version(text: str | None) -> Version | None:
    """Parse a version string, returning ``None`` for anything unusable."""
    if not text:
        return None
    return Version.parse(str(text))


def versions_close(a: Version, b: Version) -> bool:
    """True when two versions share major and minor and differ by patch only."""
    return (a.major, a.minor) == (b.major, b.minor)
