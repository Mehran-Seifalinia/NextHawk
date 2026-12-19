"""CVE engine: advisory loading, version-range matching and three-state verdicts."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from nexthawk.models import Confidence, Severity, Verdict
from nexthawk.version import Version, parse_version

DATA_DIR = Path(__file__).parent / "data"
DB_PATH = DATA_DIR / "cves.json"

# The single-file build assigns a mapping here so that the loaders read the
# embedded documents instead of a data directory that does not exist.
_EMBEDDED_DATA: dict[str, Any] | None = None


class AdvisoryError(ValueError):
    """Raised when an advisory entry is malformed."""


@dataclass(frozen=True)
class VersionRange:
    """A half-open semver range ``>= introduced < fixed``."""

    introduced: str | None = None
    fixed: str | None = None
    pre_only: bool = False

    def contains(self, version: Version) -> bool:
        if self.pre_only and not version.pre:
            return False
        if self.introduced:
            lower = parse_version(self.introduced)
            if lower and version < lower:
                return False
        if self.fixed:
            upper = parse_version(self.fixed)
            if upper and version >= upper:
                return False
        return True

    def to_dict(self) -> dict[str, str | None]:
        return {"introduced": self.introduced, "fixed": self.fixed}


@dataclass
class Advisory:
    """One vulnerability entry from the bundled database."""

    id: str
    title: str
    severity: Severity
    ranges: list[VersionRange]
    description: str = ""
    impact: str = ""
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    cve_id: str | None = None
    cvss: float | None = None
    cvss_vector: str | None = None
    category: str = "cve"
    detection: dict[str, Any] = field(default_factory=dict)
    detection_idea: str = ""
    tags: list[str] = field(default_factory=list)

    @property
    def version_only(self) -> bool:
        return not self.detection

    def affects(self, version: Version) -> bool:
        return bool(self.ranges) and any(item.contains(version) for item in self.ranges)

    def touches_major(self, version: Version) -> bool:
        """True when the advisory could affect *some* release of this major.minor."""
        for item in self.ranges:
            lower = parse_version(item.introduced) if item.introduced else None
            upper = parse_version(item.fixed) if item.fixed else None
            if lower and (lower.major, lower.minor) > (version.major, version.minor):
                continue
            if upper and (upper.major, upper.minor) < (version.major, version.minor):
                continue
            if lower and upper and (lower.major != upper.major):
                # A range that spans majors covers this one entirely.
                return True
            return True
        return False

    def fixed_hint(self, version: Version) -> str | None:
        """Return the first fix that applies to the installed version."""
        fixes = [r.fixed for r in self.ranges if r.fixed and r.contains(version)]
        if not fixes:
            return None
        parsed = [parse_version(item) for item in fixes]
        usable = [item for item in parsed if item]
        return str(min(usable)) if usable else fixes[0]

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Advisory:
        required = {"id", "title", "severity", "affected"}
        missing = required - raw.keys()
        if missing:
            raise AdvisoryError(f"advisory {raw.get('id')!r} missing fields: {sorted(missing)}")
        raw_affected = raw["affected"]
        # An entry synced from NVD without a concrete range must not match every
        # version; an empty range list means "known, but not evaluable offline".
        if raw_affected in ([], None, "") or (
            isinstance(raw_affected, list)
            and raw_affected
            and all(item.get("introduced") is None and item.get("fixed") is None
                    for item in raw_affected if isinstance(item, dict))
        ):
            ranges = []
        else:
            ranges = parse_ranges(raw_affected)
        return cls(
            id=str(raw["id"]),
            title=str(raw["title"]),
            severity=Severity(str(raw["severity"]).lower()),
            ranges=ranges,
            description=str(raw.get("description", "")),
            impact=str(raw.get("impact", "")),
            remediation=str(raw.get("remediation", "")),
            references=[str(item) for item in raw.get("references", [])],
            cve_id=raw.get("cve_id"),
            cvss=float(raw["cvss"]) if raw.get("cvss") is not None else None,
            cvss_vector=raw.get("cvss_vector"),
            category=str(raw.get("category", "cve")),
            detection=dict(raw.get("detection") or {}),
            detection_idea=str(raw.get("detection_idea", "")),
            tags=[str(item) for item in raw.get("tags", [])],
        )


def parse_ranges(spec: str | list[dict[str, Any]]) -> list[VersionRange]:
    """Parse either a semver range string or a list of explicit range dicts."""
    if isinstance(spec, list):
        ranges = [
            VersionRange(introduced=item.get("introduced"), fixed=item.get("fixed"))
            for item in spec
        ]
        return _collapse_open_canary_ranges(ranges)
    ranges: list[VersionRange] = []
    for clause in str(spec).split("||"):
        token = clause.strip()
        if not token:
            continue
        introduced: str | None = None
        fixed: str | None = None
        for part in token.split():
            if part.startswith(">="):
                introduced = part[2:].strip()
            elif part.startswith("<"):
                fixed = part[1:].strip()
            elif part.startswith("=="):
                introduced = part[2:].strip()
                fixed = None
            else:
                raise AdvisoryError(f"unsupported range token {part!r} in {token!r}")
        ranges.append(VersionRange(introduced=introduced, fixed=fixed))
    if not ranges:
        raise AdvisoryError(f"empty version range: {spec!r}")
    return _collapse_open_canary_ranges(ranges)


def _collapse_open_canary_ranges(ranges: list[VersionRange]) -> list[VersionRange]:
    """Turn a set of canary ranges into stable-release ranges.

    A GitHub advisory lists canary releases one by one, for example
    ``>=15.0.1-canary.0`` with no upper bound because canaries keep shipping.
    Taken literally, such an open range also matches every later stable release
    and produces false positives. Only the highest bounded canary range is kept,
    and an unbounded canary range is capped at the next stable major.
    """
    bounded: list[VersionRange] = []
    open_canary: list[VersionRange] = []
    for item in ranges:
        introduced = parse_version(item.introduced)
        if item.fixed is None and introduced is not None and introduced.pre:
            open_canary.append(item)
            continue
        bounded.append(item)
    if not open_canary:
        return bounded

    # Keep only the first unbounded canary; the rest are redundant aliases.
    # The resulting range applies to pre-releases only, because GitHub omits the
    # upper bound exactly when the fix lives on a canary line that keeps moving.
    first = open_canary[0]
    introduced = parse_version(first.introduced)
    assert introduced is not None
    ceil = Version(introduced.major + 1, 0, 0)
    bounded.append(
        VersionRange(introduced=first.introduced, fixed=str(ceil), pre_only=True)
    )
    return bounded


class AdvisoryDatabase:
    """In-memory advisory set with lookup helpers."""

    def __init__(self, advisories: list[Advisory], metadata: dict[str, Any] | None = None):
        self.advisories = advisories
        self.metadata = metadata or {}
        self._by_id = {item.id.lower(): item for item in advisories}

    def __len__(self) -> int:
        return len(self.advisories)

    def get(self, advisory_id: str) -> Advisory | None:
        return self._by_id.get(advisory_id.lower())

    def matching(self, version: Version | None) -> list[Advisory]:
        if version is None:
            return []
        return [item for item in self.advisories if item.affects(version)]

    def plausible(self, version: Version | None) -> list[Advisory]:
        """Advisories that could apply to a major line, ignoring patch level.

        Used when the exact version is unknown: only advisories whose affected
        range overlaps the detected major.minor are considered plausible.
        """
        if version is None:
            return []
        return [item for item in self.advisories if item.touches_major(version)]

    def by_cve(self, cve_id: str) -> Advisory | None:
        wanted = cve_id.lower()
        for item in self.advisories:
            if (item.cve_id or "").lower() == wanted or item.id.lower() == wanted:
                return item
        return None

    @classmethod
    def load(cls, path: Path | None = None) -> AdvisoryDatabase:
        if path is None and _EMBEDDED_DATA is not None:
            return cls.from_payload(_EMBEDDED_DATA.get("cves") or {})
        resolved = path or DB_PATH
        if resolved.suffix != ".json":
            resolved = resolved.with_suffix(".json")
        payload = json.loads(resolved.read_text(encoding="utf-8"))
        return cls.from_payload(payload)

    @classmethod
    def from_payload(cls, payload: dict[str, Any]) -> AdvisoryDatabase:
        """Build a database from an already parsed document."""
        if not isinstance(payload, dict):
            raise AdvisoryError("advisory database must contain a mapping")
        entries = payload.get("advisories") or []
        advisories = [Advisory.from_dict(item) for item in entries]
        return cls(advisories, payload.get("meta") or {})


def webpack_hash_index() -> dict[str, str]:
    """Load the webpack-chunk-hash to Next.js-version index."""
    index_path = DB_PATH.parent / "webpack_hashes.json"
    if not index_path.exists():
        return {}
    try:
        payload = json.loads(index_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}
    if not isinstance(payload, dict):
        return {}
    return {str(k): str(v) for k, v in payload.items()}


@dataclass
class CveResult:
    """Outcome of evaluating one advisory against a target."""

    advisory: Advisory
    verdict: Verdict
    confidence: Confidence
    reason: str = ""
    evidence: list[dict[str, str]] = field(default_factory=list)

    @property
    def vulnerable(self) -> bool:
        return self.verdict is Verdict.VULNERABLE


Probe = Callable[[Any], "ProbeOutcome"]


@dataclass
class ProbeOutcome:
    """Return value of a live detection probe."""

    verdict: Verdict
    confidence: Confidence = Confidence.FIRM
    reason: str = ""
    evidence: list[dict[str, str]] = field(default_factory=list)
