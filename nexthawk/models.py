"""Finding models shared by every check.

Each check returns zero or more :class:`Finding` objects. A finding always knows
its category, severity and confidence so that reports can separate
misconfigurations from CVEs and from server-side request forgery.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Category(str, Enum):
    """Top-level grouping used in every report."""

    CVE = "cve"
    MISCONFIG = "misconfig"
    SSRF = "ssrf"
    SENSITIVE_PATH = "sensitive_path"
    INFO_DISCLOSURE = "info_disclosure"
    BEST_PRACTICE = "best_practice"


class Severity(str, Enum):
    """Ordered severity with a numeric rank for sorting and gating."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]


_SEVERITY_RANK = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}


class Confidence(str, Enum):
    """How strongly the evidence supports the finding."""

    CONFIRMED = "confirmed"
    FIRM = "firm"
    TENTATIVE = "tentative"


class Verdict(str, Enum):
    """Three-state verdict for CVE checks."""

    VULNERABLE = "vulnerable"
    NOT_VULNERABLE = "not_vulnerable"
    INCONCLUSIVE = "inconclusive"


@dataclass
class Evidence:
    """One request/response pair that supports a finding."""

    request: str = ""
    response: str = ""
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    """A single reportable result."""

    id: str
    title: str
    category: Category
    severity: Severity
    confidence: Confidence = Confidence.TENTATIVE
    description: str = ""
    impact: str = ""
    remediation: str = ""
    evidence: list[Evidence] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    cve_id: str | None = None
    cvss: float | None = None
    cvss_vector: str | None = None
    verdict: Verdict | None = None
    affected_component: str = ""
    detected_version: str | None = None
    false_positive_notes: str = ""
    poc: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["category"] = self.category.value
        data["severity"] = self.severity.value
        data["confidence"] = self.confidence.value
        data["verdict"] = self.verdict.value if self.verdict else None
        data["evidence"] = [item.to_dict() for item in self.evidence]
        return data

    def sort_key(self) -> tuple[int, int, str]:
        return (-self.severity.rank, 0 if self.category is Category.CVE else 1, self.id)


@dataclass
class Fingerprint:
    """Everything the scanner learned about the target framework."""

    url: str
    is_nextjs: bool = False
    version: str | None = None
    version_confidence: Confidence = Confidence.TENTATIVE
    router: str | None = None  # "pages", "app" or None
    build_id: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    signals: dict[str, str] = field(default_factory=dict)
    source_maps: list[str] = field(default_factory=list)
    next_data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["version_confidence"] = self.version_confidence.value
        return data
