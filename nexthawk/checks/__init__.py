"""Check registry."""

from __future__ import annotations

from nexthawk.checks.best_practices import BestPracticeScanner
from nexthawk.checks.cve_checks import CveScanner
from nexthawk.checks.misconfig import MisconfigScanner
from nexthawk.checks.paths import PathScanner
from nexthawk.checks.ssrf import SsrfScanner

__all__ = [
    "BestPracticeScanner",
    "CveScanner",
    "MisconfigScanner",
    "PathScanner",
    "SsrfScanner",
]
