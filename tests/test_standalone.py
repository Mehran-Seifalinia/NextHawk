"""The single-file build must run on a stock interpreter with no packages.

These tests build ``nexthawk.py`` and execute it in a subprocess with an empty
``PYTHONPATH`` and no site packages, which is what a user who downloads one file
actually gets.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "scripts" / "build_standalone.py"
STANDALONE = ROOT / "nexthawk.py"


@pytest.fixture(scope="module")
def built() -> Path:
    result = subprocess.run(
        [sys.executable, str(BUILD)], capture_output=True, text=True, cwd=ROOT, check=False
    )
    assert result.returncode == 0, result.stderr
    assert STANDALONE.exists(), "the build did not create nexthawk.py"
    return STANDALONE


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-S", str(STANDALONE), *args],
        capture_output=True,
        text=True,
        cwd=ROOT,
        timeout=120,
        check=False,
    )


def test_no_third_party_imports_in_the_source() -> None:
    import ast

    stdlib = set(sys.stdlib_module_names)
    offenders: set[str] = set()
    for path in (ROOT / "nexthawk").rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                names = [node.module]
            else:
                continue
            for name in names:
                root = name.split(".")[0]
                if root not in stdlib and root != "nexthawk":
                    offenders.add(root)
    assert offenders == set(), f"third-party imports remain: {sorted(offenders)}"


def test_standalone_reports_its_version(built: Path) -> None:
    result = _run("--version")
    assert result.returncode == 0, result.stderr
    assert "NextHawk" in result.stdout


def test_standalone_shows_help(built: Path) -> None:
    result = _run("--help")
    assert result.returncode == 0, result.stderr
    assert "scan" in result.stdout
    assert "cves" in result.stdout


def test_standalone_reads_the_embedded_advisory_database(built: Path) -> None:
    result = _run("cves", "--version", "15.1.0")
    assert result.returncode == 0, result.stderr
    assert "advisory(ies) for version 15.1.0" in result.stdout
    assert "CVE-2025-29927" in result.stdout


def test_standalone_looks_up_one_advisory(built: Path) -> None:
    result = _run("cves", "--cve", "CVE-2025-29927")
    assert result.returncode == 0, result.stderr
    assert "CVE-2025-29927" in result.stdout


def test_standalone_dry_run_sends_nothing(built: Path) -> None:
    result = _run("scan", "https://example.com", "--dry-run")
    assert result.returncode == 0, result.stderr
    assert "no request will leave this host" in result.stdout
