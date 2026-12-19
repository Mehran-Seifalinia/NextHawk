"""Build the bundled advisory database from the verified research YAML.

The authoritative input is a YAML file with a ``CVES`` list, produced from the
GitHub Advisory API and cross-checked against CVE.org. Curated entries in
``nexthawk/data/curated.yaml`` are merged on top so that hand-written detection
probes survive a rebuild.

    python scripts/build_cve_db.py --source D:/path/nextjs-vulnerabilities.yaml
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "nexthawk" / "data"
OUTPUT = DATA / "cves.yaml"
CURATED = DATA / "curated.yaml"

_RANGE_CLAUSE = re.compile(r"\s*(?P<op>>=|<=|>|<|=)\s*(?P<version>[0-9][0-9A-Za-z.\-]*)")


def parse_affected(text: str) -> list[dict[str, str | None]]:
    """Convert ``">= 12.0.0, < 12.3.5 || >= 13.0.0, < 13.5.9"`` into ranges."""
    ranges: list[dict[str, str | None]] = []
    for clause in str(text or "").split("||"):
        introduced: str | None = None
        fixed: str | None = None
        for match in _RANGE_CLAUSE.finditer(clause):
            operator = match.group("op")
            version = match.group("version").strip()
            if operator in {">=", ">"}:
                introduced = version
            elif operator in {"<", "<="}:
                fixed = version if operator == "<" else _bump(version)
            elif operator == "=":
                introduced = version
                fixed = _bump(version)
        if introduced or fixed:
            ranges.append({"introduced": introduced or "0.0.0", "fixed": fixed})
    if not ranges:
        ranges = [{"introduced": "0.0.0", "fixed": None}]
    return ranges


def _bump(version: str) -> str | None:
    parts = version.split(".")
    if len(parts) == 3 and parts[2].isdigit():
        return f"{parts[0]}.{parts[1]}.{int(parts[2]) + 1}"
    return None


def _severity(value: str) -> str:
    lowered = (value or "medium").lower()
    return lowered if lowered in {"critical", "high", "medium", "low", "info"} else "medium"


def to_entry(item: dict) -> dict:
    entry_id = item.get("cve_id") or item.get("id")
    references = [ref for ref in (item.get("references") or []) if isinstance(ref, str)]
    description = (item.get("description") or "").strip()
    detection_idea = (item.get("detection_idea") or "").strip()
    return {
        "id": entry_id,
        "ghsa_id": item.get("ghsa_id"),
        "cve_id": item.get("cve_id"),
        "title": (item.get("name") or entry_id).strip(),
        "severity": _severity(item.get("severity")),
        "category": (item.get("category") or "other").strip(),
        "affected": parse_affected(item.get("affected_range") or ""),
        "description": description,
        "impact": (item.get("exploit_notes") or "").strip(),
        "remediation": _remediation(item.get("fixed_versions")),
        "detection_idea": detection_idea,
        "references": references[:4],
        "detection": {"type": "version_only"},
        "tags": ["github-advisory"],
    }


def _remediation(fixed: list | None) -> str:
    versions = [str(value) for value in (fixed or []) if value]
    if not versions:
        return "No patched release is listed; apply the mitigations in the advisory."
    return f"Upgrade to one of: {', '.join(versions)} (or later)."


def load_source(path: Path) -> list[dict]:
    payload = yaml.safe_load(path.read_text(encoding="utf-8"))
    entries = payload.get("CVES") if isinstance(payload, dict) else payload
    if not isinstance(entries, list):
        raise SystemExit(f"{path} does not contain a CVES list")
    return entries


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", default=str(Path("D:/AI/nextjs-vulnerabilities.yaml")))
    args = parser.parse_args()

    source = Path(args.source)
    if not source.exists():
        raise SystemExit(f"source file not found: {source}")

    entries: dict[str, dict] = {}
    for item in load_source(source):
        entry = to_entry(item)
        entries[entry["id"]] = entry

    if CURATED.exists():
        curated = yaml.safe_load(CURATED.read_text(encoding="utf-8")) or {}
        for item in curated.get("advisories", []):
            key = item.get("cve_id") or item["id"]
            existing = entries.get(key, {})
            merged = {**existing, **item}
            entries[key] = merged

    payload = {
        "meta": {
            "schema": 1,
            "updated": "2026-12-19",
            "source": "GitHub Advisory API (npm/next), cross-checked with CVE.org",
            "count": len(entries),
        },
        "advisories": sorted(entries.values(), key=lambda item: str(item["id"])),
    }
    OUTPUT.write_text(
        yaml.safe_dump(payload, sort_keys=False, allow_unicode=True, width=110),
        encoding="utf-8",
    )
    print(json.dumps({"advisories": len(entries), "output": str(OUTPUT)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
