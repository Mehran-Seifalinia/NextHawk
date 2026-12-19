"""Advisory database synchronisation from the NVD API.

Network access is optional and always explicit: ``nexthawk update-db --from-nvd``.
The function merges new CVE identifiers into the bundled JSON without touching
curated entries, so hand-written probes survive an update.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from nexthawk.cve import DB_PATH

NVD_ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DEFAULT_KEYWORD = "next.js"


def _load_existing(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"meta": {"schema": 1}, "advisories": []}
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload.setdefault("advisories", [])
    return payload


def _severity_from_nvd(metrics: dict[str, Any]) -> str:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        items = metrics.get(key) or []
        for item in items:
            data = item.get("cvssData") or {}
            severity = (data.get("baseSeverity") or item.get("baseSeverity") or "").lower()
            if severity:
                return severity
    return "medium"


def _cvss_from_nvd(metrics: dict[str, Any]) -> float | None:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for item in metrics.get(key) or []:
            score = (item.get("cvssData") or {}).get("baseScore")
            if isinstance(score, (int, float)):
                return float(score)
    return None


def _references(cve: dict[str, Any]) -> list[str]:
    urls: list[str] = []
    for ref in cve.get("references") or []:
        url = ref.get("url")
        if url:
            urls.append(url)
    return urls[:5]


def fetch_recent(keyword: str = DEFAULT_KEYWORD, days: int = 120) -> list[dict[str, Any]]:
    """Fetch CVE records that mention Next.js in the last ``days`` days."""
    end = datetime.now(UTC)
    start = end - timedelta(days=days)
    params = {
        "keywordSearch": keyword,
        "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "pubEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "resultsPerPage": "100",
    }
    headers = {"User-Agent": "NextHawk/0.2.1"}
    api_key = os.environ.get("NVD_API_KEY")
    if api_key:
        headers["apiKey"] = api_key
    try:
        query = urllib.parse.urlencode(params)
        request = urllib.request.Request(f"{NVD_ENDPOINT}?{query}", headers=headers)
        with urllib.request.urlopen(request, timeout=30.0) as response:  # noqa: S310
            payload = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"NVD request failed: {exc}") from exc
    time.sleep(0.2)
    return payload.get("vulnerabilities") or []


def merge(records: list[dict[str, Any]], existing: dict[str, Any]) -> tuple[dict[str, Any], int]:
    """Merge NVD records into the curated database, keeping curated entries."""
    known = {
        (item.get("cve_id") or "").upper()
        for item in existing.get("advisories", [])
        if item.get("cve_id")
    }
    added = 0
    for record in records:
        cve = record.get("cve") or {}
        cve_id = cve.get("id")
        if not cve_id or cve_id.upper() in known:
            continue
        descriptions = cve.get("descriptions") or []
        description = next(
            (item.get("value", "") for item in descriptions if item.get("lang") == "en"), ""
        )
        if "next.js" not in description.lower():
            continue
        existing["advisories"].append(
            {
                "id": cve_id,
                "cve_id": cve_id,
                "title": description.split(".")[0][:140] or cve_id,
                "severity": _severity_from_nvd(cve.get("metrics") or {}),
                "cvss": _cvss_from_nvd(cve.get("metrics") or {}),
                "category": "cve",
                "affected": [],
                "description": description,
                "impact": "See the NVD record.",
                "remediation": "Upgrade to a release outside the affected range.",
                "references": _references(cve),
                "detection": {"type": "version_only"},
                "tags": ["nvd", "unreviewed"],
            }
        )
        known.add(cve_id.upper())
        added += 1
    existing.setdefault("meta", {})["updated"] = datetime.now(UTC).strftime("%Y-%m-%d")
    return existing, added


def sync_from_nvd(output: Path | None = None, logger: Any = None) -> int:
    """Fetch, merge and write the database. Returns the number of new entries."""
    target = output or DB_PATH
    existing = _load_existing(target)
    records = fetch_recent()
    if logger:
        logger.info("NVD returned %d record(s)", len(records))
    merged, added = merge(records, existing)
    if target.suffix != ".json":
        target = target.with_suffix(".json")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(merged, indent=1, ensure_ascii=False),
        encoding="utf-8",
    )
    return added
