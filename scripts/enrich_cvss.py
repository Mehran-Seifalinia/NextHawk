"""Add CVSS scores to the advisory database from the GitHub Advisory API.

    python scripts/enrich_cvss.py
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import yaml

ROOT = Path(__file__).resolve().parents[1]
DB = ROOT / "nexthawk" / "data" / "cves.yaml"
API = "https://api.github.com/advisories"


def fetch_scores() -> dict[str, dict[str, float | None]]:
    """Map GHSA and CVE identifiers to their scores."""
    scores: dict[str, dict[str, float | None]] = {}
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "NextHawk"}
    for page in range(1, 4):
        response = httpx.get(
            API,
            params={"ecosystem": "npm", "affects": "next", "per_page": "100", "page": str(page)},
            headers=headers,
            timeout=60,
        )
        if response.status_code != 200:
            break
        batch = response.json()
        if not isinstance(batch, list) or not batch:
            break
        for record in batch:
            cvss = record.get("cvss") or {}
            score = cvss.get("score")
            vector = cvss.get("vector_string")
            if not isinstance(score, (int, float)):
                continue
            payload = {"score": float(score), "vector": vector}
            scores[record.get("ghsa_id", "")] = payload
            for identifier in record.get("identifiers", []):
                if identifier.get("type") == "CVE":
                    scores[identifier["value"]] = payload
        if len(batch) < 100:
            break
    return scores


def main() -> int:
    if not DB.exists():
        raise SystemExit(f"database not found: {DB}")
    scores = fetch_scores()
    payload = yaml.safe_load(DB.read_text(encoding="utf-8"))
    enriched = 0
    for advisory in payload.get("advisories", []):
        keys = [advisory.get("ghsa_id"), advisory.get("cve_id"), advisory.get("id")]
        for key in keys:
            if key and key in scores:
                advisory["cvss"] = scores[key]["score"]
                if scores[key]["vector"]:
                    advisory["cvss_vector"] = scores[key]["vector"]
                enriched += 1
                break
    payload.setdefault("meta", {})["cvss_enriched"] = enriched
    DB.write_text(
        yaml.safe_dump(payload, sort_keys=False, allow_unicode=True, width=110),
        encoding="utf-8",
    )
    print(json.dumps({"scores_available": len(scores), "advisories_enriched": enriched}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
