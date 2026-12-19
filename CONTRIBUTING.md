# Contributing to NextHawk

Thanks for taking the time to contribute.

## Ground rules

- Every file in this repository is written in English: code, comments, docstrings, commit
  messages, issues and pull requests.
- Test only systems you own or have written permission to test. A pull request that adds a
  probe capable of changing state will be rejected unless it is gated behind
  `--allow-intrusive`.
- Never commit credentials, tokens, cookies or captured responses containing them.

## Development setup

```bash
git clone https://github.com/Mehran-Seifalinia/NextHawk.git
cd NextHawk
python -m venv .venv
```

```powershell
.venv\Scripts\activate
```

```bash
pip install -e ".[dev]"
python -m pytest tests -q
```

## What to change where

| Goal | File |
| --- | --- |
| Add a sensitive path | `nexthawk/data/paths.yaml` |
| Correct an advisory or add a probe reference | `nexthawk/data/curated.yaml`, then rebuild |
| Implement a live probe | `nexthawk/checks/cve_checks.py`, register in `PROBES` |
| Add a misconfiguration rule | `nexthawk/checks/misconfig.py` |
| Add a best-practice rule | `nexthawk/checks/best_practices.py` |
| Change report output | `nexthawk/report.py` |

## Requirements for a pull request

1. `python -m pytest tests -q` passes.
2. New behaviour has a test. Probes are tested against `examples/fake_next_site.py` in both
   the vulnerable and the safe configuration, so false positives stay visible.
3. The advisory database still passes `tests/test_advisories.py`, which checks that every
   detection type has a registered probe and every advisory carries a detection idea.
4. `python -m nexthawk.cli --help` and `python -m nexthawk.cli scan https://example.com --dry-run`
   still work.

## Adding an advisory

Advisories must come from a verifiable source: the GitHub Advisory API, CVE.org or an
official Next.js security release. Do not invent a CVE identifier, a version range or a
reference URL. If an advisory has no CVE, key it by its GHSA identifier.

Add it to `nexthawk/data/curated.yaml` so it survives a database rebuild:

```yaml
  - id: CVE-2025-XXXXX
    cve_id: CVE-2025-XXXXX
    title: Short factual title
    severity: high
    category: auth_bypass
    affected:
      - { introduced: "15.0.0", fixed: "15.2.3" }
    description: What the bug is and how it is reached.
    remediation: The version that fixes it, plus a mitigation if one exists.
    references:
      - https://github.com/advisories/GHSA-xxxx
    detection:
      type: version_only
    tags: [area, github-advisory]
```

Then run:

```bash
python scripts/build_cve_db.py --source path/to/verified-nextjs-advisories.yaml
python scripts/enrich_cvss.py
python -m pytest tests/test_advisories.py -q
```

## Commit messages

Use an imperative subject that says what changed, and a body when the reason is not obvious.

```text
Add a probe for the image optimiser traversal

The version range alone could not distinguish a patched build, so the probe
requests a same-origin image and checks the response type instead.
```

## Reporting a problem

Open an issue with the target framework version, the command you ran, the observed output
and the expected output. Redact cookies, tokens and internal hostnames.
