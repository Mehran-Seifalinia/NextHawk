# NextHawk

A focused security scanner for **Next.js** applications. NextHawk fingerprints a live
deployment, enumerates framework-specific paths, evaluates advisories (CVEs) with a
three-state verdict, separates misconfigurations from SSRF and CVE results, and writes a
report that can be handed to a reviewer as a proof of concept.

> Use NextHawk only against systems you own or have written permission to test.

## Why a dedicated Next.js scanner

Generic scanners send a list of paths and stop. NextHawk understands how Next.js is built:

| Area | What NextHawk does |
| --- | --- |
| Fingerprinting | `__NEXT_DATA__`, flight-payload `buildId`, `x-nextjs-cache`, `x-nextjs-prerender`, `Vary` token set, `x-middleware-*`, RSC behaviour, App Router vs Pages Router, Turbopack detection, `polyfills-<hash>` version mapping |
| Sensitive paths | `/_next/data/<buildId>`, `/_next/webpack-hmr`, `/_next/image`, `build-manifest.json`, `app-build-manifest.json`, `.next/`, `next.config.*`, `.env*`, NextAuth endpoints |
| CVEs | Bundled advisory database with semver ranges and live, non-destructive probes; verdicts are `vulnerable`, `not_vulnerable` or `inconclusive` |
| Misconfigurations | Security headers, cookie flags, CORS, verbose stack traces, exposed dev server, public source maps |
| SSRF | Image optimiser reachability and Host-header based Server Action SSRF, reported in their own category |
| Best practices | Next.js production guidance: `poweredByHeader`, `productionBrowserSourceMaps`, HSTS, `Cache-Control`, nonce-based CSP, route-level authorization |
| Reporting | JSON, Markdown and SARIF with evidence, remediation, references and copy-paste POC commands, whether the target is vulnerable or not |
| Terminal | Coloured summary table via `rich`, with a plain fallback for CI and `--no-color` |

## Install

```bash
git clone https://github.com/Mehran-Seifalinia/NextHawk.git
cd NextHawk
python -m venv .venv
.venv\Scripts\activate          # Windows
# source .venv/bin/activate     # Linux and macOS
pip install -e .
```

Requirements: Python 3.11 or newer.

## Quick start

```bash
nexthawk scan https://example.com
nexthawk scan https://example.com --version-override 15.1.0
nexthawk scan https://example.com --checks cve,misconfig --output reports/example
nexthawk scan https://example.com --dry-run
```

Every scan writes `reports/nexthawk.json` and `reports/nexthawk.md` by default and prints a
summary:

```text
target      : https://example.com
next.js     : yes
version     : 15.1.0 (firm)
router      : pages
build id    : nExTh4wKt3stBui1d
requests    : 41
findings    : critical=2, medium=3, low=11, info=5
cve verdict : 1 vulnerable, 1 reported
report      : reports/nexthawk.json
report      : reports/nexthawk.md
```

Add `--format json,md,sarif` to also produce a SARIF 2.1.0 log that GitHub code scanning
accepts. Use `--no-color` for a plain-text summary in CI logs.

Every finding answers four questions: what was observed, why it matters, how to fix it, and
how to reproduce it. Findings are grouped by category, so a reviewer sees `cve`, `misconfig`,
`ssrf`, `sensitive_path`, `info_disclosure` and `best_practice` separately instead of one
undifferentiated list. The report is written whether or not the target is vulnerable:

- when vulnerable, the evidence pair and a copy-paste `curl` reproduction are included;
- when not vulnerable, the JSON report keeps the `not_vulnerable` and `inconclusive`
  verdicts per advisory, so a clean result is reproducible rather than an absence of data.

## Authenticated scans

NextHawk replays a session so that authenticated routes are scanned instead of skipped.

```bash
# Bearer token
nexthawk scan https://app.example.com --token "$TOKEN"

# Raw cookie value
nexthawk scan https://app.example.com --cookie "next-auth.session-token=..."

# Netscape cookies.txt exported from a browser
nexthawk scan https://app.example.com --cookie-file cookies.txt

# HTTP basic auth
nexthawk scan https://app.example.com --basic "user:password"

# Custom header, repeatable
nexthawk scan https://app.example.com -H "x-api-key: secret" -H "x-tenant: acme"
```

Credentials are never written to the report; only the number of cookies and the header
names are recorded.

## CVE engine

The bundled database lives in `nexthawk/data/cves.yaml`. Each advisory declares a semver
range and, optionally, a detection probe:

```yaml
- id: CVE-2025-29927
  severity: critical
  affected:
    - { introduced: "12.0.0", fixed: "12.3.5" }
    - { introduced: "13.0.0", fixed: "13.5.9" }
    - { introduced: "14.0.0", fixed: "14.2.25" }
    - { introduced: "15.0.0", fixed: "15.2.3" }
  detection:
    type: middleware_bypass
    marker_header: x-middleware-subrequest
```

The database ships with 91 advisories covering the `next` package from 2017 to the current
2026 releases. Every range was copied from the GitHub Advisory API and cross-checked
against CVE.org; `nexthawk/data/curated.yaml` adds hand-written detection probes on top.
`scripts/build_cve_db.py` regenerates `cves.yaml` from the verified research file, and
`tests/test_advisories.py` fails the build if an advisory is malformed or if a known
patched version becomes flagged again.

A verdict is `vulnerable` only when the evidence supports it:

- the version falls inside the affected range, **and**
- the live probe confirms the behaviour, or the advisory has no probe and the version is a
  firm match.

Eight advisories ship with a live, non-destructive probe: the middleware bypass
(`CVE-2025-29927`), Host-header SSRF (`CVE-2024-34351`), cache header observation
(`CVE-2024-46982`), image-optimiser reachability (`CVE-2024-47831`), reflected error-page
XSS (`CVE-2018-18282`, `CVE-2022-23646`) and static-namespace traversal (`CVE-2017-16877`,
`CVE-2018-6184`). Each probe compares two responses and never writes data.

Advisories without a safe probe still carry a `detection_idea`: the concrete manual
verification path from the advisory research, which the report prints under the evidence so
a reviewer can confirm the result by hand.

If the version cannot be determined, every advisory is reported as `inconclusive` instead
of guessing. If a confirming probe would change state, it is skipped unless
`--allow-intrusive` is passed, and the finding explains that the range matched but the
probe was withheld.

Version ranges need real semver precedence: several advisories list canary-bound ranges
such as `>=15.0.1-canary.0` with no upper bound. Taken literally those ranges match every
later stable release, so NextHawk treats an unbounded prerelease range as applying to
prereleases of that major only. This is what keeps a patched `16.5.3` at zero findings.

```bash
# What affects this version?
nexthawk cves --version 14.2.20

# Details for one advisory
nexthawk cves --cve CVE-2025-29927

# Refresh from NVD (explicit network access, optional NVD_API_KEY)
nexthawk update-db --from-nvd --dry-run
nexthawk update-db --from-nvd
```

Curated entries are never overwritten by a sync: records fetched from NVD are appended with
the tag `unreviewed` so that a human can add a real probe.

## Checks

| Check | Flag | What it inspects |
| --- | --- | --- |
| `paths` | `--checks paths` | 38 Next.js specific files and endpoints |
| `misconfig` | `--checks misconfig` | Headers, cookies, CORS, error verbosity, dev mode, source maps |
| `cve` | `--checks cve` | Advisory ranges plus live probes |
| `best-practice` | `--checks best-practice` | Production guidance from the Next.js documentation |
| `ssrf` | `--checks ssrf` | Image optimiser fetcher, reflected redirect parameters |

## Safety model

- **Scope enforcement**: requests outside the target host (or the patterns given with
  `--scope`) raise an error before a packet is sent.
- **Private targets**: loopback and private addresses require `--allow-private`.
- **Intrusive probes**: state-changing checks require `--allow-intrusive`.
- **Rate limiting**: `--rate` caps requests per second (default 5).
- **Dry run**: `--dry-run` prints the plan without sending anything.
- **Exit codes**: `0` clean, `1` findings at or above `--fail-on` (default `high`), `2` error.

What NextHawk never does:

- It does not brute force credentials, upload payloads, delete data or run an exploit chain.
- It does not point the image optimiser or any redirect at a third-party host.
- It does not write cookies or tokens into the report; only header names and cookie counts.
- It does not scan a host outside `--scope`, even if a response links to one.

## Development

```bash
pip install -e ".[dev]"
python -m pytest tests -q
python examples/demo.py --vulnerable --intrusive --maps --env
```

`examples/fake_next_site.py` is a local fake Next.js deployment used by the test suite; it
never touches the network. The demo above scans it and writes `reports/demo.{json,md}`.

### Rebuilding the advisory database

```bash
python scripts/build_cve_db.py --source path/to/verified-nextjs-advisories.yaml
python scripts/enrich_cvss.py
python -m pytest tests/test_advisories.py -q
```

`build_cve_db.py` regenerates `nexthawk/data/cves.yaml` from the verified research file and
merges `nexthawk/data/curated.yaml` on top. `enrich_cvss.py` fills in CVSS scores from the
GitHub Advisory API. The advisory tests fail if a range is malformed or if a patched release
becomes flagged again, so a bad rebuild cannot ship silently. See
[docs/VERIFICATION.md](docs/VERIFICATION.md) for how the data was checked.

## Adding a check

1. Add the entry to `nexthawk/data/paths.yaml` (path checks) or to `nexthawk/data/cves.yaml`
   (CVEs).
2. If the advisory needs a live probe, implement it in `nexthawk/checks/cve_checks.py` and
   register it in `PROBES`.
3. Add a pytest case against `examples/fake_next_site.py` so the behaviour stays verifiable.

`tests/test_advisories.py` also asserts that every detection type used in the database has a
registered probe, and that every advisory carries a manual detection idea.

## License

MIT. See [LICENSE](LICENSE).
