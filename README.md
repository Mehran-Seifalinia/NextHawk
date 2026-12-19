# NextHawk

**A focused security scanner for Next.js applications.**

NextHawk fingerprints a live Next.js deployment, enumerates framework-specific paths,
evaluates 91 bundled advisories with a three-state verdict, separates misconfigurations
from SSRF and CVE results, and writes a report a reviewer can reproduce.

![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Tests](https://img.shields.io/badge/tests-56%20passing-brightgreen)
![Advisories](https://img.shields.io/badge/advisories-91-red)

> **Authorised testing only.** Run NextHawk against systems you own or have written
> permission to test. The scanner is non-destructive by default and refuses to leave the
> authorised scope.

---

## Table of contents

- [Why a dedicated Next.js scanner](#why-a-dedicated-nextjs-scanner)
- [Install](#install)
- [Quick start](#quick-start)
- [What the output looks like](#what-the-output-looks-like)
- [Checks](#checks)
- [Fingerprinting](#fingerprinting)
- [CVE engine](#cve-engine)
- [Authenticated scans](#authenticated-scans)
- [Reports](#reports)
- [Safety model](#safety-model)
- [How the data was verified](#how-the-data-was-verified)
- [Development](#development)
- [Adding a check](#adding-a-check)
- [License](#license)

---

## Why a dedicated Next.js scanner

Generic scanners send a list of paths and stop. NextHawk understands how Next.js is built,
so it asks the questions that actually change a verdict:

| Area | What NextHawk does |
| --- | --- |
| **Fingerprinting** | `__NEXT_DATA__`, flight-payload `buildId`, `x-nextjs-cache`, `x-nextjs-prerender`, the `Vary` token set, `x-middleware-*`, RSC behaviour, App Router vs Pages Router, Turbopack detection, `polyfills-<hash>` version mapping |
| **Sensitive paths** | 38 entries: `/_next/data/<buildId>`, `/_next/webpack-hmr`, `/_next/image`, `build-manifest.json`, `app-build-manifest.json`, `.next/server/*`, `next.config.*`, `.env*`, `package.json`, `package-lock.json`, NextAuth endpoints |
| **CVEs** | 91 bundled advisories with semver ranges and 8 live, non-destructive probes; every verdict is `vulnerable`, `not_vulnerable` or `inconclusive` |
| **Misconfigurations** | Only framework-specific issues: `x-powered-by` disclosure, verbose stack traces, an exposed `next dev` server, public source maps, the session cookies that Next.js and NextAuth set, CORS on a real API route, and the CSP that Next.js documents in `headers()`. Generic proxy hardening is deliberately not reported. |
| **SSRF** | Image optimiser fetcher and reflected redirect parameters, reported in their own category instead of being mixed with CVEs |
| **Best practices** | Next.js production guidance: `poweredByHeader`, `productionBrowserSourceMaps`, HSTS, `Cache-Control`, nonce-based CSP, route-level authorization |
| **Reporting** | JSON, Markdown and SARIF with evidence, remediation, references and copy-paste POC commands — whether the target is vulnerable or not |
| **Distribution** | A single `nexthawk.py` with the database embedded, plus an optional installable package |
| **Noise control** | Two impossible paths are probed first, so a catch-all that answers every unknown path with the landing page cannot produce findings |

---

## Install

### One file, nothing to install

Download [`nexthawk.py`](https://raw.githubusercontent.com/Mehran-Seifalinia/NextHawk/main/nexthawk.py)
and run it with any Python 3.11+ interpreter. There is no virtualenv, no `pip install`, and
no data directory: the advisory database is embedded in the file.

```bash
nexthawk.py scan https://example.com
```

That is the whole quick start. On Windows `cmd`, and on Linux and macOS after
`chmod +x nexthawk.py`, the file runs directly because the shebang picks the interpreter.
On PowerShell, prefix the call with `.\` as PowerShell requires for any local script:

```powershell
.\nexthawk.py scan https://example.com
```

If the `.py` association is missing, call the interpreter instead. No installation is
involved:

```bash
python3 nexthawk.py scan https://example.com
```

The file is about 170 KB and uses only the Python standard library (`urllib`, `json`,
`zlib`). There is no virtualenv, no dependency to resolve, and no data directory to copy.

### As a package

Use this when you want the `nexthawk` command on `PATH`, or want to import the modules.

```bash
git clone https://github.com/Mehran-Seifalinia/NextHawk.git
cd NextHawk
python -m venv .venv
```

```powershell
# Windows
.venv\Scripts\activate
```

```bash
# Linux and macOS
source .venv/bin/activate
```

```bash
pip install -e .
```

Requires **Python 3.11 or newer** and no runtime dependency.

---

## Quick start

```bash
# Fingerprint and run every check
nexthawk scan https://example.com

# Only the CVE engine, with a known version
nexthawk scan https://example.com --version-override 15.1.0 --checks cve

# Write JSON, Markdown and SARIF
nexthawk scan https://example.com --format json,md,sarif --output reports/example

# Show the plan without sending a single request
nexthawk scan https://example.com --dry-run
```

---

## What the output looks like

### Noise control

Many Next.js deployments answer every unknown path with the application shell and HTTP 200.
Before testing a single path, NextHawk requests two paths that cannot exist and records the
answer. Any path whose response matches is treated as missing, so a catch-all cannot fake an
exposed `.next/BUILD_ID`, a development server or a GraphQL endpoint. The same rule rejects an
`nginx` `405` and an empty `204` as proof that a route exists.

### What is deliberately not reported

- `Referrer-Policy`, `Permissions-Policy`, `X-Frame-Options`, `Expect-CT` and HSTS are set by
  the reverse proxy or the CDN, not by Next.js, and the Next.js documentation does not
  recommend them. Reporting them would describe the infrastructure rather than the framework.
- A cookie that the WAF or the gateway set, such as `cookiesession1`, is not the
  application's responsibility.
- An undisclosed framework version is a note on the report, not a finding: hiding it is a
  hardening choice.

```text
[*] scanning https://example.com
[#####################-] 6/6 evaluating advisories and CVE probes   54 req    21.6s
[*] finished in 21.6s
```

```text
target      : https://example.com
next.js     : yes
version     : unknown (tentative)
router      : app
build id    : n/a
requests    : 54
+----------+-----------+-----------------------------------------------------------------+------------+
| severity | category  | what was found                                                  | confidence |
+----------+-----------+-----------------------------------------------------------------+------------+
| low      | ssrf           | Image optimiser is reachable and fetches server-side | firm       |
+----------+----------------+------------------------------------------------------+------------+
summary     : low=1
CVE         : not evaluated, the Next.js version is unknown
              why: no version string in the markup, no known chunk hash and no
              x-powered-by version. That is normal, not a weakness.
              use --version-override VERSION for a real CVE verdict.
```

The progress line is rewritten in place on a terminal and printed once per phase when the
output is redirected. `--quiet` removes it entirely.

Every finding answers four questions:

1. **What was observed** — the request and response pair, trimmed.
2. **Why it matters** — the concrete impact, not a generic paragraph.
3. **How to fix it** — the Next.js specific remediation.
4. **How to reproduce it** — a copy-paste command.

Findings are grouped by category, so a reviewer sees `cve`, `misconfig`, `ssrf`,
`sensitive_path`, `info_disclosure` and `best_practice` separately. The report is produced
whether or not the target is vulnerable: when clean, the JSON keeps the `not_vulnerable`
and `inconclusive` verdicts per advisory, so a negative result is reproducible rather than
an absence of data.

---

## Checks

| Check | Flag | What it inspects |
| --- | --- | --- |
| `paths` | `--checks paths` | 38 Next.js specific files and endpoints |
| `misconfig` | `--checks misconfig` | Headers, cookies, CORS, error verbosity, dev mode, source maps |
| `cve` | `--checks cve` | Advisory ranges plus live probes |
| `best-practice` | `--checks best-practice` | Production guidance from the Next.js documentation |
| `ssrf` | `--checks ssrf` | Image optimiser fetcher, reflected redirect parameters |

Select a subset with a comma-separated list:

```bash
nexthawk scan https://example.com --checks cve,misconfig
```

---

## Fingerprinting

NextHawk does not guess. It collects signals and reports how strong each one is:

| Signal | What it reveals | Reliability |
| --- | --- | --- |
| `__NEXT_DATA__` payload | Pages Router, `buildId`, page props | high |
| Flight payload `buildId` | App Router build identity | high |
| `x-powered-by: Next.js` | Framework only, **never** a version | high for presence |
| `x-nextjs-cache`, `x-nextjs-prerender` | Caching and prerender behaviour; the prerender header appears on 15+ | medium |
| `Vary` token set | `next-router-segment-prefetch` marks the 15+ generation | high for major |
| RSC behaviour (`RSC: 1`) | 16+ redirects to `?_rsc`; 13–15 answer with `text/x-component` | high for major |
| Turbopack chunks | `/_next/static/immutable/chunks/` and random chunk names | presence only |
| `polyfills-<hash>.js` | A version key that is stable across builds | medium |
| Error page strings | `Next.js <version>` when the app leaks it | high when present |

When the version cannot be read, NextHawk says so instead of guessing:

```text
info  cve  Next.js version could not be determined, CVE evaluation skipped
```

It does **not** list 91 advisories as "possibly applicable". That is noise, not a finding.
Re-run with `--version-override` after reading `next/package.json` or the lockfile.

---

## CVE engine

The bundled database lives in `nexthawk/data/cves.yaml`:

| | |
| --- | --- |
| Advisories | **91** |
| Severity spread | 7 critical, 32 high, 43 medium, 9 low |
| Categories | `dos` 24, `cache_poisoning` 16, `information_disclosure` 12, `other` 10, `auth_bypass` 8, `ssrf` 6, `xss` 6, `rce` 6, `path_traversal` 3 |
| Live probes | **8** |
| Manual detection ideas | **91** |

A verdict is `vulnerable` only when the evidence supports it:

- the version falls inside the affected range, **and**
- the live probe confirms the behaviour, or the advisory has no probe and the version is a
  firm match.

### Live probes

All eight are non-destructive: they compare two responses and never write data.

| Probe | Advisory | Technique |
| --- | --- | --- |
| `middleware_bypass` | CVE-2025-29927 | Request a protected route with and without `x-middleware-subrequest` |
| `host_header_ssrf` | CVE-2024-34351 | Detect Server Action identifiers without redirecting anywhere |
| `cache_header` | CVE-2024-46982 | Observe `x-nextjs-cache` to confirm ISR is active |
| `image_optimizer` | CVE-2024-47831 | Same-origin image request, never a foreign host |
| `error_page_xss` | CVE-2018-18282, CVE-2022-23646 | Send an HTML marker and check whether it is reflected escaped |
| `static_traversal` | CVE-2017-16877, CVE-2018-6184 | Traverse toward a file that must not be served |

### Manual verification

83 advisories have no safe automated probe. Each one still carries a `detection_idea`: the
concrete verification path from the advisory research, printed under the evidence so a
reviewer can confirm the result by hand.

### Semver handling

Several advisories publish canary-bound ranges such as `>=15.0.1-canary.0` with no upper
bound. Taken literally those ranges match every later stable release. NextHawk treats an
unbounded prerelease range as applying to prereleases of that major only — this is what
keeps a patched `16.5.3` at zero findings. `tests/test_advisories.py` pins the behaviour.

### Querying and updating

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
the tag `unreviewed` so a human can add a real probe.

---

## Authenticated scans

NextHawk replays a session so authenticated routes are scanned instead of skipped.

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

Credentials are never written to the report; only the number of cookies and the header names
are recorded.

---

## Reports

| Format | File | Use |
| --- | --- | --- |
| JSON | `.json` | Machine reading, full per-advisory verdicts including negative results |
| Markdown | `.md` | Human review, pull request comment, issue |
| SARIF | `.sarif` | GitHub code scanning (`upload-sarif`) |

```bash
nexthawk scan https://example.com --format json,md,sarif --output reports/example
```

Exit codes: `0` clean, `1` findings at or above `--fail-on` (default `high`), `2` error.
This makes NextHawk usable as a pipeline gate:

```bash
nexthawk scan https://staging.example.com --fail-on medium --format sarif --output reports/scan
```

---

## Safety model

- **Scope enforcement** — requests outside the target host (or `--scope` patterns) raise an
  error before a packet is sent.
- **Private targets** — loopback and private addresses require `--allow-private`.
- **Intrusive probes** — state-changing checks require `--allow-intrusive`.
- **Rate limiting** — `--rate` caps requests per second (default 5).
- **Dry run** — `--dry-run` prints the plan without sending anything.

NextHawk never:

- brute forces credentials, uploads payloads, deletes data or runs an exploit chain;
- points the image optimiser or any redirect at a third-party host;
- writes cookies or tokens into the report;
- scans a host outside `--scope`, even if a response links to one.

---

## How the data was verified

The advisory database was built from the GitHub Advisory API
(`ecosystem=npm`, `affects=next`), cross-checked against CVE.org. Ranges, fixed versions,
severities and reference URLs were copied programmatically — nothing was retyped by hand.

Two entries were deliberately excluded:

| Identifier | Reason |
| --- | --- |
| `CVE-2021-37866` | The CVE.org record assigns it to Mattermost Boards, not Next.js |
| `CVE-2023-46729` | It is a `@sentry/nextjs` tunnel-endpoint SSRF, not a `next` package issue |

Two corrections were applied after review:

- `CVE-2025-29927` starts at `12.0.0`, not `11.1.4`.
- `CVE-2022-23646` is classified as `xss`, matching the advisory text.

Four critical RCE advisories have no CVE at all and are keyed by GHSA identifier instead of
an invented one. Full details: [docs/VERIFICATION.md](docs/VERIFICATION.md).

---

## Development

```bash
pip install -e ".[dev]"
python -m ruff check nexthawk tests examples scripts
python -m pytest tests -q
python examples/demo.py --vulnerable --intrusive --maps --env
```

`examples/fake_next_site.py` is a local fake Next.js deployment used by the test suite; it
never touches the network. The demo scans it and writes `reports/demo.{json,md}`.

### Rebuilding the advisory database

```bash
python scripts/build_cve_db.py --source path/to/verified-nextjs-advisories.yaml
python scripts/enrich_cvss.py
python scripts/build_standalone.py
python -m pytest tests/test_advisories.py -q
```

### Single-file build

```bash
python scripts/build_standalone.py
```

Writes `nexthawk.py` at the repository root: the package modules concatenated in dependency
order, with `cves.json`, `paths.json` and `polyfills_hashes.json` embedded zlib-compressed.
`tests/test_standalone.py` rebuilds the file and runs it with `python -S`, so a stray
third-party import fails the build instead of the user's first run.

---

## Adding a check

1. Add the entry to `nexthawk/data/paths.yaml` (path checks) or `nexthawk/data/cves.yaml`
   (CVEs).
2. If the advisory needs a live probe, implement it in `nexthawk/checks/cve_checks.py` and
   register it in `PROBES`.
3. Add a pytest case against `examples/fake_next_site.py` so the behaviour stays verifiable.

`tests/test_advisories.py` asserts that every detection type used in the database has a
registered probe, and that every advisory carries a manual detection idea.

---

## Known limitations

- An App Router deployment served by Turbopack does not expose its version. NextHawk records
  a note instead of a finding; use `--version-override` for a real CVE verdict.
- 83 of 91 advisories are version-only; their `detection_idea` is manual.
- The `polyfills-<hash>` version table currently holds three entries.

---

## License

MIT. See [LICENSE](LICENSE).
