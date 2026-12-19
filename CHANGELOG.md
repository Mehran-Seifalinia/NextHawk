# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.1] - 2026-12-19

### Fixed

- A target that answers every unknown path with the application page no longer produces a
  finding for every path in the list. Two impossible paths are probed first, and a path whose
  response matches that catch-all document is treated as missing. This removed
  `path:/.next/BUILD_ID` and `path:/next-env.d.ts` on a real target that returned its landing
  page with HTTP 200 for both.
- An empty `OPTIONS` answer is no longer reported as an existing endpoint. A server that
  replies `204` to `OPTIONS` for any path used to produce `path:/api/graphql` on a site with
  no GraphQL route.
- An HTML document is rejected when a build artifact was expected, so a catch-all cannot
  impersonate `.next/BUILD_ID`, `.env`, `next-env.d.ts` or a source map.
- ANSI colour is disabled when a Windows console cannot enable virtual terminal processing,
  which removes the literal `<-[[1;31m` sequences from `cmd` output.

### Added

- A live progress line, `Progress` in `nexthawk/progress.py`, showing the phase, a bar, the
  request count and the elapsed time. On a non-interactive stream it prints one line per
  phase, so CI logs stay readable. `--quiet` turns it off.
- A `what was found` column in the summary table with the observed status and the kind of
  document returned, and an explicit CVE verdict that states why the engine did or did not
  evaluate the target.
- `tests/test_false_positives.py`, five regression tests for the catch-all and empty
  `OPTIONS` cases.

### Changed

- The tool now has a single-file distribution, `nexthawk.py`, that runs with
  `nexthawk.py scan URL` on a stock Python 3.11+ interpreter. The advisory database and the
  path list are embedded zlib-compressed, so there is no virtualenv, no `pip install` and no
  data directory.
- `httpx`, `pyyaml` and `rich` were removed. HTTP goes through `urllib.request`, the data is
  JSON read with `json`, and the terminal table uses plain ANSI escapes.
- The data files moved from YAML to JSON so the standard library can read them.
- `nexthawk.py` is tracked with the executable bit and a `LF` line ending so the shebang
  works on Linux and macOS.

### Added

- `scripts/build_standalone.py` and `tests/test_standalone.py`, which rebuild the file and
  run it with `python -S` so a stray third-party import fails the build.
## [0.1.0] - 2026-12-19

### Added

- `nexthawk scan` command with five check modules: `paths`, `misconfig`, `cve`,
  `best-practice` and `ssrf`.
- Fingerprinting of a live Next.js deployment: `__NEXT_DATA__`, flight-payload `buildId`,
  `x-nextjs-cache`, `x-nextjs-prerender`, the `Vary` token set, RSC behaviour, Turbopack
  detection, `polyfills-<hash>` version mapping, App Router vs Pages Router.
- 91 bundled advisories covering the `next` package from 2017 to the current 2026 releases,
  built from the GitHub Advisory API and cross-checked against CVE.org.
- Eight non-destructive live probes: middleware bypass, Host-header SSRF, cache header
  observation, image optimiser reachability, reflected error-page XSS and static namespace
  traversal.
- A manual `detection_idea` for every advisory, printed in the report for the 83 entries that
  have no safe automated probe.
- Three-state CVE verdicts: `vulnerable`, `not_vulnerable`, `inconclusive`.
- Semver handling that treats an unbounded prerelease range as applying to prereleases only,
  so patched stable releases are not flagged.
- 38 Next.js specific paths, with router-aware entries for `/_next/data/`, `main-app.js` and
  `main.js`.
- Misconfiguration checks: security headers, cookie flags, CORS, verbose stack traces,
  exposed development server and public source maps.
- Best-practice rules for `poweredByHeader`, `productionBrowserSourceMaps`, HSTS,
  `Cache-Control`, nonce-based CSP and route-level authorization.
- Authenticated scans with bearer token, raw cookie, Netscape `cookies.txt`, HTTP basic auth
  and custom headers.
- Reports in JSON, Markdown and SARIF 2.1.0, with a coloured terminal summary via `rich`
  and a plain fallback.
- Safety controls: scope enforcement, `--allow-private`, `--allow-intrusive`, `--rate` and
  `--dry-run`.
- `nexthawk cves` and `nexthawk update-db` commands for querying and refreshing the database.
- 56 tests, including end-to-end scans against a local fake Next.js deployment in both the
  vulnerable and the safe configuration.
- CI matrix on Ubuntu and Windows for Python 3.11, 3.12 and 3.13.

### Notes

- The `polyfills-<hash>` version table currently holds three entries, so version detection on
  an App Router deployment served by Turbopack is best effort.
- Credentials are never written to a report; only header names and cookie counts are recorded.

[Unreleased]: https://github.com/Mehran-Seifalinia/NextHawk/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/Mehran-Seifalinia/NextHawk/releases/tag/v0.1.1
[0.1.0]: https://github.com/Mehran-Seifalinia/NextHawk/releases/tag/v0.1.0
