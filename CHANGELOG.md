# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.5] - 2026-12-19

### Fixed

- A gateway that answered `/_next/static/chunks/webpack.js` with a `307` to a fixed host was
  taken as proof of Next.js, so a non-Next.js SSO portal was reported as `next.js: yes` and
  then scanned as if it were one. An asset probe now needs JavaScript content, a same-origin
  redirect or a `401`/`403`; a redirect to another host proves nothing. On top of that, a weak
  signal such as a `Vary` token or an RSC marker no longer counts on its own, because a gateway
  can emit those too.
- The redirect check reported a parameter that only reached the query string of the
  destination. On the SSO target every request redirected to `web-sso-sandbox` with
  `?next=//evil/` appended, so the host never changed. The marker must now appear in the
  destination host itself.

### Added

- `tests/test_fingerprint.py` and `tests/test_redirect_check.py` gained eight cases pinning the
  weak-versus-strong signal rule and the query-versus-host rule.

## [0.2.4] - 2026-12-19

### Fixed

- The image optimiser was reported as an SSRF surface whenever it answered a same-origin
  image, which is the documented default of every Next.js deployment with the optimiser
  enabled. On a real target the optimiser rejected every foreign host with
  `"url" parameter is not allowed`, yet the scan still reported SSRF. The check now requests
  a host that cannot be on any allow-list and reports only when it is not rejected.
- The rejection is recognised from the Next.js error text, so a correctly configured
  allow-list, a disabled optimiser and an ambiguous gateway error all stay silent.

### Added

- `tests/test_image_ssrf.py`, six cases covering a rejecting allow-list, an invalid URL, a
  hostname rejection, an open optimiser, a disabled optimiser and an ambiguous answer.

## [0.2.3] - 2026-12-19

### Fixed

- The redirect check reported a relative `Location` that merely carried the parameter, for
  example `/normal/?next=//evil.example/`. A relative target never leaves the origin, so it
  is not an open redirect. The check now requires an absolute or scheme-relative target on a
  different host, and compares against the baseline redirect when one exists.

### Added

- `tests/test_redirect_check.py` with fifteen cases across relative, absolute, same-host and
  fixed-canonical redirects, so the check is pinned in both directions.

## [0.2.2] - 2026-12-19

### Fixed

- The redirect check reported any `Location` header on `/?next=...`, so a site that
  redirects every request to a canonical host looked like an open redirect. The parameter
  value must now reach the `Location` header and change it compared with a request without
  the parameter.
- `X-Powered-By: Next.js` no longer claims to disclose a version when the header carries
  none.

### Added

- Every finding prints the exact URL, the request, the response and the reason under the
  table, so a row is verifiable without opening the JSON. CVE findings carry the
  fingerprint that produced them.
- The table keeps the worst finding per category instead of filling up with CVE rows.

## [0.2.1] - 2026-12-19

### Fixed

- A truncated gzip stream raised `EOFError` and aborted the scan during
  fingerprinting. Bodies are now decoded defensively: a broken stream falls back to
  the raw bytes, and a body whose header says gzip but which is not compressed is
  read as-is.
- The response cap was applied to the compressed bytes, so a 207 KB gzip page was cut
  before inflating, the decode failed, and the fingerprint saw an empty document.
  On a real target this hid the `polyfills` hash and left the version unknown; the
  same site is now identified as Next.js `15.5.4` on the App Router. The cap now
  applies to the decoded document.

## [0.2.0] - 2026-12-19

### Fixed

- A catch-all deployment no longer produces findings. When a site answers every unknown path
  with the application shell, the scanner now recognises that answer and treats the path as
  missing. This removed seven false findings on a real target, including
  "Next.js development server exposed" and a `/api/graphql` route that only returned an nginx
  `405`.
- An `OPTIONS` or `HEAD` reply from a reverse proxy is no longer treated as an existing
  endpoint. An `nginx` error page, an empty `204` and a `405` are rejected.
- Cookies are reported only when Next.js or its auth libraries set them. A WAF cookie such as
  `cookiesession1` is no longer flagged.
- `Referrer-Policy`, `Permissions-Policy`, `X-Frame-Options`, HSTS and the standalone
  `nosniff` and CSP rules were removed: they describe the reverse proxy, not Next.js. The
  scanner reports only the CSP that Next.js documents in `headers()`.
- An undisclosed Next.js version is a note, not a finding.
- The CVE verdict shows the affected range that actually matched the detected version instead
  of the first range in the advisory. `CVE-2025-29927` on `15.1.0` used to quote the
  `13.0.0 - 13.5.8` window.

### Added

- `nexthawk/checks/calibration.py`, shared by every path check: two impossible paths are
  probed once per scan and the answer is reused.
- `--verbose-report` prints every finding in the terminal.

### Changed

- Generic web-server hardening is no longer reported. `Referrer-Policy`,
  `Permissions-Policy` and a bare `X-Frame-Options` say nothing about Next.js: they are set
  at the proxy or CDN and the Next.js documentation does not recommend them. The same applies
  to the standalone HSTS, `nosniff` and CSP best-practice rules, which duplicated what the
  misconfiguration check already covered. The misconfiguration check now reports only the CSP
  that Next.js documents in `headers()`, plus the framework-specific issues: `x-powered-by`,
  verbose stack traces, an exposed `next dev` server and public source maps.
- An undisclosed Next.js version is no longer a finding. Hiding the version is a hardening
  choice, so it became a note on the report rather than a row in the findings table.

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

[Unreleased]: https://github.com/Mehran-Seifalinia/NextHawk/compare/v0.2.5...HEAD
[0.2.5]: https://github.com/Mehran-Seifalinia/NextHawk/releases/tag/v0.2.5
[0.2.4]: https://github.com/Mehran-Seifalinia/NextHawk/releases/tag/v0.2.4
[0.2.3]: https://github.com/Mehran-Seifalinia/NextHawk/releases/tag/v0.2.3
[0.2.2]: https://github.com/Mehran-Seifalinia/NextHawk/releases/tag/v0.2.2
[0.2.1]: https://github.com/Mehran-Seifalinia/NextHawk/releases/tag/v0.2.1
[0.2.0]: https://github.com/Mehran-Seifalinia/NextHawk/releases/tag/v0.2.0
[0.1.1]: https://github.com/Mehran-Seifalinia/NextHawk/releases/tag/v0.1.1
[0.1.0]: https://github.com/Mehran-Seifalinia/NextHawk/releases/tag/v0.1.0
