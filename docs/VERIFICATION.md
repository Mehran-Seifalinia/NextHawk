# Verification notes

This file records how the bundled data was verified, so that a reader can judge the
scanner's verdicts instead of trusting them.

## Advisory database

- Source of record: `https://api.github.com/advisories?ecosystem=npm&affects=next`
  (84 package records) plus `https://api.github.com/repos/vercel/next.js/security-advisories`
  (87 records), deduplicated per package advisory.
- Every version range, fixed version, severity and reference URL in
  `nexthawk/data/curated.yaml` and the generated `nexthawk/data/cves.yaml` was copied
  programmatically from that JSON; nothing was retyped by hand.
- CVE identifiers were cross-checked against CVE.org (MITRE CNA API). The NVD REST API was
  unreachable during the build (repeated timeouts), so NVD is cited only where an advisory
  already links to it. No NVD-only field is used.
- Current stable versions were read from `https://registry.npmjs.org/next`.

### Entries deliberately excluded

| Identifier | Reason |
| --- | --- |
| `CVE-2021-37866` | The CVE.org record assigns it to Mattermost Boards, not to Next.js. |
| `CVE-2023-46729` | It is a `@sentry/nextjs` tunnel-endpoint SSRF (fixed in 7.77.0), not a `next` package issue. |

### Corrections applied after review

- `CVE-2025-29927` starts at `12.0.0`, not `11.1.4`: version 11 has no patch and GitHub
  reports the affected range as `>= 12.0.0, < 12.3.5`.
- `CVE-2022-23646` is classified as `xss`, matching the advisory text.
- Four critical remote-code-execution advisories have no CVE at all and are keyed by their
  GHSA identifier instead of an invented CVE: `GHSA-2xp9-vwfh-vxw4`, `GHSA-vcvr-r3jv-pc5j`,
  `GHSA-2464-fhr4-w9xw`, `GHSA-673q-mjm6-r5xr`.

## Semver handling

Advisories that track canary lines publish ranges such as `>=15.0.1-canary.0` with no upper
bound. A naive comparison makes every later stable release match. NextHawk converts an
unbounded prerelease range into a prerelease-only range capped at the next major.
`tests/test_advisories.py` pins this behaviour against `16.5.3` and `15.5.31`.

## Live behaviour

`nexthawk scan https://nextjs.org` (the framework's own site, a public Next.js deployment)
is used as a smoke test because it is a real App Router + Turbopack target:

```text
next.js     : yes
router      : app
build id    : n/a
findings    : info=3, low=1
cve verdict : 0 vulnerable, 1 reported
```

The site does not expose a version, so the CVE engine reports one explicit
`cve:version-undetermined` finding instead of listing 91 unverifiable advisories.

The same scan used to report three false positives (`/.next/static/`, `/_next/static/media/`
and `/_next/image` reached without parameters). All three answered with a `308` redirect or a
short `400 INVALID_IMAGE_OPTIMIZE_REQUEST` body. The path classifier now rejects redirects,
empty client errors and short rejection payloads unless the body still looks like leaked
artifact content, which removed those findings.

## Probe coverage

| Probe | Advisories | Verified against |
| --- | --- | --- |
| `middleware_bypass` | CVE-2025-29927 | fake site in both configurations, plus the advisory text |
| `host_header_ssrf` | CVE-2024-34351 | fake site, Server Action detection only |
| `cache_header` | CVE-2024-46982 | fake site and `nextjs.org` (`x-nextjs-cache: HIT`) |
| `image_optimizer` | CVE-2024-47831 | fake site and `nextjs.org` (`image/x-icon`) |
| `error_page_xss` | CVE-2018-18282, CVE-2022-23646 | fake site with a reflecting and a safe error page |
| `static_traversal` | CVE-2017-16877, CVE-2018-6184 | fake site with an escaping and a rejecting static namespace |

Each probe is exercised by a pytest case in both directions, so a probe that always answers
`vulnerable` or always answers `not_vulnerable` fails the build.

## Not yet automated

- The fingerprint cannot read a version from a Turbopack-only App Router deployment. The
  `polyfills-<hash>` table holds three entries; the webpack chunk hash index is empty.
- 83 of 91 advisories are version-only. Their `detection_idea` describes the manual
  verification path, but nothing executes it automatically.
- Detection ideas that require an authenticated session are described in the advisory
  metadata but only executed when credentials are supplied.
