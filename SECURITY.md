# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | yes |

## Reporting a vulnerability in NextHawk

Do not open a public issue for a security problem in this tool.

Report it privately through GitHub:

1. Go to the **Security** tab of this repository.
2. Choose **Report a vulnerability**.
3. Describe the impact, the affected check, and a minimal reproduction.

Please include:

- the NextHawk version (`nexthawk --version`);
- the command you ran, with secrets redacted;
- what an attacker could achieve, for example a probe that sends a request outside the
  authorised scope, or a report that writes a credential to disk.

You can expect an acknowledgement within a few days. Once a fix is released, the advisory
is published with credit unless you prefer to stay anonymous.

## Scope

In scope:

- a path that lets a probe escape `--scope`, `--allow-private` or `--allow-intrusive`;
- a report, log or error message that contains a token, cookie or password;
- a dependency with a known vulnerability.

Out of scope:

- findings produced by scanning a third-party target;
- the accuracy of an advisory range from an upstream source (report that to the upstream
  project or open a normal issue with a reference);
- missing detections without a reproducible case.

## Testing other systems

NextHawk is for authorised testing only. Running it against a system without permission may
be illegal in your jurisdiction. The maintainers do not support or condone unauthorised use.
