---
name: Detection request
about: Request a path, a misconfiguration check or a CVE probe
title: "[detection] "
labels: enhancement
---

## What should be detected

<!-- The Next.js behaviour, path or advisory. One item per issue. -->

## Why it matters

<!-- What an attacker gains, and which deployments are affected. -->

## Evidence

<!-- Documentation, an advisory URL, or a reproducible observation. Do not paste
     exploit code that changes state on a system you do not own. -->

- Reference:
- Affected versions:
- Fixed versions:

## Suggested check

<!-- The request to send and the response signal to look for. If the check would
     change state, say so: it must be gated behind --allow-intrusive. -->

```http
GET /path HTTP/1.1
Host: target
```

Expected safe response:

Expected vulnerable response:
