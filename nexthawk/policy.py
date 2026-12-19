"""Safety policy: what the scanner is allowed to send.

The scanner is non-destructive by default. Intrusive probes (requests that could
change state, bypass a control, or trigger a known vulnerable code path) only run
when the operator passes ``--allow-intrusive`` *and* the target host matches an
explicitly authorised pattern.
"""

from __future__ import annotations

import fnmatch
import ipaddress
from dataclasses import dataclass, field
from urllib.parse import urlparse


class ScopeError(RuntimeError):
    """Raised when a request would leave the authorised scope."""


class PolicyError(RuntimeError):
    """Raised when an intrusive probe is attempted without authorisation."""


def normalize_host(host: str) -> str:
    return host.strip().lower().rstrip(".")


def is_private_host(host: str) -> bool:
    """Return True for loopback, private and link-local addresses."""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        lowered = normalize_host(host)
        if lowered in {"localhost", "localhost.localdomain"}:
            return True
        return lowered.endswith((".local", ".internal", ".localhost"))
    return address.is_private or address.is_loopback or address.is_link_local


@dataclass
class Scope:
    """Host allow-list for a scan."""

    host: str
    patterns: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.host = normalize_host(self.host)
        if not self.patterns:
            self.patterns = [self.host]
        self.patterns = [normalize_host(pattern) for pattern in self.patterns]

    @classmethod
    def from_target(cls, target: str, extra: list[str] | None = None) -> "Scope":
        parsed = urlparse(target if "://" in target else f"https://{target}")
        if not parsed.hostname:
            raise ScopeError(f"cannot determine host from target: {target!r}")
        return cls(host=parsed.hostname, patterns=list(extra or [parsed.hostname]))

    def allows(self, host: str) -> bool:
        candidate = normalize_host(host)
        return any(fnmatch.fnmatchcase(candidate, pattern) for pattern in self.patterns)

    def check(self, url: str) -> None:
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"}:
            raise ScopeError(f"refusing non-HTTP scheme in {url!r}")
        if not parsed.hostname or not self.allows(parsed.hostname):
            raise ScopeError(f"host {parsed.hostname!r} is outside the authorised scope")


@dataclass
class SafetyPolicy:
    """Runtime switches that gate risky behaviour."""

    allow_intrusive: bool = False
    force_private: bool = False
    max_requests_per_second: float = 5.0
    timeout: float = 10.0
    follow_redirects: bool = False
    user_agent: str = "NextHawk/0.1.0 (+https://github.com/Mehran-Seifalinia/NextHawk)"
    dry_run: bool = False

    def require_intrusive(self, probe_name: str) -> None:
        if not self.allow_intrusive:
            raise PolicyError(
                f"probe {probe_name!r} is intrusive; re-run with --allow-intrusive "
                "after confirming written authorisation for this target"
            )

    def check_private(self, host: str) -> None:
        if is_private_host(host) and not self.force_private:
            raise ScopeError(
                f"target {host!r} resolves to a private or loopback address; "
                "pass --allow-private only if you own this environment"
            )
