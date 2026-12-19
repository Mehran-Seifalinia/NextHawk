"""Build a single-file, dependency-free NextHawk.

    python scripts/build_standalone.py

The output ``nexthawk.py`` runs on a stock Python 3.11+ interpreter with no
installed packages and no data directory: the package modules are concatenated
in dependency order and the JSON databases are embedded compressed.
"""

from __future__ import annotations

import base64
import json
import re
import sys
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

PACKAGE = ROOT / "nexthawk"
OUTPUT = ROOT / "nexthawk.py"

# Modules are concatenated in this order so that every name is defined before it
# is used at import time. Each module keeps its own ``__future__`` import, which
# must stay at the top of the generated file, so it is stripped below.
MODULES = [
    "models.py",
    "version.py",
    "policy.py",
    "auth.py",
    "http.py",
    "cve.py",
    "fingerprint.py",
    "progress.py",
    "checks/calibration.py",
    "checks/paths.py",
    "checks/misconfig.py",
    "checks/ssrf.py",
    "checks/best_practices.py",
    "checks/cve_checks.py",
    "report.py",
    "console.py",
    "sync.py",
    "scanner.py",
    "cli.py",
]

DATA_FILES = {
    "CVES_JSON": "data/cves.json",
    "PATHS_JSON": "data/paths.json",
    "POLYFILLS_JSON": "data/polyfills_hashes.json",
}

_FUTURE_RE = re.compile(r"^from __future__ import annotations\s*$", re.MULTILINE)
# ``DATA_DIR`` collides with the one in cve.py, and the two path constants would
# point at a directory that does not exist. They are renamed instead of removed
# so that the loaders keep a resolvable name for the file-backed branch.
_LOCAL_DATA_RE = re.compile(
    r"^DATA_DIR\s*=\s*.*$", re.MULTILINE
)
_ALL_RE = re.compile(r"^__all__\s*=\s*\[[^\]]*\]\s*$", re.MULTILINE)

# The modules declare these as ``None`` so that the package build reads files.
# In the single-file build the values are assigned once at the top, so the
# per-module ``None`` initialiser must not run and wipe them.
_EMBEDDED_SENTINEL_RE = re.compile(
    r"^_(EMBEDDED_DATA|POLYFILL_VERSIONS)(:\s*[^=]+)?\s*=\s*None\s*$", re.MULTILINE
)

HEADER = '''#!/usr/bin/env python3
"""NextHawk - a focused security scanner for Next.js applications.

This is a generated single-file build. It runs on a stock Python 3.11+
interpreter with no installed packages:

    python nexthawk.py scan https://example.com
    python nexthawk.py scan https://example.com --version-override 15.1.0
    python nexthawk.py cves --version 14.2.20
    python nexthawk.py --help

Only use it against systems you own or have written permission to test.

Generated from {source} by scripts/build_standalone.py. Do not edit by hand.
"""

from __future__ import annotations

__version__ = {version!r}
TOOL_NAME = "NextHawk"
BANNER = f"{{TOOL_NAME}} v{{__version__}} - Next.js security scanner"
'''


def _strip_module(source: str, name: str) -> str:
    """Remove the module docstring, future import, and package-internal imports."""
    source = _FUTURE_RE.sub("", source)
    source = _drop_internal_imports(source)
    # The module docstring would otherwise become a stray string expression.
    source = re.sub(r'^""".*?"""\s*\n', "", source, count=1, flags=re.DOTALL)
    # The data constants point at a directory that does not exist in one file.
    source = _LOCAL_DATA_RE.sub("", source)
    source = source.replace("DB_PATH = DATA_DIR / \"cves.json\"", "DB_PATH = Path(\"cves.json\")")
    source = source.replace(
        "PATHS_PATH = DATA_DIR / \"paths.json\"", "PATHS_PATH = Path(\"paths.json\")"
    )
    source = _EMBEDDED_SENTINEL_RE.sub("", source)
    source = _ALL_RE.sub("", source)
    header = f"\n# {'-' * 74}\n# {name}\n# {'-' * 74}\n\n"
    return header + source.strip() + "\n"


def _drop_internal_imports(source: str) -> str:
    """Remove ``from nexthawk... import ...`` statements, including continuations.

    A line based scan is used instead of a regex so that a parenthesised import
    spanning several lines is removed whole, and a regex definition on a nearby
    line is never touched.
    """
    without_imports: list[str] = []
    skipping = False
    depth = 0
    for line in source.splitlines(keepends=True):
        stripped = line.lstrip()
        if not skipping and stripped.startswith("from nexthawk"):
            skipping = True
            depth = 0
        if skipping:
            depth += line.count("(") - line.count(")")
            if depth <= 0 and not stripped.rstrip().endswith((",", "\\")):
                skipping = False
            continue
        without_imports.append(line)

    # A ``if TYPE_CHECKING:`` block whose only body was a package import is now
    # empty, which is a syntax error, so the guard is dropped entirely.
    kept: list[str] = []
    lines = without_imports
    index = 0
    while index < len(lines):
        line = lines[index]
        stripped = line.lstrip()
        if stripped.startswith("if TYPE_CHECKING:"):
            block: list[str] = []
            lookahead = index + 1
            while lookahead < len(lines):
                candidate = lines[lookahead]
                if candidate.strip() and not candidate.startswith((" ", "\t")):
                    break
                block.append(candidate)
                lookahead += 1
            meaningful = [item for item in block if item.strip()]
            if not meaningful:
                index = lookahead
                continue
        kept.append(line)
        index += 1
    return "".join(kept)


def _embed_data() -> str:
    chunks = []
    for constant, relative in DATA_FILES.items():
        raw = (PACKAGE / relative).read_bytes()
        packed = base64.b64encode(zlib.compress(raw, 9)).decode("ascii")
        chunks.append(f"_{constant} = {packed!r}")
    return (
        "\n# " + "-" * 74 + "\n# embedded data\n# " + "-" * 74 + "\n\n"
        + "\n\n".join(chunks)
        + "\n\n\ndef _decode(packed):\n"
        '    """Decode one embedded, compressed JSON document."""\n'
        "    import base64 as _b64\n"
        "    import json as _json\n"
        "    import zlib as _zlib\n\n"
        "    raw = _zlib.decompress(_b64.b64decode(packed)).decode('utf-8')\n"
        "    return _json.loads(raw)\n\n\n"
        "_EMBEDDED_DATA = {'cves': _decode(_CVES_JSON), 'paths': _decode(_PATHS_JSON)}\n"
        "_POLYFILL_VERSIONS = _decode(_POLYFILLS_JSON)\n"
    )


def _patch_data_access(source: str) -> str:
    """Kept for symmetry; the modules read the embedded globals directly."""
    return source


def build() -> Path:
    from nexthawk import __version__

    parts = [HEADER.format(source="nexthawk/", version=__version__)]
    parts.append(_embed_data())
    for name in MODULES:
        source = (PACKAGE / name).read_text(encoding="utf-8")
        parts.append(_strip_module(source, f"nexthawk/{name}"))
    body = _patch_data_access("\n".join(parts))
    body += (
        "\n\nif __name__ == \"__main__\":\n"
        "    raise SystemExit(main())\n"
    )
    OUTPUT.write_text(body, encoding="utf-8", newline="\n")
    return OUTPUT


def main() -> int:
    path = build()
    text = path.read_text(encoding="utf-8")
    print(json.dumps({
        "output": str(path),
        "bytes": len(text.encode("utf-8")),
        "lines": len(text.splitlines()),
        "version": __import__("nexthawk").__version__,
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
