"""Find the Python source files that make up an MCP server.

Job: Answer two questions before anything else runs:

What files are here? → find_python_files()
Is this actually an MCP server? → looks_like_mcp_server()
"""

from __future__ import annotations

import re
from pathlib import Path

# Directories that never contain the server's own code.
SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    "node_modules",
    "dist",
    "build",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    "site-packages",
}

# If none of these appear anywhere in the target, it is probably not a
# Python MCP server, and reporting "clean" would be misleading.
#
# Matched on word boundaries: a plain substring test makes "from mcpscan"
# look like "from mcp", so any project importing this scanner would identify
# itself as an MCP server.
MCP_MARKERS = re.compile(
    r"\bfrom\s+mcp\b|\bimport\s+mcp\b|\bmcp\.server\b|\bFastMCP\b"
)


def find_python_files(target: Path) -> list[Path]:
    """Every Python file under ``target``, skipping vendored directories.

    A file target is returned as-is so ``mcpscan scan server.py`` works.
    """
    target = target.resolve()
    if target.is_file():
        return [target] if target.suffix == ".py" else []

    found = []
    for path in sorted(target.rglob("*.py")):
        if any(part in SKIP_DIRS for part in path.relative_to(target).parts):
            continue
        found.append(path)
    return found


def looks_like_mcp_server(paths: list[Path]) -> bool:
    """True when at least one file imports the MCP SDK.

    Used to distinguish "scanned it, found nothing wrong" from "found nothing
    to scan" - the second is a false sense of safety, so the CLI says so.
    """
    for path in paths:
        try:
            source = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if MCP_MARKERS.search(source):
            return True
    return False


"""Discovery is stage 1. It only finds files and answers "is this an MCP server?" —
 it never opens a file to parse or analyse it. That's the extractor's job"""