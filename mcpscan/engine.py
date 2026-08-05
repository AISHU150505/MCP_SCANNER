"""Wires the stages together: discover -> extract -> check -> score."""

from __future__ import annotations

from pathlib import Path

from . import rules  # noqa: F401  - importing registers every rule
from .core.models import Finding, ScanReport
from .core.registry import all_rules, get_rule
from .discovery import find_python_files, looks_like_mcp_server
from .extractor import parse_module
from .scoring import risk_score
'''engine.py is the coordinator that wires discovery, extraction, rules, and scoring together into one scan() function —
 it takes a folder path, finds Python files, parses out MCP tool declarations, 
runs security checks against them, and returns a scored report, 
raising NoServerFound if there's nothing meaningful to analyse so the CLI never reports a false "clean" result.'''

class NoServerFound(Exception):
    """Nothing here is an MCP server, so a clean result would be misleading.

    Raised when the target has no Python file importing the MCP SDK, or when
    it has no tool handlers to analyse. "Zero findings across zero tools" is
    not a safety signal, and reporting it as one is worse than reporting
    nothing.
    """


def scan(target: Path, rule_ids: list[str] | None = None) -> ScanReport:
    """Scan a server directory (or a single file) and return the report."""
    paths = find_python_files(target)
    if not paths or not looks_like_mcp_server(paths):
        raise NoServerFound(str(target))

    selected = _select_rules(rule_ids)

    modules = [ctx for path in paths if (ctx := parse_module(path)) is not None]

    tools = [tool for ctx in modules for tool in ctx.tools]
    if not tools:
        raise NoServerFound(str(target))

    findings: list[Finding] = []
    for ctx in modules:
        for rule in selected:
            findings.extend(rule.run(ctx))

    findings.sort(key=lambda f: (f.severity.rank, str(f.file), f.line))

    return ScanReport(
        target=target,
        files_scanned=len(modules),
        tools=tools,
        findings=findings,
        risk_score=risk_score(findings),
    )


def _select_rules(rule_ids: list[str] | None):
    if not rule_ids:
        return all_rules()

    selected = []
    for rule_id in rule_ids:
        found = get_rule(rule_id)
        if found is None:
            raise ValueError(f"unknown rule: {rule_id}")
        selected.append(found)
    return selected
