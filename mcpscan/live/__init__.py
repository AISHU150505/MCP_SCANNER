"""Live-endpoint scanner: scan a running MCP server over its URL.

Separate from the static scanner (which reads source). This side connects to a
remote MCP endpoint, pulls the advertised tool list, and runs surface rules
over the metadata - descriptions, schemas and annotations. It cannot see the
handler source, so only the surface checks apply.

    client.py   transport - initialize + tools/list over Streamable HTTP
    models.py   RemoteTool / RemoteFinding / RemoteReport
    rules.py    LIVE-001..004 over advertised metadata
    report.py   console and JSON output
"""

from __future__ import annotations

from ..scoring import risk_score
from .client import LiveScanError, fetch_tools, load_tools_file, parse_headers
from .models import RemoteReport, RemoteTool
from .rules import scan_tools

__all__ = [
    "LiveScanError",
    "RemoteReport",
    "RemoteTool",
    "fetch_tools",
    "load_tools_file",
    "parse_headers",
    "run_live_scan",
    "scan_tools",
]


def run_live_scan(tools: list[RemoteTool], target: str) -> RemoteReport:
    """Analyse an already-fetched tool list into a report."""
    findings = scan_tools(tools)
    return RemoteReport(
        target=target,
        tools=tools,
        findings=findings,
        risk_score=risk_score(findings),
    )
