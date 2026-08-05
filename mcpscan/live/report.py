"""Console and JSON output for a live-endpoint scan."""

from __future__ import annotations

import json

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from ..core.owasp import owasp_label, owasp_name
from ..core.severity import Severity
from ..report.console import SEVERITY_STYLE, _score_style
from ..scoring import grade
from .models import RemoteReport

console = Console()


def render(report: RemoteReport, show_details: bool = True) -> None:
    style = _score_style(report.risk_score)
    counts = " · ".join(
        f"[{SEVERITY_STYLE[sev]}] {report.count(sev)} {sev.value} [/]"
        for sev in Severity
        if report.count(sev)
    )
    body = Text.from_markup(
        f"[bold]{report.target}[/bold]  [dim](live endpoint)[/dim]\n"
        f"{len(report.tools)} tool(s) · {len(report.findings)} finding(s)\n"
        f"risk score [{style}]{report.risk_score}/100 — {grade(report.risk_score)}[/{style}]"
        + (f"\n{counts}" if counts else "")
    )
    console.print(Panel(body, title="mcpscan live", border_style=style, expand=False))

    if not report.findings:
        console.print("\n[green]No surface findings. (Handler source is not visible over the wire.)[/green]\n")
        return

    table = Table(show_lines=False, header_style="bold", pad_edge=False)
    table.add_column("severity", no_wrap=True)
    table.add_column("rule", no_wrap=True)
    table.add_column("owasp", no_wrap=True)
    table.add_column("tool", no_wrap=True)
    table.add_column("mcp scan")
    for f in report.findings:
        table.add_row(
            Text(f.severity.value.upper(), style=SEVERITY_STYLE[f.severity]),
            f.rule_id,
            f.owasp,
            f.tool or "-",
            f.title,
        )
    console.print()
    console.print(table)

    if show_details:
        console.print()
        for f in report.findings:
            header = Text.assemble(
                (f"{f.rule_id} ", "bold"),
                (f.title, "bold"),
                (f"  [{owasp_label(f.owasp)} · {f.cwe}]", "dim"),
            )
            console.print(header)
            if f.evidence:
                console.print(f"  [red]{f.evidence}[/red]")
            console.print(f"  [green]fix:[/green] {f.remediation}")
            console.print()


def to_dict(report: RemoteReport) -> dict:
    return {
        "target": report.target,
        "transport": "live-endpoint",
        "risk_score": report.risk_score,
        "grade": grade(report.risk_score),
        "summary": {
            "tools": len(report.tools),
            "findings": len(report.findings),
            "by_severity": {
                sev.value: report.count(sev) for sev in Severity if report.count(sev)
            },
        },
        "tools": [
            {
                "name": t.name,
                "parameters": [
                    {"name": p.name, "constrained": p.is_constrained} for p in t.params
                ],
                "annotations": t.annotations,
            }
            for t in report.tools
        ],
        "findings": [
            {
                "rule": f.rule_id,
                "mcp_scan": f.title,
                "severity": f.severity.value,
                "owasp": f.owasp,
                "owasp_name": owasp_name(f.owasp),
                "cwe": f.cwe,
                "tool": f.tool,
                "evidence": f.evidence,
                "remediation": f.remediation,
            }
            for f in report.findings
        ],
    }


def render_json(report: RemoteReport) -> str:
    return json.dumps(to_dict(report), indent=2)
