"""Human-readable report."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from ..core.models import ScanReport
from ..core.owasp import owasp_label
from ..core.severity import Severity
from ..scoring import grade
"""

Input: A ScanReport
Output: Prints coloured text to the terminal

"""
console = Console()

SEVERITY_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}

SCORE_STYLE = [(0, "green"), (25, "cyan"), (50, "yellow"), (75, "red")]

"""
render(report, show_details) — the entry point
Calls three parts in order:

1. _summary()        → the header box
2. _findings_table() → the table (skipped if zero findings)
3. _details()        → per-finding breakdown (skipped if --quiet)
If zero findings, prints "No findings. Every rule passed." in green and stops."""



def render(report: ScanReport, show_details: bool = True) -> None:
    _summary(report)
    if not report.findings:
        console.print("\n[green]No findings. Every rule passed.[/green]\n")
        return
    _findings_table(report)
    if show_details:
        _details(report)

"""
_summary(report) — the header box
    Prints this:

    ┌─────────────── mcpscan ───────────────┐
    │ testbed\vulnerable_server             │
    │ 1 file(s) · 8 tool(s) · 10 finding(s)│
    │ risk score 100/100 — critical risk    │
    │  4 critical  ·  3 high  ·  3 medium   │
    └───────────────────────────────────────┘
    Where each part comes from:

    report.target → the path
    report.files_scanned → file count
    len(report.tools) → tool count
    len(report.findings) → finding count
    report.risk_score → the 0-100 number
    grade(report.risk_score) → "critical risk" / "clean" / etc.
    report.count(severity) → "4 critical · 3 high · 3 medium"
    The box border colour comes from _score_style.


"""
def _summary(report: ScanReport) -> None:
    style = _score_style(report.risk_score)
    counts = " · ".join(
        f"[{SEVERITY_STYLE[sev]}] {report.count(sev)} {sev.value} [/]"
        for sev in Severity
        if report.count(sev)
    )

    body = Text.from_markup(
        f"[bold]{report.target}[/bold]\n"
        f"{report.files_scanned} file(s) · {len(report.tools)} tool(s) · "
        f"{len(report.findings)} finding(s)\n"
        f"risk score [{style}]{report.risk_score}/100 — {grade(report.risk_score)}[/{style}]"
        + (f"\n{counts}" if counts else "")
    )
    console.print(Panel(body, title="mcpscan", border_style=style, expand=False))

"""
    _findings_table(report) — the table
    Prints this:

    │severity │ rule    │ owasp │ tool        │ location     │ issue           │
    │CRITICAL │ MCP-001 │ LLM06 │ run_command │ server.py:27 │ Command injection│
    │HIGH     │ MCP-004 │ LLM06 │ read_file   │ server.py:51 │ Path traversal   │
    6 columns. One row per finding. Severity is colour-coded:

    Severity	Colour
    CRITICAL	white text on red background
    HIGH	bold red
    MEDIUM	yellow
    LOW	cyan
    INFO	dim grey

"""
def _findings_table(report: ScanReport) -> None:
    table = Table(show_lines=False, header_style="bold", pad_edge=False)
    table.add_column("severity", no_wrap=True)
    table.add_column("rule", no_wrap=True)
    table.add_column("owasp", no_wrap=True)
    table.add_column("tool", no_wrap=True)
    table.add_column("location", no_wrap=True, style="dim")
    table.add_column("mcp scan")

    for finding in report.findings:
        table.add_row(
            Text(finding.severity.value.upper(), style=SEVERITY_STYLE[finding.severity]),
            finding.rule_id,
            finding.owasp,
            finding.tool or "-",
            f"{finding.file.name}:{finding.line}",
            finding.title,
        )

    console.print()
    console.print(table)

"""
    _details(report) — fix guidance per finding
    Prints this for each finding:

    MCP-001 Command injection in tool handler  [LLM06 · CWE-78]
    server.py:27
    return subprocess.check_output(cmd, shell=True).decode()
    fix: Pass an argument list to subprocess.run(..., shell=False) with an allowlist.
    Four lines per finding:

    Rule ID + title + OWASP/CWE tag (dim)
    File location (dim)
    The offending code line (red)
    How to fix it (green)
    Skipped when --quiet is passed.

"""
def _details(report: ScanReport) -> None:
    console.print()
    for finding in report.findings:
        header = Text.assemble(
            (f"{finding.rule_id} ", "bold"),
            (finding.title, "bold"),
            (f"  [{owasp_label(finding.owasp)} · {finding.cwe}]", "dim"),
        )
        console.print(header)
        console.print(f"  [dim]{finding.location}[/dim]")
        if finding.evidence:
            console.print(f"  [red]{finding.evidence}[/red]")
        console.print(f"  [green]fix:[/green] {finding.remediation}")
        console.print()

"""
_score_style(score) — pick a colour for the score
Input: Risk score (0-100)
Output: A colour name

 0-24  → green
25-49  → cyan
50-74  → yellow
75-100 → red
Used for the summary box border and the score text.



"""
def _score_style(score: int) -> str:
    style = "green"
    for threshold, candidate in SCORE_STYLE:
        if score >= threshold:
            style = candidate
    return style

"""
warn_no_server(target) — the "nothing scanned" warning
Printed when no MCP tools were found. A yellow box saying:

┌──────────────── nothing scanned ────────────────┐
│ No MCP tools found under mcpscan.               │
│                                                 │
│ This is not a clean result.                     │
└─────────────────────────────────────────────────┘
Why it exists: Without it, scanning a non-MCP folder would just print nothing — which looks like success. This makes it explicit.


"""
def warn_no_server(target) -> None:
    console.print(
        Panel(
            Text.from_markup(
                f"No MCP tools found under [bold]{target}[/bold].\n\n"
                "[yellow]This is not a clean result.[/yellow] The scanner reads "
                "Python servers built on the MCP SDK and analyses the tools "
                "they declare. A Node or TypeScript server, or a server whose "
                "tools are registered dynamically, is not analysed at all."
            ),
            title="nothing scanned",
            border_style="yellow",
            expand=False,
        )
    )
