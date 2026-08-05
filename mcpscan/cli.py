"""Command line entry point.

    mcpscan scan ./my-server
    mcpscan scan ./my-server --format json
    mcpscan scan ./my-server --fail-on high
    mcpscan rules

Exit codes: 0 clean, 1 findings at or above the threshold, 2 nothing scanned.

defines 2 mcp scans in cli

cli.py is the entry point — it takes a folder path from the terminal, hands it to
the engine for scanning, and prints the result as either a coloured table or JSON,
then exits with code 0 (clean), 1 (findings above threshold), or 2 (nothing to
scan). It also has a second command ``mcpscan rules`` that just prints the list of
all checks. The file does no scanning or analysis itself; its only job is
translating between the terminal and the rest of the codebase.
"""

from __future__ import annotations

from enum import Enum
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from .core.registry import all_rules
from .core.severity import Severity
from .engine import NoServerFound, scan as run_scan
from .live import (
    LiveScanError,
    fetch_tools,
    load_tools_file,
    parse_headers,
    run_live_scan,
)
from .live import report as live_report
from .report import console as console_report
from .report import json_out

app = typer.Typer(
    add_completion=False,
    help="Static security scanner for MCP servers.",
    no_args_is_help=True,
)

console = Console()


class Format(str, Enum):
    TABLE = "table"
    JSON = "json"


EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_NOTHING_SCANNED = 2


@app.command()
def scan(
    target: Path = typer.Argument(
        ...,
        exists=True,
        help="Path to the MCP server (a directory or a single .py file).",
    ),
    output: Format = typer.Option(Format.TABLE, "--format", "-f", help="Output format."),
    fail_on: Severity = typer.Option(
        None,
        "--fail-on",
        help="Exit 1 when a finding at this severity or worse is present.",
    ),
    rule: list[str] = typer.Option(
        None, "--rule", "-r", help="Run only these rules, e.g. -r MCP-001."
    ),
    quiet: bool = typer.Option(
        False, "--quiet", "-q", help="Table only, without the per-finding detail."
    ),
) -> None:
    """Scan an MCP server for security issues."""
    try:
        report = run_scan(target, rule_ids=list(rule) if rule else None)
    except NoServerFound:
        console_report.warn_no_server(target)
        raise typer.Exit(EXIT_NOTHING_SCANNED)
    except ValueError as exc:
        console.print(f"[red]error:[/red] {exc}")
        raise typer.Exit(EXIT_NOTHING_SCANNED)

    if output is Format.JSON:
        print(json_out.render(report))
    else:
        console_report.render(report, show_details=not quiet)

    if fail_on and report.worst and report.worst.at_least(fail_on):
        raise typer.Exit(EXIT_FINDINGS)
    raise typer.Exit(EXIT_OK)


@app.command()
def live(
    url: str = typer.Argument(
        None, help="URL of a running MCP endpoint (Streamable HTTP)."
    ),
    from_file: Path = typer.Option(
        None, "--from-file", exists=True,
        help="Scan a saved tools/list JSON dump instead of connecting.",
    ),
    header: list[str] = typer.Option(
        None, "--header", "-H", help="Header for auth, e.g. -H 'Authorization: Bearer x'."
    ),
    output: Format = typer.Option(Format.TABLE, "--format", "-f", help="Output format."),
    fail_on: Severity = typer.Option(
        None, "--fail-on", help="Exit 1 when a finding at this severity or worse is present."
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Table only."),
) -> None:
    """Scan a live MCP endpoint's advertised tool surface.

    Only surface rules run (descriptions, schemas, annotations); the handler
    source is not visible over the wire.
    """
    if not url and not from_file:
        console.print("[red]error:[/red] give a URL or --from-file")
        raise typer.Exit(EXIT_NOTHING_SCANNED)
    try:
        if from_file:
            tools = load_tools_file(from_file)
            target = str(from_file)
        else:
            tools = fetch_tools(url, headers=parse_headers(header))
            target = url
    except LiveScanError as exc:
        console.print(f"[red]error:[/red] {exc}")
        raise typer.Exit(EXIT_NOTHING_SCANNED)

    if not tools:
        console.print("[yellow]No tools advertised by this endpoint.[/yellow]")
        raise typer.Exit(EXIT_NOTHING_SCANNED)

    report = run_live_scan(tools, target=target)

    if output is Format.JSON:
        print(live_report.render_json(report))
    else:
        live_report.render(report, show_details=not quiet)

    if fail_on and report.worst and report.worst.at_least(fail_on):
        raise typer.Exit(EXIT_FINDINGS)
    raise typer.Exit(EXIT_OK)


@app.command()
def rules() -> None:
    """List the security checks this scanner performs."""
    table = Table(header_style="bold", pad_edge=False)
    table.add_column("id", no_wrap=True)
    table.add_column("severity", no_wrap=True)
    table.add_column("owasp", no_wrap=True)
    table.add_column("cwe", no_wrap=True)
    table.add_column("check")

    for entry in all_rules():
        meta = entry.meta
        table.add_row(
            meta.id,
            meta.severity.value,
            meta.owasp,
            meta.cwe,
            meta.title,
        )

    console.print(table)
    console.print(f"[dim]{len(all_rules())} rules[/dim]")


if __name__ == "__main__":
    app()
