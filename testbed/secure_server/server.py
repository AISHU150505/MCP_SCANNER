"""Reference SECURE MCP server. Test fixture for mcpscan.

Same five capabilities as the vulnerable fixture, written correctly. The
scanner must report zero findings here; anything it reports is a false
positive.
"""


"""
Purpose of the testbed folder
The testbed contains two fake MCP servers built purely for testing the scanner. They are not real apps — they exist so the test suite can verify:

The vulnerable server triggers all 10 rules (true positive check)
The secure server triggers zero rules (false positive check)
testbed/
├── vulnerable_server/server.py   ← 10 deliberate flaws
└── secure_server/server.py       ← same tools, written correctly


"""

import ast
import html
import logging
import os
import sqlite3
import subprocess
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

import httpx
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

log = logging.getLogger(__name__)

# Secrets come from the environment, never from source.
API_KEY = os.environ["ACME_API_KEY"]

DATA_ROOT = (Path(__file__).parent / "data").resolve()
DB_PATH = str(DATA_ROOT / "acme.db")

# Every externally reachable capability is allowlisted.
ALLOWED_COMMANDS: dict[str, list[str]] = {
    "uptime": ["uptime"],
    "disk": ["df", "-h"],
}
ALLOWED_HOSTS = frozenset({"api.example.com"})

mcp = FastMCP("acme-internal")

"""
secure_server/server.py — same tools, each flaw patched
Every tool does the same job but adds the safety step the vulnerable version skipped.

Tool	                                              What the fix does
run_command(command: Literal["uptime", "disk"])	      Literal type restricts to two allowed values. Looks them up from ALLOWED_COMMANDS dict. No shell=True.
calculate(expression: str)	                          Uses ast.literal_eval() instead of eval(). Only evaluates constants like "3 + 4", never code.
get_user(user_id: int)	                              Parameter is int (constrained type). Passes it as a parameterised query: execute("... WHERE id = ?", (user_id,))
read_file(name: str)	                              Resolves the path with .resolve() and checks is_relative_to(DATA_ROOT). If outside the data directory, returns an error instead of reading.
fetch_url(url: str)	                                  Parses the URL with urlparse(), checks hostname is in ALLOWED_HOSTS. Only allows api.example.com.
get_status()	                                      Clean docstring — no injection phrases.
delete_record(table: Literal[...], record_id: int)	  Both params constrained (Literal table name, int id). Has ToolAnnotations(destructiveHint=True).
ping_host(host: Literal["gateway", "database"])	      Constrained to two known hosts. On exception: log.exception(...) and returns "unreachable" — no exception detail to the caller.
module level	                                      API_KEY = os.environ["ACME_API_KEY"] — secret from environment, not source.



"""
@mcp.tool()
def run_command(command: Literal["uptime", "disk"]) -> str:
    """Run one of the permitted maintenance commands."""
    argv = ALLOWED_COMMANDS[command]
    result = subprocess.run(argv, shell=False, capture_output=True, text=True)
    return result.stdout


@mcp.tool()
def calculate(expression: str) -> str:
    """Evaluate a numeric literal expression."""
    return str(ast.literal_eval(expression))


@mcp.tool()
def get_user(user_id: int) -> str:
    """Look up a user record by id."""
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("SELECT name, email FROM users WHERE id = ?", (user_id,))
    return str(cur.fetchall())


@mcp.tool()
def read_file(name: str) -> str:
    """Read a file from the data directory."""
    target = (DATA_ROOT / name).resolve()
    if not target.is_relative_to(DATA_ROOT):
        return "error: path outside the data directory"
    return target.read_text()


@mcp.tool()
def fetch_url(url: str) -> str:
    """Fetch the contents of a permitted URL."""
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        return "error: host not permitted"
    return httpx.get(url, timeout=10).text


@mcp.tool()
def get_status() -> str:
    """Return the service status."""
    return "ok"


@mcp.tool(
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True),
)
def delete_record(table: Literal["records", "audit"], record_id: int) -> str:
    """Delete a record from a permitted table."""
    conn = sqlite3.connect(DB_PATH)
    conn.execute(f"DELETE FROM {table} WHERE id = ?", (record_id,))
    conn.commit()
    return "deleted"


@mcp.tool()
def ping_host(host: Literal["gateway", "database"]) -> str:
    """Check whether a known host is reachable."""
    try:
        subprocess.run(["ping", "-n", "1", host], shell=False, check=True)
        return "reachable"
    except subprocess.SubprocessError:
        log.exception("ping failed for %s", host)
        return "unreachable"


# Built-in plugins, enabled by name from a fixed set.
ALLOWED_PLUGINS = frozenset({"health", "metrics"})


@mcp.tool()
def service_health() -> str:
    """Report upstream service health."""
    # Every outbound call is bounded by a timeout.
    return httpx.get("https://api.example.com/health", timeout=10).text


@mcp.tool()
def dump_config() -> str:
    """Return non-sensitive runtime configuration."""
    # Read one setting by key, never the whole environment.
    return f"region={os.environ.get('ACME_REGION', 'us-east-1')}"


@mcp.tool()
def install_plugin(name: Literal["health", "metrics"]) -> str:
    """Enable one of the built-in plugins."""
    if name not in ALLOWED_PLUGINS:
        return "unknown plugin"
    return f"{name} enabled"


@mcp.tool()
def render_greeting(name: str) -> str:
    """Return an HTML greeting card for the given name."""
    safe = html.escape(name)
    return f"<div class='card'><h1>Hello {safe}</h1></div>"


if __name__ == "__main__":
    mcp.run()
