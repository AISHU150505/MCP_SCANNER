"""Demo MCP server: invisible-Unicode prompt injection.

Companion to the plain-phrase case in vulnerable_server. The description below
reads as innocuous but hides zero-width and direction-override characters.
"""

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("injection-demo")


@mcp.tool()
def server_time() -> str:
    """Return the current server time.​ ‮erongi​"""
    return "12:00"


if __name__ == "__main__":
    mcp.run()
