"""Minimal MCP server over Streamable HTTP, for testing `mcpscan live` by IP.

It speaks just enough of the protocol for the scanner: initialize, the
initialized notification, and tools/list. The tools it serves come from a JSON
file (default: the vulnerable fixture next to this script).

    python testbed/live/mock_server.py --host 127.0.0.1 --port 8000
    python -m mcpscan.cli live http://127.0.0.1:8000/mcp

Point --host at 0.0.0.0 to reach it from another machine by this box's IP.
"""

from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

TOOLS: list[dict] = []


class Handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802 - stdlib naming
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length) if length else b""
        try:
            message = json.loads(raw) if raw else {}
        except ValueError:
            message = {}

        method = message.get("method")
        if method == "initialize":
            self._json({
                "jsonrpc": "2.0", "id": message.get("id"),
                "result": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "mock-mcp", "version": "0.1.0"},
                },
            })
        elif method == "tools/list":
            self._json({
                "jsonrpc": "2.0", "id": message.get("id"),
                "result": {"tools": TOOLS},
            })
        elif method and method.startswith("notifications/"):
            self.send_response(202)
            self.end_headers()
        else:
            self._json({
                "jsonrpc": "2.0", "id": message.get("id"),
                "error": {"code": -32601, "message": "method not found"},
            })

    def _json(self, obj: dict) -> None:
        body = json.dumps(obj).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:  # silence request logging
        pass


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument(
        "--tools", default=str(Path(__file__).parent / "vulnerable_tools.json")
    )
    args = parser.parse_args()

    global TOOLS
    data = json.loads(Path(args.tools).read_text(encoding="utf-8"))
    TOOLS = data["tools"] if isinstance(data, dict) else data

    print(f"mock MCP server on http://{args.host}:{args.port}/mcp  ({len(TOOLS)} tools)")
    HTTPServer((args.host, args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
