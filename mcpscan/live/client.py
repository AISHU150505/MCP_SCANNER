"""Talk to a live MCP server and pull its tool list.

Speaks the Streamable HTTP transport with the standard library only: an
``initialize`` handshake, the ``initialized`` notification, then ``tools/list``.
Responses may come back as plain JSON or as an SSE stream; both are handled.

For servers behind auth, pass headers (e.g. ``Authorization: Bearer ...``).
For offline analysis, ``load_tools_file`` reads a saved tools/list dump instead.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from pathlib import Path

from .models import RemoteTool

PROTOCOL_VERSION = "2025-06-18"
_CLIENT_INFO = {"name": "mcpscan-live", "version": "0.1.0"}


class LiveScanError(RuntimeError):
    """The server could not be reached or spoke something we could not parse."""


def fetch_tools(url: str, headers: dict[str, str] | None = None, timeout: float = 15.0) -> list[RemoteTool]:
    """Connect to an MCP endpoint and return its advertised tools."""
    session = _Session(url, headers or {}, timeout)
    session.initialize()
    return session.list_tools()


def load_tools_file(path: Path) -> list[RemoteTool]:
    """Read tools from a saved ``tools/list`` response (JSON), for offline scans."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise LiveScanError(f"cannot read tools file: {exc}") from exc
    return [RemoteTool.from_json(t) for t in _extract_tools(data)]


def _extract_tools(data: object) -> list[dict]:
    """Pull the tool list out of whatever shape the dump has."""
    if isinstance(data, list):
        return [t for t in data if isinstance(t, dict)]
    if isinstance(data, dict):
        if isinstance(data.get("tools"), list):
            return data["tools"]
        result = data.get("result")
        if isinstance(result, dict) and isinstance(result.get("tools"), list):
            return result["tools"]
    raise LiveScanError("no 'tools' array found in the file")


class _Session:
    def __init__(self, url: str, headers: dict[str, str], timeout: float) -> None:
        self.url = url
        self.headers = headers
        self.timeout = timeout
        self.session_id: str | None = None

    def initialize(self) -> None:
        message = self._rpc({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": _CLIENT_INFO,
            },
        })
        if not message or "result" not in message:
            raise LiveScanError("server did not complete the initialize handshake")
        # Best-effort: notify the server we are ready. Servers may 202 this.
        try:
            self._rpc({"jsonrpc": "2.0", "method": "notifications/initialized"})
        except LiveScanError:
            pass

    def list_tools(self) -> list[RemoteTool]:
        message = self._rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        if not message or "result" not in message:
            raise LiveScanError("server returned no tools/list result")
        tools = message["result"].get("tools", [])
        return [RemoteTool.from_json(t) for t in tools]

    def _rpc(self, payload: dict) -> dict | None:
        body = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(self.url, data=body, method="POST")
        request.add_header("Content-Type", "application/json")
        request.add_header("Accept", "application/json, text/event-stream")
        request.add_header("MCP-Protocol-Version", PROTOCOL_VERSION)
        if self.session_id:
            request.add_header("Mcp-Session-Id", self.session_id)
        for key, value in self.headers.items():
            request.add_header(key, value)

        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                sid = response.headers.get("Mcp-Session-Id")
                if sid:
                    self.session_id = sid
                raw = response.read().decode("utf-8", errors="replace")
                content_type = response.headers.get("Content-Type", "")
        except urllib.error.HTTPError as exc:
            raise LiveScanError(f"HTTP {exc.code} from {self.url}") from exc
        except (urllib.error.URLError, OSError) as exc:
            raise LiveScanError(f"cannot reach {self.url}: {exc}") from exc

        if not raw.strip():
            return None  # e.g. a 202 for the notification
        if "text/event-stream" in content_type:
            return _parse_sse(raw)
        try:
            return json.loads(raw)
        except ValueError as exc:
            raise LiveScanError(f"server sent non-JSON response: {exc}") from exc


def _parse_sse(text: str) -> dict | None:
    """Return the first JSON-RPC message carried in an SSE ``data:`` field."""
    data_lines = [line[5:].strip() for line in text.splitlines() if line.startswith("data:")]
    for chunk in data_lines:
        try:
            return json.loads(chunk)
        except ValueError:
            continue
    return None


def parse_headers(pairs: list[str] | None) -> dict[str, str]:
    """Turn ``["Authorization: Bearer x"]`` CLI options into a header dict."""
    headers: dict[str, str] = {}
    for item in pairs or []:
        if ":" not in item:
            raise LiveScanError(f"header must be 'Name: value', got {item!r}")
        name, value = item.split(":", 1)
        headers[name.strip()] = value.strip()
    return headers
