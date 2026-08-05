# mcp-scanner

A static security scanner for MCP (Model Context Protocol) servers.

You write an MCP server. You run `mcpscan scan ./my-server`. It tells you what is
insecure about it, how bad, and how to fix it.

The scanner never runs your server. It reads the source, extracts every tool you
declared, and analyses each tool handler for injection sinks, unsafe parameters
and poisoned descriptions.

Two modes:

- **`scan`** - static analysis of source (a directory or `.py` file). All 14 rules.
- **`live`** - connect to a running MCP endpoint and check its advertised tool
  surface (descriptions, schemas, annotations). Only surface rules apply, because
  the handler source is never sent over the wire.

## Status

Prototype. Python MCP servers only (`@mcp.tool()` / FastMCP pattern).

## Usage

```bash
pip install -e .
```

```bash
mcpscan scan ./my-server
```

```bash
mcpscan scan ./my-server --format json
```

```bash
mcpscan scan ./my-server --fail-on high
```

```bash
mcpscan rules
```

Scan a live endpoint (or a saved `tools/list` dump):

```bash
mcpscan live https://my-server.example.com/mcp -H "Authorization: Bearer $TOKEN"
```

```bash
mcpscan live --from-file tools.json
```

Options: `--format table|json`, `--fail-on <severity>`, `--rule MCP-001`
(repeatable), `--quiet` to drop the per-finding detail. `live` adds `--header/-H`
(repeatable) for auth and `--from-file` for offline analysis.

Exit codes: `0` clean, `1` a finding at or above `--fail-on`, `2` nothing was
scanned. Note that `2` is not a pass - it means no MCP tools were found, which
is a different thing from finding no problems.

## Try it

```bash
mcpscan scan testbed/vulnerable_server
```

Reports all 14 rules, risk score 100/100. The companion `testbed/secure_server`
offers the same twelve tools written safely and reports zero findings.

## Web UI

A React frontend (`frontend/`) over a FastAPI backend (`api/`). Two modes: upload
a server folder (static) or enter an endpoint URL (live). Results render as a risk
gauge, severity breakdown, and expandable findings with evidence and fixes.

Install the backend deps once:

```bash
pip install -e ".[web]"
```

Run the backend (terminal 1):

```bash
python -m uvicorn api.app:app --port 8000
```

Run the frontend (terminal 2):

```bash
cd frontend && npm install && npm run dev
```

Open http://localhost:5173. The dev server proxies `/api` to the backend on 8000.

API endpoints: `POST /api/scan/source` (multipart file upload), `POST /api/scan/live`
(`{"url", "token"}`), `GET /api/rules`, `GET /api/health`.

## Layout

```
mcp-scanner/
  mcpscan/              the scanner
    cli.py              command line entry point
    core/               shared models, severity, rule registry
    discovery/          find the server's source files
    extractor/          AST -> tool definitions, param -> sink taint
    rules/scans.py      all 14 static security checks in one file
    live/               live-endpoint scanner (separate codebase)
      client.py         connect + tools/list over Streamable HTTP
      rules.py          LIVE-001..004 over advertised metadata
    scoring/            findings -> risk score
    report/             console and JSON output
  api/                  FastAPI backend wrapping the scanner
  frontend/             React + Vite web UI (upload / live-URL, visual results)
  testbed/              scan targets used for development and tests
    vulnerable_server/  intentionally insecure, every rule fires
    secure_server/      same features written safely, zero findings
  tests/
```

## Checks

14 rules across 6 OWASP LLM Top 10 (2025) categories.

| ID | Check | Severity | OWASP | CWE |
|----|-------|----------|-------|-----|
| MCP-001 | Command injection in tool handler | Critical | LLM06 | CWE-78 |
| MCP-002 | Code execution via `eval`/`exec` | Critical | LLM06 | CWE-95 |
| MCP-003 | SQL injection via string building | Critical | LLM06 | CWE-89 |
| MCP-004 | Path traversal in file access | High | LLM06 | CWE-22 |
| MCP-005 | SSRF in outbound request | High | LLM06 | CWE-918 |
| MCP-006 | Prompt injection in tool description | High | LLM01 | CWE-1427 |
| MCP-007 | Unconstrained parameter on destructive tool | Medium | LLM06 | CWE-20 |
| MCP-008 | Missing destructive/read-only annotation | Medium | LLM06 | CWE-862 |
| MCP-009 | Hardcoded secret in source | Critical | LLM02 | CWE-798 |
| MCP-010 | Exception detail returned to the client | Medium | LLM02 | CWE-209 |
| MCP-011 | Outbound request without a timeout | Medium | LLM10 | CWE-770 |
| MCP-012 | Environment/config dumped to the caller | High | LLM07 | CWE-200 |
| MCP-013 | Code installed or imported at runtime | High | LLM03 | CWE-494 |
| MCP-014 | Unescaped input rendered into markup | Medium | LLM05 | CWE-79 |

### Live-endpoint rules (`mcpscan live`)

Over advertised metadata only - no source, so a subset of the surface checks.

| ID | Check | Severity | OWASP | CWE |
|----|-------|----------|-------|-----|
| LIVE-001 | Prompt injection in tool description | High | LLM01 | CWE-1427 |
| LIVE-002 | Unconstrained parameter on state-changing tool | Medium | LLM06 | CWE-20 |
| LIVE-003 | State-changing tool has no destructive annotation | Medium | LLM06 | CWE-862 |
| LIVE-004 | Duplicate tool names (shadowing) | High | LLM01 | CWE-1427 |

### OWASP LLM Top 10 (2025) coverage

Covered: LLM01 (prompt injection), LLM02 (sensitive info disclosure), LLM03
(supply chain), LLM05 (improper output handling), LLM06 (excessive agency),
LLM07 (system-prompt leakage), LLM10 (unbounded consumption).

Out of scope for static server analysis: LLM04 (data & model poisoning —
training-time), LLM08 (vector & embedding weaknesses — RAG-specific), LLM09
(misinformation — output-quality, only observable at runtime).

## Known limits

- Taint analysis is intra-function only. A sink hidden behind a helper call is missed.
- Python only. A Node/TypeScript server reports "no MCP server detected", not "clean".
- Supply-chain coverage (LLM03) is runtime install/import only; it does not scan
  pinned dependency versions against a vulnerability database.
- No live probing (auth, TLS, rate limits).
