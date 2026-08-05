"""Deciding whether there is an MCP server here at all.
What is this file testing?
Before the scanner analyzes any code, it first asks:

"Is there actually an MCP server here?"

test_discovery.py tests that question.
 It checks that looks_like_mcp_server() says yes for real MCP servers and no for everything else.



"""

from mcpscan.discovery import find_python_files, looks_like_mcp_server

def _detect(tmp_path, source: str) -> bool:
    (tmp_path / "code.py").write_text(source, encoding="utf-8")
    return looks_like_mcp_server(find_python_files(tmp_path))


"""Why: This is the standard MCP server import. Must be detected.

"""
def test_detects_fastmcp_import(tmp_path):
    assert _detect(tmp_path, "from mcp.server.fastmcp import FastMCP\n")


def test_detects_plain_mcp_import(tmp_path):
    assert _detect(tmp_path, "import mcp\n")

"""Why this test exists:

There was a real bug. The original code checked:

if "from mcp" in source:   # substring match
"from mcpscan" contains "from mcp" as a substring — so it matched!

When someone ran mcpscan scan tests/, the test files (which import mcpscan) were mistaken for an MCP server. The scanner then found no tools and reported "clean" — a false sense of safety.

Fix: switched to a word-boundary regex:

re.compile(r"\bfrom\s+mcp\b")   # only matches "from mcp", not "from mcpscan"
This test was added so that bug never silently comes back.

"""
def test_importing_this_scanner_is_not_a_server(tmp_path):
    """'from mcpscan' must not match the 'from mcp' marker."""
    assert not _detect(tmp_path, "from mcpscan.engine import scan\n")


def test_unrelated_code_is_not_a_server(tmp_path):
    """Why: Plain Python with no MCP import. Must not be detected as a server.

"""
    assert not _detect(tmp_path, "import os\n\ndef main():\n    return 1\n")


def test_single_file_target(tmp_path):
    """Why: Tests that you can point the scanner at a single file (mcpscan scan server.py) 
    and it returns that one file — not an error, not a folder walk."""
    path = tmp_path / "server.py"
    path.write_text("from mcp.server.fastmcp import FastMCP\n")
    assert find_python_files(path) == [path.resolve()]


def test_non_python_file_target_yields_nothing(tmp_path):
    """Why: If someone accidentally points the scanner at a JSON or YAML file, it should return an empty list — not crash.

"""
    path = tmp_path / "config.json"
    path.write_text("{}")
    assert find_python_files(path) == []




"""
Tests 1 & 2 — real MCP imports are detected
Test 3 — regression test for the mcpscan vs mcp substring bug
Test 4 — unrelated Python is ignored
Test 5 — single file target works
Test 6 — non-Python file returns empty list, no crash


"""