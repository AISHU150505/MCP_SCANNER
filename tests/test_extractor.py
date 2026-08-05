"""The extractor has to read the decorator shapes people actually write."""
"""What is this file testing?
The extractor's job is to read @mcp.tool decorators and pull out the tool name, description, and parameters.

People write @mcp.tool in many different ways. This file tests: can the extractor handle all of them?


"""
import ast
from pathlib import Path

import pytest

from mcpscan.discovery import find_python_files, looks_like_mcp_server
from mcpscan.engine import NoServerFound, scan
from mcpscan.extractor.tools import extract_tools

SOURCE = '''
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

mcp = FastMCP("demo")

@mcp.tool()
def plain(a: str) -> str:
    """Docstring description."""

@mcp.tool
def bare_decorator(a: int) -> str:
    """No parentheses."""

@mcp.tool(name="renamed", description="From the decorator.")
def original_name(a: str) -> str:
    """Docstring that the decorator overrides."""

@mcp.tool(annotations=ToolAnnotations(destructiveHint=True, readOnlyHint=False))
def annotated(a: str) -> str:
    """Annotated."""

@mcp.tool()
async def async_tool(ctx, a: str) -> str:
    """Async, with an implicit context parameter."""

def not_a_tool(a: str) -> str:
    """Undecorated."""
'''


@pytest.fixture(scope="module")
def tools():
    return extract_tools(ast.parse(SOURCE), Path("demo.py"))


def test_finds_only_decorated_functions(tools):
    assert "not_a_tool" not in {t.name for t in tools}
    assert len(tools) == 5


def test_decorator_without_parentheses_is_recognised(tools):
    assert "bare_decorator" in {t.name for t in tools}
"""Some developers forget the parentheses. The extractor must still detect it.

"""

def test_decorator_name_overrides_function_name(tools):
    assert "renamed" in {t.name for t in tools}
    assert "original_name" not in {t.name for t in tools}
"""Expected tool name: "renamed"     ← decorator wins
Not: "original_name"              ← function name loses
"""

def test_decorator_description_overrides_docstring(tools):
    tool = next(t for t in tools if t.name == "renamed")
    assert tool.description == "From the decorator."
"""Expected description: "From the decorator."   ← decorator wins
Not: "Docstring that the decorator overrides."
"""

def test_docstring_is_used_when_no_description_given(tools):
    tool = next(t for t in tools if t.name == "plain")
    assert tool.description == "Docstring description."

"""Expected description: "Docstring description."   ← fallback to docstring
"""



def test_tool_annotations_are_read(tools):
    tool = next(t for t in tools if t.name == "annotated")
    assert tool.annotations == {"destructiveHint": True, "readOnlyHint": False}
"""The extractor must read the hints out of ToolAnnotations(...).

"""

def test_implicit_context_parameter_is_not_agent_facing(tools):
    tool = next(t for t in tools if t.name == "async_tool")
    assert tool.param_names == {"a"}
"""ctx is added by the MCP framework, not sent by the AI agent. Rules should not treat it as agent-controlled input.

"""

def test_parameter_constraint_detection(tools):
    assert not next(t for t in tools if t.name == "plain").params[0].is_constrained
    assert next(t for t in tools if t.name == "bare_decorator").params[0].is_constrained

"""Constrained params prevent false positives — if the agent can only send an integer, it can't inject a malicious string.

"""



def test_non_mcp_directory_is_not_reported_as_clean(tmp_path):
    (tmp_path / "util.py").write_text("def helper():\n    return 1\n")
    assert not looks_like_mcp_server(find_python_files(tmp_path))
    with pytest.raises(NoServerFound):
        scan(tmp_path)
#A folder with plain Python (no MCP import) must raise an error — not silently say "clean".



def test_sdk_import_without_any_tools_is_not_reported_as_clean(tmp_path):
    """Zero findings over zero tools is not a safety signal."""
    (tmp_path / "server.py").write_text(
        "from mcp.server.fastmcp import FastMCP\n\nmcp = FastMCP('empty')\n"
    )
    with pytest.raises(NoServerFound):
        scan(tmp_path)
#Has the MCP import but no tools. Must still raise an error — zero findings over zero tools is not a safety signal.



def test_vendored_directories_are_skipped(tmp_path):
    (tmp_path / "server.py").write_text("from mcp.server.fastmcp import FastMCP\n")
    vendored = tmp_path / "node_modules" / "pkg"
    vendored.mkdir(parents=True)
    (vendored / "thing.py").write_text("x = 1\n")

    found = find_python_files(tmp_path)
    assert [p.name for p in found] == ["server.py"]
#The node_modules folder contains third-party packages, not the server's own code. Must be skipped.

