"""Turn a source file into the list of tools the server exposes.

Recognises the FastMCP decorator pattern, in all the shapes people write it:
Takes a .py file, finds every @mcp.tool() function in it, 
and extracts the name, description, parameters, and annotations from each one.



    @mcp.tool()
    @mcp.tool
    @mcp.tool(name="lookup", description="...")
    @mcp.tool(annotations=ToolAnnotations(destructiveHint=True))
    @server.tool()
"""

from __future__ import annotations

import ast
from pathlib import Path

from ..core.models import ModuleContext, Param, ToolDef
from . import astutils

# Decorator attribute names that register a tool.
TOOL_DECORATORS = {"tool", "add_tool"}

# Parameters that belong to the framework, not to the agent-facing schema.
IMPLICIT_PARAMS = {"self", "cls", "ctx", "context"}

"""
Input: A file path like Path("server.py")
Output: A ModuleContext (the file bundled with its tools), or None if the file can't be read

What it does:

Read the file as text
Parse it into an AST tree
If either step fails (file missing, syntax error) → return None, don't crash
Call extract_tools to find the tools
Bundle everything into a ModuleContext and return it
parse_module(Path("server.py"))
→ ModuleContext(path=server.py, source="...", tree=<AST>, tools=[ToolDef, ToolDef, ...])

parse_module(Path("broken_file.py"))  # has syntax errors
→ None
Who calls it: engine.py calls this for every .py file that discovery found

"""
def parse_module(path: Path) -> ModuleContext | None:
    """Read and parse one file. Returns None if it will not compile."""
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(source, filename=str(path))
    except (OSError, SyntaxError):
        return None

    ctx = ModuleContext(path=path, source=source, tree=tree)
    ctx.tools = extract_tools(tree, path)
    return ctx

"""Input: The AST tree of a file + its path
Output: A list of ToolDef objects

What it does:

Walk every node in the AST
Skip anything that isn't a function (def or async def)
For each function, check if it has a tool decorator
If yes → build a ToolDef from it

"""
def extract_tools(tree: ast.Module, path: Path) -> list[ToolDef]:
    """Every decorated tool handler in the module."""
    tools = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        decorator = _tool_decorator(node)
        if decorator is None:
            continue
        tools.append(_build_tool(node, decorator, path))
    return tools


"""_tool_decorator(node) — does this function have @mcp.tool?
Input: A function from the AST (a def or async def)
Output: The decorator node if found, None if not

What it does
Every function can have zero or more decorators (the @something lines above it).
 This function loops through them and checks: is any of them .tool or .add_tool?

"""

def _tool_decorator(node: ast.FunctionDef | ast.AsyncFunctionDef) -> ast.expr | None:
    """The ``@mcp.tool`` decorator on this function, if it has one."""
    for dec in node.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if isinstance(target, ast.Attribute) and target.attr in TOOL_DECORATORS:
            return dec
    return None

"""

@mcp.tool(name="lookup", description="Find a user")
def find_user(user_id: str, ctx) -> str:
    return db.get(user_id)
    Input 1: node (the function node)

    The AST representation of the def find_user(...) block. It contains:

    node.name → "find_user" (the function name)
    node.args → the parameters (user_id: str, ctx)
    node.body → the function body (the docstring + return db.get(...))
    node.lineno → 2 (line number in the file)
    node.decorator_list → the @mcp.tool(...) above it
    Input 2: decorator (the decorator node)

    The AST representation of @mcp.tool(name="lookup", description="Find a user"). It contains:

    The keyword name= with value "lookup"
    The keyword description= with value "Find a user"
    Input 3: path (the file path)

    Simply Path("server.py") — which file this came from.

    The output
    One ToolDef object:

    ToolDef(
        name         = "lookup"              ← from decorator name=, NOT function name
        description  = "Find a user"         ← from decorator description=, NOT docstring
        params       = [Param("user_id", "str")]   ← ctx filtered out
        file         = Path("server.py")
        line         = 2
        node         = <the full function AST>
        annotations  = {}                    ← no annotations= in decorator
    )
    Where each field comes from
    Field	First choice (decorator)	Fallback (function)	This example
    name	name="lookup"	find_user	"lookup" (decorator wins)
    description	description="Find a user"	the docstring	"Find a user" (decorator wins)
    params	—	function args minus ctx/self	[Param("user_id", "str")]
    annotations	annotations=ToolAnnotations(...)	{}	{} (none given)
    file	—	passed in	Path("server.py")
    line	—	node.lineno	2
    node	—	the function AST	the whole tree


Second example — no overrides
    @mcp.tool()
    def run_command(cmd: str) -> str:
        return subprocess.check_output(cmd, shell=True)
    Decorator has no name= or description=, so fallbacks are used:

    ToolDef(
        name         = "run_command"                ← fallback to function name
        description  = "Run a maintenance command." ← fallback to docstring
        params       = [Param("cmd", "str")]
        file         = Path("server.py")
        line         = 1
        node         = <AST>
        annotations  = {}
)



"""
def _build_tool(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    decorator: ast.expr,
    path: Path,
) -> ToolDef:
    overrides = _decorator_kwargs(decorator)
    return ToolDef(
        name=overrides.get("name") or node.name,
        description=overrides.get("description") or ast.get_docstring(node) or "",
        params=_params(node),
        file=path,
        line=node.lineno,
        node=node,
        annotations=overrides.get("annotations", {}),
    )

"""Input: The decorator AST node
Output: A dict of what was passed

Takes @mcp.tool(name="lookup", description="Find a user") and returns:

{"name": "lookup", "description": "Find a user"}


Examples:

Decorator	Output
@mcp.tool(name="lookup", description="Find")	{"name": "lookup", "description": "Find"}
@mcp.tool(name="lookup")	{"name": "lookup"}
@mcp.tool()	{}
@mcp.tool	{} (not a Call, no parentheses)
@mcp.tool(annotations=ToolAnnotations(destructiveHint=True))	{"annotations": {"destructiveHint": True}}




"""
def _decorator_kwargs(decorator: ast.expr) -> dict:
    """Read ``name=``, ``description=`` and ``annotations=`` off the decorator."""
    if not isinstance(decorator, ast.Call):
        return {}

    result: dict = {}
    for field in ("name", "description"):
        value = astutils.literal(astutils.keyword(decorator, field))
        if isinstance(value, str):
            result[field] = value

    annotations = astutils.keyword(decorator, "annotations")
    if annotations is not None:
        result["annotations"] = _tool_annotations(annotations)
    return result

"""
_tool_annotations(node) — read hints like destructiveHint
Input: Whatever was passed to annotations= in the decorator
Output: A dict

Two cases:

# Case 1: ToolAnnotations(...)
@mcp.tool(annotations=ToolAnnotations(destructiveHint=True, readOnlyHint=False))
It's a function call → loop through its keyword args → {"destructiveHint": True, "readOnlyHint": False}

# Case 2: plain dict
@mcp.tool(annotations={"destructiveHint": True})
It's a dict literal → evaluate it directly → {"destructiveHint": True}

# Case 3: a variable
@mcp.tool(annotations=my_var)
Can't read it statically → {}

"""
def _tool_annotations(node: ast.expr) -> dict:
    """Annotations given either as ``ToolAnnotations(...)`` or as a dict."""
    if isinstance(node, ast.Call):
        return {
            kw.arg: astutils.literal(kw.value)
            for kw in node.keywords
            if kw.arg is not None
        }
    value = astutils.literal(node)
    return value if isinstance(value, dict) else {}

"""_params(node) — get the parameters the agent sends
Input: A function node
Output: List of Param objects

def handler(self, ctx, target: str, table: Literal["a", "b"]):
Step 1 — gather all args: [self, ctx, target, table]
Step 2 — drop self and ctx (framework injects these, agent doesn't send them)
Step 3 — for each remaining arg, save name + type annotation as string

Result:

[Param("target", "str"), Param("table", "Literal['a', 'b']")]
Only these two matter to the scanner because only these two carry values the agent controls."""

def _params(node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[Param]:
    """Agent-facing parameters, in declaration order."""
    args = node.args
    declared = [*args.posonlyargs, *args.args, *args.kwonlyargs]
    return [
        Param(name=arg.arg, annotation=astutils.unparse(arg.annotation))
        for arg in declared
        if arg.arg not in IMPLICIT_PARAMS
    ]
