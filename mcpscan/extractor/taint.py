"""Does a tool parameter reach a dangerous call?

This is deliberately small. It tracks assignment inside a single handler
function and nothing more:

    def read_file(path: str):
        target = path          # target becomes tainted
        return open(target)    # sink sees tainted input  -> finding

What it does NOT do, and what the README says plainly: follow calls into
helper functions. A sink hidden behind ``self._run(cmd)`` is missed. Fixing
that needs a call graph, which is the natural next version.
"""

from __future__ import annotations

import ast

from ..core.models import ToolDef
from . import astutils

# Two passes catch chains like ``a = param; b = a; sink(b)``. Beyond that the
# extra precision is not worth the cost for a prototype.
_PROPAGATION_PASSES = 3

""""Does agent input reach a dangerous call?" That's it.

"""




class TaintTracker:
    """Names inside one handler that carry agent-controlled input."""

    def __init__(self, tool: ToolDef) -> None:

        """__init__(self, tool) — start tracking
        Input: A ToolDef
        Output: A ready tracker with self.tainted populated
    """
        self.tool = tool
        self.tainted: set[str] = set(tool.param_names)
        self._propagate(tool.node)



        """
        A variable is tainted when its value comes from a tool parameter —
          meaning the AI agent decides what goes into it.

        Why it matters
        @mcp.tool()
        def run_command(cmd: str):
            os.system(cmd)
        The agent calls this tool and passes cmd = "rm -rf /". The agent chose that value. The server blindly runs it. That's the danger.

        cmd is tainted because the agent controls it.
        
        """




    """
        _propagate(self, func) — follow assignments
        Input: The function's AST
        Output: Grows self.tainted

        Walks every assignment. If the right side uses a tainted name, the left side becomes tainted.

        def handler(cmd: str):         # tainted = {"cmd"}
            a = cmd                    # cmd is tainted → a is tainted now
            b = a                      # a is tainted → b is tainted now
            c = "hello"                # "hello" has no tainted name → skip
        Pass	Finds	tainted set
        start	—	{"cmd"}
        pass 1	a = cmd	{"cmd", "a"}
        pass 2	b = a	{"cmd", "a", "b"}
        pass 3	nothing new	stops early
        Handles two assignment shapes:

        a = cmd → regular assignment
        a: str = cmd → annotated assignment
    
    
    """
    def _propagate(self, func: ast.AST) -> None:
        for _ in range(_PROPAGATION_PASSES):
            before = set(self.tainted)
            for node in ast.walk(func):
                if isinstance(node, ast.Assign) and self.is_tainted(node.value):
                    for target in node.targets:
                        self.tainted |= _bound_names(target)
                elif isinstance(node, ast.AnnAssign) and node.value is not None:
                    if self.is_tainted(node.value):
                        self.tainted |= _bound_names(node.target)
            if self.tainted == before:
                break



    """
    is_tainted(self, node) — does this expression use agent input?
        Input: An AST expression
        Output: True or False

        Gets all variable names in the expression, checks if any overlap with the tainted set.

        # tainted = {"cmd", "a"}

        is_tainted( cmd )           → True    ("cmd" is in tainted set)
        is_tainted( a + "x" )       → True    ("a" is in tainted set)
        is_tainted( "hello" )       → False   (no variables)
    
    """                
    def is_tainted(self, node: ast.AST | None) -> bool:
        """True when the expression reads agent-controlled input."""
        if node is None:
            return False
        return bool(astutils.names_in(node) & self.tainted)





    """
    sources(self, node) — which original params reach here?
    Input: An AST expression
    Output: Set of original parameter names

    Same as is_tainted but checks only against the original parameters, not intermediate variables.


"""
    def sources(self, node: ast.AST) -> set[str]:
        """Which of the tool's own parameters this expression traces back to."""
        return astutils.names_in(node) & self.tool.param_names




    """
    tainted_args(self, call) — does this function call receive agent input?
    Input: An ast.Call node
    Output: True if any argument is tainted

    Collects all arguments (positional + keyword), checks each.

    # tainted = {"cmd"}

    os.system(cmd)                → True   (cmd is tainted)
    os.system("ls")               → False  (literal string, not tainted)
    subprocess.run(cmd, shell=True) → True (cmd is tainted, shell=True is not, but any=True)
    
    """
    def tainted_args(self, call: ast.Call) -> bool:
        """True when any argument of the call carries tainted input."""
        parts = [*call.args, *(kw.value for kw in call.keywords)]
        return any(self.is_tainted(part) for part in parts)






    """constrained_only(self, node) — are all params here safe types?
    Input: An AST expression
    Output: True if every parameter reaching it is Literal/int/Enum

"""
    def constrained_only(self, node: ast.AST) -> bool:
        """True when every parameter reaching here is type-constrained.

        A ``Literal["records", "audit"]`` interpolated into SQL is not an
        injection, and flagging it would be a false positive. This is what
        keeps the secure fixture clean.
        """
        params = [self.tool.param(name) for name in self.sources(node)]
        real = [p for p in params if p is not None]
        return bool(real) and all(p.is_constrained for p in real)


"""



_bound_names(target) — what names are on the left side of =?
Input: The left side of an assignment
Output: Set of variable names

x = value              → {"x"}
a, b = value           → {"a", "b"}
(a, (b, c)) = value    → {"a", "b", "c"}
Used by _propagate — when it finds a tainted assignment, it needs to know what names on the left become tainted.


"""

def _bound_names(target: ast.expr) -> set[str]:
    """Names assigned by an assignment target, including tuple unpacking."""
    names = set()
    for node in ast.walk(target):
        if isinstance(node, ast.Name):
            names.add(node.id)
    return names
