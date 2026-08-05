"""Small AST helpers shared by the extractor and the rules."""

from __future__ import annotations

import ast
from typing import Iterator

"""Job: Utility functions for reading Python's syntax tree. 
Used by both tools.py and taint.py, and also by the rules.
Python's ast module turns source code into a tree of nodes. 
This file provides shortcuts to ask common questions about those nodes:
"""


#all_name — "what function is being called?"

# os.system(cmd)       → "os.system"
# eval(expression)     → "eval"
# requests.get(url)    → "requests.get"
# Rules use this to check if a dangerous function is being called.



def call_name(node: ast.Call) -> str:
    """Dotted name of the callable, e.g. ``os.system`` or ``eval``.

    Returns "" when the callable is not a plain name or attribute chain.
    """
    return _dotted(node.func)


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""

#iter_calls — "find every function call inside this block of code"
#Rules use this to loop through all calls in a tool handler looking for dangerous ones.
def iter_calls(node: ast.AST) -> Iterator[ast.Call]:
    """Every call expression inside ``node``."""
    for child in ast.walk(node):
        if isinstance(child, ast.Call):
            yield child

"""Question it answers: "What value was passed for this keyword argument?"

Input: A ast.Call node + the keyword name as a string
Output: The AST node of the value, or None if that keyword wasn't used

Example:

subprocess.run(cmd, shell=True, timeout=30)
keyword(call, "shell")   → the AST node for True
keyword(call, "timeout") → the AST node for 30
keyword(call, "cwd")     → None (not passed)
How it works: Loops through the call's keyword list, returns the value when the name matches.

"""
def keyword(node: ast.Call, name: str) -> ast.expr | None:
    """The value of a keyword argument, or None."""
    for kw in node.keywords:
        if kw.arg == name:
            return kw.value
    return None


def is_true(node: ast.expr | None) -> bool:
    """True when the node is the literal ``True``."""
    return isinstance(node, ast.Constant) and node.value is True

"""
Question it answers: "What's the actual Python value of this constant?"

Input: An AST node (or None)
Output: The Python value, or None if it's not a literal

How it works: Uses Python's built-in ast.literal_eval which safely evaluates constants.
literal(node_for_"hello")          → "hello"
literal(node_for_42)               → 42
literal(node_for_True)             → True
literal(node_for_["a","b"])        → ["a", "b"]
literal(node_for_variable_x)       → None  (not a literal)
literal(node_for_function_call)    → None  (not a literal)
literal(None)                      → None

"""
def literal(node: ast.expr | None) -> object | None:
    """The Python value of a literal node, or None if it is not one."""
    if node is None:
        return None
    try:
        return ast.literal_eval(node)
    except (ValueError, SyntaxError):
        return None

"""Question it answers: "Turn this AST node back into a code string"

Input: An AST node (or None)
Output: The code as a string, or None

How it works: Uses Python's ast.unparse which reconstructs source code from a tree node.
"""
def unparse(node: ast.AST | None) -> str | None:
    if node is None:
        return None
    try:
        return ast.unparse(node)
    except Exception:  # pragma: no cover - unparse is total in 3.10+
        return None

"""Question it answers: "What variable names are read in this expression?"

Input: Any AST node
Output: A set of variable name strings
"""
def names_in(node: ast.AST) -> set[str]:
    """Every identifier read inside an expression."""
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}





"""Question it answers: "Is this expression assembling a string from parts?"

Input: An AST expression node
Output: True or False

Checks four patterns:

# 1. f-string → ast.JoinedStr
f"SELECT * WHERE id={user_id}"           → True

# 2. + concatenation → ast.BinOp with ast.Add
"SELECT * WHERE id=" + user_id           → True

# 3. % formatting → ast.BinOp with ast.Mod
"SELECT * WHERE id=%s" % user_id         → True

# 4. .format() or .join() → ast.Call with those method names
"SELECT * WHERE id={}".format(user_id)   → True

# None of the above
"SELECT * WHERE id=?"                    → False (fixed string, no parts)
cursor.execute(query)                    → False (variable, but not building)
Who uses it: Rule MCP-003 (SQL injection). The rule only fires when the first argument to .execute() is built from parts and uses tainted input.
 A parameterised query like execute("... WHERE id=?", (val,)) has a fixed first argument, so is_string_building returns False and the rule skips it."""

def is_string_building(node: ast.expr) -> bool:
    """True when the expression builds a string from parts.

    Covers f-strings, ``+`` concatenation, ``%`` formatting and ``.format()``,
    which is how SQL and shell strings usually get built by hand.
    """
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(node, ast.Call):
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr in {"format", "join"}:
            return True
    return False










"""
Function	        One-line purpose	                    Main user
call_name	        Get function name from a call	        All injection rules
iter_calls	        Find every function call in a block	    All injection rules
keyword	            Read a keyword argument value	        MCP-001, tools.py
is_true	            Is this literally True?	                MCP-001 (shell=True check)
literal	            Get Python value from a constant	    tools.py (decorator args)
unparse	            AST node back to code string	        tools.py (type annotations)
names_in	        What variables are used here?	        taint.py
is_string_building	Is this assembling a string?	        MCP-003 (SQL injection)


"""