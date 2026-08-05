"""Data passed between the scanner's stages.

The flow is:

    discovery  ->  list[Path]
    extractor  ->  ModuleContext (one per file, carrying its ToolDefs)
    rules      ->  list[Finding]
    scoring    ->  ScanReport
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path

from .severity import Severity


@dataclass
class Param:
    """
    @mcp.tool()
    def delete_record(target: str, table: Literal["users", "logs"]) -> str:
    The extractor creates two Param objects:

    Param	name	annotation	is_constrained
    first	"target"	"str"	False — the model can pass anything
    second	"table"	"Literal['users', 'logs']"	True — only two values possible
    Why is_constrained matters: Three rules use it.

    MCP-007 flags unconstrained params on destructive tools → target: str gets flagged
    MCP-003 skips SQL injection if the interpolated param is constrained → f"DELETE FROM {table}" with a Literal is safe, not flagged
    MCP-004 does the same for path traversal
    How it decides: Checks the type annotation string.
 If the head word is int, float, bool, Enum, or Literal → constrained. 
 If it's str or missing → not constrained.
"""

    name: str
    annotation: str | None = None

    @property
    def is_constrained(self) -> bool:
        """True when the type itself limits what the agent can pass.

        A ``Literal[...]``, an ``Enum`` or a numeric type bounds the input.
        A bare ``str`` does not, which is what MCP-007 is about.
        """
        if self.annotation is None:
            return False
        head = self.annotation.split("[")[0].strip()
        return head in _CONSTRAINED_TYPES or "Literal" in self.annotation


_CONSTRAINED_TYPES = {"int", "float", "bool", "Literal", "Enum", "IntEnum", "StrEnum"}


@dataclass
class ToolDef:
    """A tool the server exposes, as declared in source."""

    name: str
    description: str
    params: list[Param]
    file: Path
    line: int
    node: ast.FunctionDef | ast.AsyncFunctionDef
    annotations: dict[str, object] = field(default_factory=dict)

    def param(self, name: str) -> Param | None:
        return next((p for p in self.params if p.name == name), None)

    @property
    def param_names(self) -> set[str]:
        return {p.name for p in self.params}


@dataclass
class Finding:
    """One security issue, anchored to a line of source.
    When rule MCP-001 detects the command injection above, it creates:

"""

    rule_id: str
    title: str
    severity: Severity
    owasp: str
    cwe: str
    file: Path
    line: int
    evidence: str
    remediation: str
    tool: str | None = None

    @property
    def location(self) -> str:
        return f"{self.file}:{self.line}"


@dataclass
class ModuleContext:
    """One parsed source file and everything the rules need to inspect it.
    Rules receive a ModuleContext and walk its tree and tools to look for problems.

"""

    path: Path
    source: str
    tree: ast.Module
    tools: list[ToolDef] = field(default_factory=list)

    @property
    def lines(self) -> list[str]:
        return self.source.splitlines()

    def line_at(self, lineno: int) -> str:
        """Source text at a 1-indexed line, trimmed. Used as finding evidence."""
        lines = self.lines
        if 1 <= lineno <= len(lines):
            return lines[lineno - 1].strip()
        return ""


@dataclass
class ScanReport:
    """The result of a scan."""

    target: Path
    files_scanned: int
    tools: list[ToolDef]
    findings: list[Finding]
    risk_score: int = 0

    @property
    def worst(self) -> Severity | None:
        if not self.findings:
            return None
        return min((f.severity for f in self.findings), key=lambda s: s.rank)

    def count(self, severity: Severity) -> int:
        return sum(1 for f in self.findings if f.severity is severity)



"""
Param  ──belongs to──►  ToolDef  ──belongs to──►  ModuleContext
                                                        │
                                               rules inspect it
                                                        │
                                                        ▼
                                                    Finding
                                                        │
                                              collected into
                                                        │
                                                        ▼
                                                   ScanReport
                                                   
The pipeline creates them left to right: discovery finds files,
 extractor builds ModuleContext (with ToolDefs and Params inside),
   rules produce Findings, and the engine wraps everything into a ScanReport that the CLI renders
"""