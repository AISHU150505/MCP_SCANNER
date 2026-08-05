"""Data models for the live (remote endpoint) scanner.

Unlike the static scanner, this side never sees handler source. All it has is
what the server advertises over the wire: each tool's name, description, input
schema and annotations. These models wrap that metadata.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..core.severity import Severity

# Names that mean the tool changes state (shared idea with the static scanner).
MUTATION_WORDS = {
    "delete", "remove", "drop", "purge", "truncate", "update",
    "write", "modify", "transfer", "send", "revoke", "reset",
}


@dataclass
class RemoteParam:
    """One input parameter, as described by the tool's JSON schema."""

    name: str
    spec: dict
    required: bool = False

    @property
    def is_constrained(self) -> bool:
        """True when the schema bounds what the agent may send.

        A free-form ``{"type": "string"}`` is unconstrained. An enum, a const,
        a numeric/boolean type, or a string with maxLength/pattern/format is
        constrained.
        """
        spec = self.spec
        if not isinstance(spec, dict):
            return False
        if "enum" in spec or "const" in spec:
            return True
        kind = spec.get("type")
        if kind in ("integer", "number", "boolean"):
            return True
        if kind == "string" and any(k in spec for k in ("maxLength", "pattern", "format")):
            return True
        return False


@dataclass
class RemoteTool:
    """A tool as returned by an MCP server's ``tools/list``."""

    name: str
    description: str
    input_schema: dict = field(default_factory=dict)
    annotations: dict = field(default_factory=dict)

    @classmethod
    def from_json(cls, data: dict) -> "RemoteTool":
        return cls(
            name=data.get("name", ""),
            description=(data.get("description") or ""),
            input_schema=data.get("inputSchema") or data.get("input_schema") or {},
            annotations=data.get("annotations") or {},
        )

    @property
    def params(self) -> list[RemoteParam]:
        props = self.input_schema.get("properties", {})
        required = set(self.input_schema.get("required", []))
        return [RemoteParam(name, spec or {}, name in required) for name, spec in props.items()]

    @property
    def is_destructive_by_name(self) -> bool:
        words = set(re.split(r"[^a-z]+", self.name.lower()))
        return bool(words & MUTATION_WORDS)


@dataclass
class RemoteFinding:
    rule_id: str
    title: str
    severity: Severity
    owasp: str
    cwe: str
    tool: str | None
    evidence: str
    remediation: str


@dataclass
class RemoteReport:
    target: str
    tools: list[RemoteTool]
    findings: list[RemoteFinding]
    risk_score: int

    @property
    def worst(self) -> Severity | None:
        return min((f.severity for f in self.findings), key=lambda s: s.rank, default=None)

    def count(self, severity: Severity) -> int:
        return sum(1 for f in self.findings if f.severity is severity)
