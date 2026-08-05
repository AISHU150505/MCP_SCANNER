"""The rule registry.

A rule is a function that reads a ``ModuleContext`` and yields ``Finding``s.
Its metadata (id, severity, OWASP mapping, fix advice) lives on the decorator,
so a rule body only has to find the problem and point at a line:

    @rule(
        id="MCP-001",
        title="Command injection in tool handler",
        severity=Severity.CRITICAL,
        owasp="LLM06",
        cwe="CWE-78",
        remediation="Use subprocess.run([...], shell=False) with an allowlist.",
    )
    def command_injection(ctx, meta):
        ...
        yield meta.finding(ctx, line=42, tool="run_command")

Adding a rule means writing one function and importing its module in
``mcpscan.rules``. Nothing else in the scanner changes.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Iterator

from .models import Finding, ModuleContext
from .severity import Severity


@dataclass(frozen=True)
class RuleMeta:
    """Everything about a rule except how it detects the problem."""

    id: str
    title: str
    severity: Severity
    owasp: str
    cwe: str
    remediation: str

    def finding(
        self,
        ctx: ModuleContext,
        line: int,
        tool: str | None = None,
        evidence: str | None = None,
    ) -> Finding:
        """Build a Finding, filling the metadata and the source evidence."""
        return Finding(
            rule_id=self.id,
            title=self.title,
            severity=self.severity,
            owasp=self.owasp,
            cwe=self.cwe,
            file=ctx.path,
            line=line,
            evidence=evidence if evidence is not None else ctx.line_at(line),
            remediation=self.remediation,
            tool=tool,
        )


RuleFn = Callable[[ModuleContext, RuleMeta], Iterator[Finding]]


@dataclass(frozen=True)
class Rule:
    meta: RuleMeta
    fn: RuleFn

    def run(self, ctx: ModuleContext) -> list[Finding]:
        return list(self.fn(ctx, self.meta))


_REGISTRY: dict[str, Rule] = {}


def rule(
    *,
    id: str,
    title: str,
    severity: Severity,
    owasp: str,
    cwe: str,
    remediation: str,
) -> Callable[[RuleFn], RuleFn]:
    """Register a rule. Returns the function unchanged so it stays testable."""

    def decorator(fn: RuleFn) -> RuleFn:
        if id in _REGISTRY:
            raise ValueError(f"duplicate rule id: {id}")
        _REGISTRY[id] = Rule(
            meta=RuleMeta(
                id=id,
                title=title,
                severity=severity,
                owasp=owasp,
                cwe=cwe,
                remediation=remediation,
            ),
            fn=fn,
        )
        return fn

    return decorator


def all_rules() -> list[Rule]:
    """Every registered rule, ordered by id."""
    return [_REGISTRY[key] for key in sorted(_REGISTRY)]


def get_rule(rule_id: str) -> Rule | None:
    return _REGISTRY.get(rule_id.upper())
