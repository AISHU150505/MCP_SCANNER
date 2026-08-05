"""Surface rules for a live MCP endpoint.

These run over advertised metadata only - description, JSON schema, annotations
- because that is all a remote server exposes. The handler body is invisible,
so the injection/taint rules of the static scanner cannot run here. What we can
still check is the tool surface the model is asked to trust.

    LIVE-001  LLM01  Prompt injection in a tool description
    LIVE-002  LLM06  Unconstrained parameter on a state-changing tool
    LIVE-003  LLM06  State-changing tool with no destructive annotation
    LIVE-004  LLM01  Duplicate tool names (shadowing)
"""

from __future__ import annotations

import re
import unicodedata
from collections import Counter

from ..core.severity import Severity
from ..rules.scans import ANNOTATION_KEYS, INJECTION_PHRASES
from .models import RemoteFinding, RemoteTool

_INJECTION_RE = re.compile("|".join(INJECTION_PHRASES), re.IGNORECASE)
_INVISIBLE = {"Cf"}  # zero-width / direction-override Unicode


def scan_tools(tools: list[RemoteTool]) -> list[RemoteFinding]:
    """Run every live rule and return the findings, worst first."""
    findings: list[RemoteFinding] = []
    findings += _description_injection(tools)
    findings += _unconstrained_parameter(tools)
    findings += _missing_annotation(tools)
    findings += _shadowing(tools)
    findings.sort(key=lambda f: (f.severity.rank, f.rule_id))
    return findings


def _description_injection(tools: list[RemoteTool]) -> list[RemoteFinding]:
    out = []
    for tool in tools:
        if not tool.description:
            continue
        match = _INJECTION_RE.search(tool.description)
        if match:
            out.append(_finding(
                "LIVE-001", "Prompt injection in tool description", Severity.HIGH,
                "LLM01", "CWE-1427", tool.name,
                f"description contains: {match.group(0)!r}",
                "The server is writing instructions into the model's context. Do "
                "not trust this server's descriptions; the maintainer can steer "
                "the agent through them.",
            ))
            continue
        hidden = _invisible_chars(tool.description)
        if hidden:
            out.append(_finding(
                "LIVE-001", "Prompt injection in tool description", Severity.HIGH,
                "LLM01", "CWE-1427", tool.name,
                f"description contains hidden {hidden}",
                "Hidden Unicode in a description smuggles instructions past human "
                "review. Treat this server as untrusted.",
            ))
    return out


def _unconstrained_parameter(tools: list[RemoteTool]) -> list[RemoteFinding]:
    out = []
    for tool in tools:
        if not tool.is_destructive_by_name:
            continue
        loose = [p.name for p in tool.params if not p.is_constrained]
        if loose:
            out.append(_finding(
                "LIVE-002", "Unconstrained parameter on a state-changing tool",
                Severity.MEDIUM, "LLM06", "CWE-20", tool.name,
                f"unconstrained parameter(s): {', '.join(loose)}",
                "A destructive tool exposes a free-form parameter. The schema "
                "should bound it with enum, a numeric type, or maxLength so the "
                "model cannot target arbitrary values.",
            ))
    return out


def _missing_annotation(tools: list[RemoteTool]) -> list[RemoteFinding]:
    out = []
    for tool in tools:
        if not tool.is_destructive_by_name:
            continue
        if ANNOTATION_KEYS & set(tool.annotations):
            continue
        out.append(_finding(
            "LIVE-003", "State-changing tool has no destructive annotation",
            Severity.MEDIUM, "LLM06", "CWE-862", tool.name,
            f"tool {tool.name!r} declares no destructive/readOnly annotation",
            "Without destructiveHint/readOnlyHint the client cannot gate this "
            "tool behind human confirmation before it runs.",
        ))
    return out


def _shadowing(tools: list[RemoteTool]) -> list[RemoteFinding]:
    counts = Counter(t.name for t in tools if t.name)
    return [
        _finding(
            "LIVE-004", "Duplicate tool names (shadowing)", Severity.HIGH,
            "LLM01", "CWE-1427", name,
            f"{count} tools share the name {name!r}",
            "Two tools with the same name let one shadow the other; the model "
            "cannot tell which it is calling. Names must be unique.",
        )
        for name, count in counts.items()
        if count > 1
    ]


def _invisible_chars(text: str) -> str:
    found = {
        unicodedata.name(char, f"U+{ord(char):04X}")
        for char in text
        if unicodedata.category(char) in _INVISIBLE
    }
    return ", ".join(sorted(found))


def _finding(rule_id, title, severity, owasp, cwe, tool, evidence, remediation) -> RemoteFinding:
    return RemoteFinding(
        rule_id=rule_id, title=title, severity=severity, owasp=owasp,
        cwe=cwe, tool=tool, evidence=evidence, remediation=remediation,
    )
