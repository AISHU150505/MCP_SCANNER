"""Machine-readable report, for CI and dashboards."""

from __future__ import annotations

import json

from ..core.models import ScanReport
from ..core.owasp import owasp_name
from ..core.severity import Severity
from ..scoring import grade

"""
Input: A ScanReport
Output: A JSON string

to_dict(report) — convert report to a plain dict
Builds a nested dict with three sections:"""


def to_dict(report: ScanReport) -> dict:
    return {
        "target": str(report.target),
        "files_scanned": report.files_scanned,
        "risk_score": report.risk_score,
        "grade": grade(report.risk_score),
        "summary": {
            "tools": len(report.tools),
            "findings": len(report.findings),
            "by_severity": {
                severity.value: report.count(severity)
                for severity in Severity
                if report.count(severity)
            },
        },
        "tools": [
            {
                "name": tool.name,
                "file": str(tool.file),
                "line": tool.line,
                "parameters": [
                    {
                        "name": param.name,
                        "type": param.annotation,
                        "constrained": param.is_constrained,
                    }
                    for param in tool.params
                ],
                "annotations": tool.annotations,
            }
            for tool in report.tools
        ],
        "findings": [
            {
                "rule": finding.rule_id,
                "mcp_scan": finding.title,
                "title": finding.title,
                "severity": finding.severity.value,
                "owasp": finding.owasp,
                "owasp_name": owasp_name(finding.owasp),
                "cwe": finding.cwe,
                "tool": finding.tool,
                "file": str(finding.file),
                "line": finding.line,
                "evidence": finding.evidence,
                "remediation": finding.remediation,
            }
            for finding in report.findings
        ],
    }


def render(report: ScanReport) -> str:
    return json.dumps(to_dict(report), indent=2)
