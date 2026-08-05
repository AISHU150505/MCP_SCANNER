"""Every rule fires on the vulnerable fixture, and none fires on the secure one.

The second half matters more than the first. A scanner that reports real
issues is useful; a scanner that also reports imaginary ones gets switched off.
"""

from collections import Counter

import pytest

from mcpscan.core.registry import all_rules
from mcpscan.core.severity import Severity

ALL_RULE_IDS = [entry.meta.id for entry in all_rules()]
"""What is this file testing?
Each of the 10 rules must:

Fire once on the vulnerable server (catches the real flaw)
Stay silent on the secure server (no false positives)
This file verifies both for every rule."""




#EXPECTED_TOOL pins which tool each rule must fire on:


EXPECTED_TOOL = {
    "MCP-001": "run_command",
    "MCP-002": "calculate",
    "MCP-003": "get_user",
    "MCP-004": "read_file",
    "MCP-005": "fetch_url",
    "MCP-006": "get_status",
    "MCP-007": "delete_record",
    "MCP-008": "delete_record",
    "MCP-009": None,  # module level, not attached to a tool
    "MCP-010": "ping_host",
    "MCP-011": "service_health",
    "MCP-012": "dump_config",
    "MCP-013": "install_plugin",
    "MCP-014": "render_greeting",
}

"""If MCP-001 fires on calculate instead of run_command → test fails.
If MCP-001 fires 0 times → missed a real vulnerability.
If MCP-001 fires 2 times → over-firing bug.


"""
@pytest.mark.parametrize("rule_id", ALL_RULE_IDS)
def test_rule_fires_exactly_once_on_vulnerable(vulnerable, rule_id):
    hits = [f for f in vulnerable.findings if f.rule_id == rule_id]
    assert len(hits) == 1, f"{rule_id} fired {len(hits)} times, expected 1"
    assert hits[0].tool == EXPECTED_TOOL[rule_id]




"""If any rule fires on the secure server → false positive. 
The scanner is reporting a problem that doesn't exist.
 This is the more important check — a scanner with too many false positives gets ignored or switched off."""
@pytest.mark.parametrize("rule_id", ALL_RULE_IDS)
def test_rule_is_silent_on_secure(secure, rule_id):
    hits = [f for f in secure.findings if f.rule_id == rule_id]
    assert hits == [], f"{rule_id} false-positived on the secure server"




#Guards against a rule starting to fire twice after an edit. Total must stay at 10.
def test_vulnerable_total_is_pinned(vulnerable):
    """Catches a rule that starts over-firing after an edit."""
    assert len(vulnerable.findings) == len(ALL_RULE_IDS)

#Both the list and the score must be zero — not just one of them.


def test_secure_is_clean(secure):
    assert secure.findings == []
    assert secure.risk_score == 0

#Both testbed servers offer the same 8 tools.
#  If someone renames a tool in one server but not the other, the testbed itself is broken — this catches that.
def test_both_fixtures_expose_the_same_tools(vulnerable, secure):
    """The fixtures differ in how they are written, not in what they offer."""
    assert {t.name for t in vulnerable.tools} == {t.name for t in secure.tools}





#CRITICAL findings must come before HIGH, HIGH before MEDIUM. 
# Tests that the engine's sort is working.
def test_findings_are_ordered_worst_first(vulnerable):
    ranks = [f.severity.rank for f in vulnerable.findings]
    assert ranks == sorted(ranks)

#Pins the exact severity counts.
#  If someone changes MCP-001 from CRITICAL to HIGH by accident, this test fails immediately
def test_severity_mix(vulnerable):
    counts = Counter(f.severity for f in vulnerable.findings)
    assert counts[Severity.CRITICAL] == 4  # MCP-001, 002, 003, 009
    assert counts[Severity.HIGH] == 5      # MCP-004, 005, 006, 012, 013
    assert counts[Severity.MEDIUM] == 5    # MCP-007, 008, 010, 011, 014


#Every finding must be actionable. 
# A finding with no fix advice or no line number is useless to the developer reading it.


def test_every_finding_carries_guidance(vulnerable):
    for finding in vulnerable.findings:
        assert finding.remediation, f"{finding.rule_id} has no fix advice"
        assert finding.owasp and finding.cwe
        assert finding.line > 0
