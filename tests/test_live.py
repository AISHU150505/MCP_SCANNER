"""Live-endpoint scanner: every surface rule fires on the vulnerable tool dump
and none fires on the secure one. Run offline against saved tools/list JSON so
no network is needed.
"""

from pathlib import Path

import pytest

from mcpscan.live import load_tools_file, run_live_scan
from mcpscan.live.client import _extract_tools, parse_headers
from mcpscan.live.models import RemoteTool

LIVE = Path(__file__).resolve().parent.parent / "testbed" / "live"

ALL_LIVE_RULES = {"LIVE-001", "LIVE-002", "LIVE-003", "LIVE-004"}

EXPECTED_TOOL = {
    "LIVE-001": "get_status",
    "LIVE-002": "delete_record",
    "LIVE-003": "delete_record",
    "LIVE-004": "lookup",
}


@pytest.fixture(scope="module")
def vulnerable():
    tools = load_tools_file(LIVE / "vulnerable_tools.json")
    return run_live_scan(tools, target="vulnerable")


@pytest.fixture(scope="module")
def secure():
    tools = load_tools_file(LIVE / "secure_tools.json")
    return run_live_scan(tools, target="secure")


@pytest.mark.parametrize("rule_id", sorted(ALL_LIVE_RULES))
def test_rule_fires_once_on_vulnerable(vulnerable, rule_id):
    hits = [f for f in vulnerable.findings if f.rule_id == rule_id]
    assert len(hits) == 1, f"{rule_id} fired {len(hits)} times"
    assert hits[0].tool == EXPECTED_TOOL[rule_id]


@pytest.mark.parametrize("rule_id", sorted(ALL_LIVE_RULES))
def test_rule_silent_on_secure(secure, rule_id):
    assert [f for f in secure.findings if f.rule_id == rule_id] == []


def test_vulnerable_total(vulnerable):
    assert len(vulnerable.findings) == len(ALL_LIVE_RULES)


def test_secure_is_clean(secure):
    assert secure.findings == []
    assert secure.risk_score == 0


def test_findings_ordered_worst_first(vulnerable):
    ranks = [f.severity.rank for f in vulnerable.findings]
    assert ranks == sorted(ranks)


def test_param_constraint_from_schema():
    tool = RemoteTool.from_json({
        "name": "t",
        "description": "d",
        "inputSchema": {
            "properties": {
                "free": {"type": "string"},
                "bounded": {"type": "string", "maxLength": 10},
                "choice": {"enum": ["a", "b"]},
                "number": {"type": "integer"},
            }
        },
    })
    by_name = {p.name: p.is_constrained for p in tool.params}
    assert by_name == {"free": False, "bounded": True, "choice": True, "number": True}


def test_extract_tools_accepts_bare_list():
    assert _extract_tools([{"name": "a"}]) == [{"name": "a"}]


def test_extract_tools_accepts_rpc_result():
    data = {"result": {"tools": [{"name": "a"}]}}
    assert _extract_tools(data) == [{"name": "a"}]


def test_parse_headers():
    assert parse_headers(["Authorization: Bearer xyz"]) == {"Authorization": "Bearer xyz"}
