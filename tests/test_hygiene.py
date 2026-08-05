"""MCP-009 catches the three ways a DB password appears in source.

Covers the plain credential-named assignment plus the two forms real projects
usually leak MySQL/Postgres credentials through: an inline password in a
connection string, and a ``password=`` keyword argument.
"""

from pathlib import Path

import pytest

from mcpscan.engine import scan

TESTBED = Path(__file__).resolve().parent.parent / "testbed"


@pytest.fixture(scope="module")
def mysql():
    return scan(TESTBED / "mysql_demo")


def test_all_three_password_forms_are_caught(mysql):
    hits = [f for f in mysql.findings if f.rule_id == "MCP-009"]
    assert len(hits) == 3


def test_named_assignment_is_caught(mysql):
    assert any(
        "DB_PASSWORD" in f.evidence
        for f in mysql.findings
        if f.rule_id == "MCP-009"
    )


def test_connection_string_password_is_caught(mysql):
    assert any(
        "connection string" in f.evidence
        for f in mysql.findings
        if f.rule_id == "MCP-009"
    )


def test_password_keyword_argument_is_caught(mysql):
    assert any(
        "password=" in f.evidence
        for f in mysql.findings
        if f.rule_id == "MCP-009"
    )
