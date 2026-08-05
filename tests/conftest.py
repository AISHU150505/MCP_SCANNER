from pathlib import Path

import pytest

from mcpscan.engine import scan
"""
This file runs before any test. It calls engine.scan() once on each testbed server and 
stores the result. Every test file can then use these results without re-scanning.

@pytest.fixture(scope="session")
def vulnerable():
    return scan(TESTBED / "vulnerable_server")   # ScanReport with 10 findings

@pytest.fixture(scope="session")
def secure():
    return scan(TESTBED / "secure_server")        # ScanReport with 0 findings
scope="session" means the scan runs once per test run, not once per test.
 This keeps the suite fast — parsing and analysis happens once, all tests share the result.


"""
TESTBED = Path(__file__).resolve().parent.parent / "testbed"


@pytest.fixture(scope="session")
def vulnerable():
    return scan(TESTBED / "vulnerable_server")


@pytest.fixture(scope="session")
def secure():
    return scan(TESTBED / "secure_server")
