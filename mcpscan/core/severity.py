"""Severity levels and their weights.

Job: Single definition of how severe a finding is.

What's in it: One enum with 5 levels — CRITICAL, HIGH, MEDIUM, LOW, INFO.

Each level has three properties:

Property    Used by                                          Example
weight      scoring — how much it adds to the risk score     critical = 10, medium = 4
rank        sorting — lower number = more severe             critical = 0, info = 4
at_least()  CLI --fail-on gate — "is this as bad or worse?"  CRITICAL.at_least(HIGH) → True
"""

from __future__ import annotations

from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def weight(self) -> int:
        """Contribution of one finding at this level to the risk score."""
        return _WEIGHTS[self]

    @property
    def rank(self) -> int:
        """Sort order, most severe first."""
        return _ORDER.index(self)
    
    """Returns the position of this severity in the _ORDER list:

    _ORDER = [CRITICAL, HIGH, MEDIUM, LOW, INFO]
    #          index 0    1      2      3    4
    So CRITICAL.rank = 0, HIGH.rank = 1, MEDIUM.rank = 2, etc. Lower number = more severe. 
    Used to sort findings worst-first.

"""

    def at_least(self, threshold: "Severity") -> bool:
        return self.rank <= threshold.rank


_ORDER = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
]

_WEIGHTS = {
    Severity.CRITICAL: 10,
    Severity.HIGH: 7,
    Severity.MEDIUM: 4,
    Severity.LOW: 2,
    Severity.INFO: 0,
}
