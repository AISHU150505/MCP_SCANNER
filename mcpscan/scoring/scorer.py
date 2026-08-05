"""Findings -> a single 0-100 risk score.

The score saturates: it is meant to separate "a couple of medium issues" from
"this server should not ship", not to be a precise measurement. A single
critical finding alone puts a server past 50.


scoring/scorer.py — two functions
risk_score(findings) — turn findings into a 0-100 number
Input: List of findings
Output: An integer from 0 to 100

How it works:

Step 1 — each finding has a weight from severity.py:

    Severity	Weight
    Critical	10
    High	7
    Medium	4
    Low	2
    Info	0
Step 2 — add up all the weights.

Step 3 — divide by saturation point (40) and scale to 100. Cap at 100.

    total = sum(f.severity.weight for f in findings)
    return min(100, round(100 * total / _SATURATION))
Examples:

    1 critical finding:
    total = 10
    score = 100 * 10 / 40 = 25
    1 critical + 1 high:
    total = 10 + 7 = 17
    score = 100 * 17 / 40 = 42
    The vulnerable server (4 critical + 3 high + 3 medium):
    total = 4×10 + 3×7 + 3×4 = 40 + 21 + 12 = 73
    score = 100 * 73 / 40 = 182 → capped at 100
    Zero findings:
    total = 0
    score = 0
    1 medium finding:
    total = 4
    score = 100 * 4 / 40 = 10
The saturation point of 40 means: once the weights add up to 40, the score is already 100. A single critical finding (weight 10) alone puts the score at 25. This is intentional — the score is meant to separate "minor issues" from "do not ship", not to be a precise measurement.

grade(score) — turn the number into a word
Input: Risk score (0-100)
Output: A label string

    0        → "clean"
    1-24     → "low risk"
    25-49    → "moderate risk"
    50-74    → "high risk"
    75-100   → "critical risk"
Examples:

    score 0   → "clean"           (zero findings)
    score 10  → "low risk"        (1 medium finding)
    score 25  → "moderate risk"   (1 critical finding)
    score 42  → "moderate risk"   (1 critical + 1 high)
    score 100 → "critical risk"   (the vulnerable server)
Used in the report header:

    risk score 100/100 — critical risk
    risk score 0/100 — clean
    How they fit in the pipeline
    rules produce findings
            │
            ▼
    risk_score(findings) → 0-100 number
            │
            ▼
    grade(score) → "clean" / "low risk" / "critical risk"
            │
            ▼
    shown in report header and JSON output
Both functions are also used by the CLI's --fail-on gate — the score determines the report colour,
 and the worst finding's severity determines the exit code."""





from __future__ import annotations

from ..core.models import Finding

# Weight total at which the score reaches 100.
_SATURATION = 40


def risk_score(findings: list[Finding]) -> int:
    total = sum(f.severity.weight for f in findings)
    return min(100, round(100 * total / _SATURATION))


def grade(score: int) -> str:
    """A short label for the score, for the report header."""
    if score == 0:
        return "clean"
    if score < 25:
        return "low risk"
    if score < 50:
        return "moderate risk"
    if score < 75:
        return "high risk"
    return "critical risk"
