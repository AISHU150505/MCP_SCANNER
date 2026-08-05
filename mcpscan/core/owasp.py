"""OWASP LLM Top 10 (2025) category names, keyed by code.

Rules carry only the code (e.g. "LLM06"); the report resolves it to the full
category name so a finding shows both the MCP check and the OWASP scan it maps
to.
"""

from __future__ import annotations

OWASP_NAMES = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}


def owasp_name(code: str) -> str:
    """The category name for a code, or "" if unknown."""
    return OWASP_NAMES.get(code, "")


def owasp_label(code: str) -> str:
    """Code and name together, e.g. "LLM06 Excessive Agency"."""
    name = OWASP_NAMES.get(code)
    return f"{code} {name}" if name else code
