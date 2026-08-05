"""Turning findings into a risk score."""

from .scorer import grade, risk_score

__all__ = ["grade", "risk_score"]
