"""The security checks.

All 14 rules live in a single file, ``scans.py``, for easy modification.
Importing this package imports that module, whose ``@rule`` decorators register
every check with the registry. Without this import the registry is empty and
the scanner finds nothing.

To add or change a rule, edit ``scans.py``. Nothing else needs touching.
"""

from . import scans  # noqa: F401

__all__ = ["scans"]
