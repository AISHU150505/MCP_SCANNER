"""Output formats."""
"""
The engine produces a ScanReport object. 

This folder turns it into something a human or a machine can read.

 Two output files, one per format."""



from . import console, json_out

__all__ = ["console", "json_out"]
