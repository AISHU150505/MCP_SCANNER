"""Source -> tool definitions -> taint facts."""

from .taint import TaintTracker
from .tools import extract_tools, parse_module

__all__ = ["TaintTracker", "extract_tools", "parse_module"]



"""Discovery found the files. The extractor opens them, parses the code, 
and pulls out everything the rules need to inspect.
 Three files, each doing one job"""