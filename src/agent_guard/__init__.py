"""agent-guard: fail-closed permission guard for AI coding agents."""
from .engine import Decision, decide, decide_safe
from .policy import Policy, PolicyError, from_dict, load

__version__ = "0.1.0"
__all__ = ["Decision", "Policy", "PolicyError", "decide", "decide_safe", "from_dict", "load", "__version__"]
