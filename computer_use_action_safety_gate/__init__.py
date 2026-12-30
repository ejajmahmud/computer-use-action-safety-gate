"""Computer Use Action Safety Gate for GUI clicks, typing, drags, and hotkeys."""
from .core import (
    ActionSafetyGate,
    ExclusionZone,
    SafetyDecision,
    SafetyGateError,
    evaluate_action_batch,
)

__version__ = "0.1.0"
__all__ = [
    "ActionSafetyGate",
    "ExclusionZone",
    "SafetyDecision",
    "SafetyGateError",
    "evaluate_action_batch",
]
