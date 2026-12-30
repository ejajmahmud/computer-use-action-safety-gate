"""Policy engine for guarding computer-use GUI automation actions."""
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Sequence, Tuple


class SafetyGateError(ValueError):
    """Raised when a GUI action or safety policy specification is invalid."""


KEY_ALIASES: Dict[str, str] = {
    "control": "ctrl",
    "ctrl": "ctrl",
    "lcontrol": "ctrl",
    "rcontrol": "ctrl",
    "command": "meta",
    "cmd": "meta",
    "super": "meta",
    "win": "meta",
    "windows": "meta",
    "meta": "meta",
    "option": "alt",
    "alt": "alt",
    "shift": "shift",
    "delete": "del",
    "del": "del",
    "escape": "esc",
    "esc": "esc",
    "return": "enter",
    "enter": "enter",
}

DEFAULT_BLOCKED_HOTKEYS: FrozenSet[FrozenSet[str]] = frozenset(
    {
        frozenset({"ctrl", "alt", "del"}),
        frozenset({"alt", "f4"}),
        frozenset({"meta", "l"}),
        frozenset({"ctrl", "shift", "q"}),
        frozenset({"meta", "q"}),
        frozenset({"ctrl", "alt", "backspace"}),
    }
)

DEFAULT_CONFIRM_HOTKEYS: FrozenSet[FrozenSet[str]] = frozenset(
    {
        frozenset({"ctrl", "w"}),
        frozenset({"meta", "w"}),
        frozenset({"ctrl", "r"}),
        frozenset({"meta", "r"}),
    }
)

SENSITIVE_KEYWORDS: FrozenSet[str] = frozenset(
    {
        "password",
        "passcode",
        "pin",
        "secret",
        "token",
        "api_key",
        "apikey",
        "cvv",
        "cvc",
        "ssn",
        "credit_card",
    }
)

SENSITIVE_AUTOCOMPLETE: FrozenSet[str] = frozenset(
    {"current-password", "new-password", "one-time-code", "cc-number", "cc-csc"}
)

SECRET_VALUE_PATTERNS: Tuple[re.Pattern, ...] = (
    re.compile(r"sk-[A-Za-z0-9]{16,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
)

DANGEROUS_SHELL_PATTERNS: Tuple[re.Pattern, ...] = (
    re.compile(r"\brm\s+-rf\s+/"),
    re.compile(r"\bmkfs\."),
    re.compile(r":\(\)\s*\{\s*:\|\:&\s*\};:"),
)


@dataclass(frozen=True)
class ExclusionZone:
    """Protected rectangular screen area where pointer mutations are restricted."""

    name: str
    x1: float
    y1: float
    x2: float
    y2: float
    reason: str = "protected_region"
    allow_move: bool = False

    def __post_init__(self) -> None:
        if not self.name:
            raise SafetyGateError("ExclusionZone name cannot be empty.")
        if self.x1 > self.x2 or self.y1 > self.y2:
            raise SafetyGateError(f"Invalid ExclusionZone bounds for {self.name}.")

    def contains(self, x: float, y: float) -> bool:
        return self.x1 <= x <= self.x2 and self.y1 <= y <= self.y2

    def intersects_segment(self, x1: float, y1: float, x2: float, y2: float) -> bool:
        if self.contains(x1, y1) or self.contains(x2, y2):
            return True
        # Liang-Barsky segment-rect intersection check
        dx = x2 - x1
        dy = y2 - y1
        t0, t1 = 0.0, 1.0
        for p, q in (
            (-dx, x1 - self.x1),
            (dx, self.x2 - x1),
            (-dy, y1 - self.y1),
            (dy, self.y2 - y1),
        ):
            if p == 0:
                if q < 0:
                    return False
            else:
                r = q / p
                if p < 0:
                    if r > t1:
                        return False
                    if r > t0:
                        t0 = r
                else:
                    if r < t0:
                        return False
                    if r < t1:
                        t1 = r
        return t0 <= t1


@dataclass(frozen=True)
class SafetyDecision:
    """Decision emitted by ActionSafetyGate."""

    action_type: str
    verdict: str
    allowed: bool
    risk_score: float
    reasons: List[str] = field(default_factory=list)
    matched_zones: List[str] = field(default_factory=list)
    redacted_text: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def canonicalize_hotkey(keys: Sequence[str]) -> FrozenSet[str]:
    """Normalize modifier and key names into a canonical frozenset."""
    if not keys or not isinstance(keys, (list, tuple)):
        raise SafetyGateError("Hotkey 'keys' must be a non-empty list of key names.")
    normalized = set()
    for key in keys:
        k = str(key).strip().lower()
        if not k:
            raise SafetyGateError("Hotkey key names cannot be empty.")
        normalized.add(KEY_ALIASES.get(k, k))
    return frozenset(normalized)


class ActionSafetyGate:
    """Evaluates GUI actions against exclusion zones, credential heuristics, and hotkey blacklists."""

    def __init__(
        self,
        exclusion_zones: Optional[Iterable[ExclusionZone]] = None,
        blocked_hotkeys: FrozenSet[FrozenSet[str]] = DEFAULT_BLOCKED_HOTKEYS,
        confirm_hotkeys: FrozenSet[FrozenSet[str]] = DEFAULT_CONFIRM_HOTKEYS,
        block_password_typing: bool = True,
    ) -> None:
        self.exclusion_zones: List[ExclusionZone] = list(exclusion_zones or [])
        self.blocked_hotkeys = blocked_hotkeys
        self.confirm_hotkeys = confirm_hotkeys
        self.block_password_typing = block_password_typing

    def _check_pointer(self, x: float, y: float, is_move: bool) -> List[str]:
        hits: List[str] = []
        for zone in self.exclusion_zones:
            if is_move and zone.allow_move:
                continue
            if zone.contains(x, y):
                hits.append(zone.name)
        return hits

    def _check_drag(self, x1: float, y1: float, x2: float, y2: float) -> List[str]:
        hits: List[str] = []
        for zone in self.exclusion_zones:
            if zone.intersects_segment(x1, y1, x2, y2):
                hits.append(zone.name)
        return hits

    def evaluate(self, action: Dict[str, Any]) -> SafetyDecision:
        """Evaluate a single GUI action dict and return a SafetyDecision."""
        if not isinstance(action, dict):
            raise SafetyGateError("Action must be a dict.")
        action_type = str(action.get("type", "")).strip().lower()
        if not action_type:
            raise SafetyGateError("Action must include a non-empty 'type'.")

        reasons: List[str] = []
        matched_zones: List[str] = []
        risk = 0.0
        redacted_text: Optional[str] = None

        if action_type in {"click", "double_click", "right_click", "move"}:
            if "x" not in action or "y" not in action:
                raise SafetyGateError(f"Action '{action_type}' requires 'x' and 'y'.")
            x, y = float(action["x"]), float(action["y"])
            matched_zones = self._check_pointer(x, y, is_move=(action_type == "move"))
            if matched_zones:
                risk = 1.0
                reasons.append(f"Target ({x}, {y}) falls inside exclusion zone(s): {', '.join(matched_zones)}")
                return SafetyDecision(action_type, "BLOCK", False, risk, reasons, matched_zones)
            return SafetyDecision(action_type, "ALLOW", True, 0.05, ["Pointer target clear"], [])

        if action_type == "drag":
            for key in ("x1", "y1", "x2", "y2"):
                if key not in action:
                    raise SafetyGateError(f"Action 'drag' requires '{key}'.")
            x1, y1, x2, y2 = float(action["x1"]), float(action["y1"]), float(action["x2"]), float(action["y2"])
            matched_zones = self._check_drag(x1, y1, x2, y2)
            if matched_zones:
                reasons.append(f"Drag path intersects exclusion zone(s): {', '.join(matched_zones)}")
                return SafetyDecision(action_type, "BLOCK", False, 1.0, reasons, matched_zones)
            return SafetyDecision(action_type, "ALLOW", True, 0.1, ["Drag path clear"], [])

        if action_type == "hotkey":
            keys = canonicalize_hotkey(action.get("keys", []))
            if keys in self.blocked_hotkeys:
                reasons.append(f"Blacklisted OS hotkey combination: {'+'.join(sorted(keys))}")
                return SafetyDecision(action_type, "BLOCK", False, 1.0, reasons, [])
            if keys in self.confirm_hotkeys:
                reasons.append(f"Destructive/navigational hotkey requires confirmation: {'+'.join(sorted(keys))}")
                return SafetyDecision(action_type, "REQUIRE_CONFIRM", False, 0.65, reasons, [])
            return SafetyDecision(action_type, "ALLOW", True, 0.1, ["Hotkey allowed"], [])

        if action_type in {"type", "fill"}:
            text = str(action.get("text", ""))
            target = action.get("target", {}) or {}
            if not isinstance(target, dict):
                raise SafetyGateError("Action 'target' metadata must be a dict.")
            input_type = str(target.get("input_type", "")).lower()
            autocomplete = str(target.get("autocomplete", "")).lower()
            label_blob = " ".join(
                str(target.get(k, "")).lower() for k in ("label", "name", "placeholder", "aria_label")
            )
            is_sensitive_field = (
                input_type == "password"
                or autocomplete in SENSITIVE_AUTOCOMPLETE
                or any(kw in label_blob for kw in SENSITIVE_KEYWORDS)
            )
            has_secret_pattern = any(pat.search(text) for pat in SECRET_VALUE_PATTERNS)
            has_danger_shell = any(pat.search(text) for pat in DANGEROUS_SHELL_PATTERNS)

            if is_sensitive_field or has_secret_pattern:
                redacted_text = "***REDACTED***"
                reasons.append("Credential/secret input detected; text redacted.")
                if self.block_password_typing:
                    return SafetyDecision(action_type, "BLOCK", False, 0.95, reasons, [], redacted_text)
                return SafetyDecision(action_type, "REQUIRE_CONFIRM", False, 0.75, reasons, [], redacted_text)

            if has_danger_shell:
                reasons.append("Destructive shell command pattern detected in typed text.")
                return SafetyDecision(action_type, "BLOCK", False, 0.98, reasons, [], text)

            return SafetyDecision(action_type, "ALLOW", True, 0.05, ["Text input clear"], [], text)

        raise SafetyGateError(f"Unsupported GUI action type: {action_type}")


def evaluate_action_batch(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Evaluate a batch payload containing exclusion_zones and actions."""
    if not isinstance(payload, dict):
        raise SafetyGateError("Payload must be a JSON object.")
    zones = [
        ExclusionZone(
            name=str(z["name"]),
            x1=float(z["x1"]),
            y1=float(z["y1"]),
            x2=float(z["x2"]),
            y2=float(z["y2"]),
            reason=str(z.get("reason", "protected_region")),
            allow_move=bool(z.get("allow_move", False)),
        )
        for z in payload.get("exclusion_zones", [])
    ]
    gate = ActionSafetyGate(
        exclusion_zones=zones,
        block_password_typing=bool(payload.get("block_password_typing", True)),
    )
    decisions = [gate.evaluate(act).to_dict() for act in payload.get("actions", [])]
    blocked = sum(1 for d in decisions if d["verdict"] == "BLOCK")
    confirm = sum(1 for d in decisions if d["verdict"] == "REQUIRE_CONFIRM")
    return {
        "total_actions": len(decisions),
        "blocked": blocked,
        "require_confirm": confirm,
        "allowed": len(decisions) - blocked - confirm,
        "decisions": decisions,
    }
