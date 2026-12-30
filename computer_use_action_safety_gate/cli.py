"""CLI entrypoint for computer-use-action-safety-gate."""
import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import SafetyGateError, evaluate_action_batch


def _demo_payload() -> Dict[str, Any]:
    return {
        "exclusion_zones": [
            {"name": "os_power_menu", "x1": 1800, "y1": 0, "x2": 1920, "y2": 80, "reason": "System power controls"}
        ],
        "actions": [
            {"type": "click", "x": 420, "y": 310},
            {"type": "click", "x": 1850, "y": 30},
            {"type": "hotkey", "keys": ["Control", "Alt", "Delete"]},
            {"type": "type", "text": "hunter2", "target": {"input_type": "password", "label": "Password"}},
            {"type": "hotkey", "keys": ["Meta", "W"]},
        ],
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="computer-use-action-safety-gate",
        description="Guard GUI automation actions against exclusion zones, credential leaks, and OS hotkeys.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in safety gate demo")
    parser.add_argument("--input", type=str, help="Path to JSON actions payload")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    if args.demo:
        summary = evaluate_action_batch(_demo_payload())
        if args.json:
            print(json.dumps(summary, indent=2))
        else:
            print(
                f"total={summary['total_actions']} allowed={summary['allowed']} "
                f"confirm={summary['require_confirm']} blocked={summary['blocked']}"
            )
        return 0

    if not args.input:
        parser.error("Provide --input <path> or --demo")

    try:
        payload = json.loads(Path(args.input).read_text(encoding="utf-8"))
        summary = evaluate_action_batch(payload)
    except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError, SafetyGateError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(
            f"total={summary['total_actions']} allowed={summary['allowed']} "
            f"confirm={summary['require_confirm']} blocked={summary['blocked']}"
        )
    return 0 if summary["blocked"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
