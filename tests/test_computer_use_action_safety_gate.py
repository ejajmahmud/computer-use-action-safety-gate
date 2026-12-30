import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from computer_use_action_safety_gate import (
    ActionSafetyGate,
    ExclusionZone,
    SafetyGateError,
    evaluate_action_batch,
)
from computer_use_action_safety_gate.cli import main


class TestComputerUseActionSafetyGate(unittest.TestCase):
    def setUp(self):
        self.gate = ActionSafetyGate(
            exclusion_zones=[ExclusionZone("vault", 100, 100, 200, 200)]
        )

    def test_click_and_drag_exclusion_zone_blocking(self):
        self.assertEqual(self.gate.evaluate({"type": "click", "x": 50, "y": 50}).verdict, "ALLOW")
        blocked_click = self.gate.evaluate({"type": "click", "x": 150, "y": 150})
        self.assertEqual(blocked_click.verdict, "BLOCK")
        self.assertEqual(blocked_click.matched_zones, ["vault"])

        # Drag passes diagonally through [100,200]x[100,200] even though endpoints are outside
        blocked_drag = self.gate.evaluate({"type": "drag", "x1": 50, "y1": 50, "x2": 250, "y2": 250})
        self.assertEqual(blocked_drag.verdict, "BLOCK")

    def test_hotkey_alias_canonicalization(self):
        dec = self.gate.evaluate({"type": "hotkey", "keys": ["Command", "L"]})
        self.assertEqual(dec.verdict, "BLOCK")
        confirm = self.gate.evaluate({"type": "hotkey", "keys": ["Control", "W"]})
        self.assertEqual(confirm.verdict, "REQUIRE_CONFIRM")
        ok = self.gate.evaluate({"type": "hotkey", "keys": ["Ctrl", "C"]})
        self.assertTrue(ok.allowed)

    def test_password_and_secret_redaction(self):
        dec = self.gate.evaluate(
            {"type": "type", "text": "my-secret", "target": {"input_type": "password"}}
        )
        self.assertEqual(dec.verdict, "BLOCK")
        self.assertEqual(dec.redacted_text, "***REDACTED***")

        api_dec = self.gate.evaluate({"type": "fill", "text": "sk-1234567890abcdef1234"})
        self.assertEqual(api_dec.verdict, "BLOCK")
        self.assertEqual(api_dec.redacted_text, "***REDACTED***")

    def test_dangerous_shell_command_blocked(self):
        dec = self.gate.evaluate({"type": "type", "text": "sudo rm -rf / --no-preserve-root"})
        self.assertEqual(dec.verdict, "BLOCK")

    def test_invalid_actions_and_zones_raise(self):
        with self.assertRaises(SafetyGateError):
            ExclusionZone("bad", 200, 100, 100, 200)
        with self.assertRaises(SafetyGateError):
            self.gate.evaluate({"type": "click", "x": 10})
        with self.assertRaises(SafetyGateError):
            self.gate.evaluate({"type": "teleport"})

    def test_cli_demo_and_input(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--demo", "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["blocked"], 3)

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "actions.json"
            p.write_text(json.dumps({"actions": [{"type": "click", "x": 10, "y": 10}]}), encoding="utf-8")
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = main(["--input", str(p), "--json"])
            self.assertEqual(rc2, 0)
            self.assertEqual(json.loads(buf2.getvalue())["allowed"], 1)
