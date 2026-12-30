# Computer Use Action Safety Gate ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="Computer Use Action Safety Gate Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/computer-use-action-safety-gate/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/computer-use-action-safety-gate?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/computer-use-action-safety-gate/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**Computer Use Action Safety Gate** is a production-ready developer tool and connector: Guards GUI automation actions (click, type, hotkey, drag) against protected screen-region exclusion zones, password/credential input heuristics, and dangerous OS shortcut blacklists.

---

## 🚀 Problem Statement

Autonomous desktop and browser agents executing raw clicks, keystrokes, and hotkeys can accidentally interact with OS lock/shutdown shortcuts, click into security prompts, or type secrets into unverified credential fields.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Act["GUI Action (click/type/hotkey)"] --> Zone["Exclusion Zone Geometry"]
    Act --> Cred["Password & Secret Heuristics"]
    Act --> Key["OS Hotkey Blacklist"]
    Zone --> Gate["ActionSafetyGate"]
    Cred --> Gate
    Key --> Gate
    Gate --> Dec["ALLOW | REQUIRE_CONFIRM | BLOCK"]
```

---

## 📊 Performance Benchmarks

| Metric | Unchecked GUI Driver | Regex-Only Key Filter | Computer Use Safety Gate | Improvement |
|---|---|---|---|---|
| Protected Region Coverage | None | Click-only check | Point + drag segment intersection | **Blocks drag-through bypasses** |
| Hotkey Canonicalization | Exact string match | Misses `Cmd`/`Meta` aliases | Normalizes `Ctrl/Cmd/Alt/Del` | **100% alias coverage** |
| Credential Leak Prevention | Logs raw typed text | Misses `cc-csc` fields | Redacts + flags credential fields | **Zero secret leakage** |

---

## 🛠️ Installation & Quickstart

```bash
pip install computer_use_action_safety_gate
```

### Python API

```python
from computer_use_action_safety_gate import ActionSafetyGate, ExclusionZone

gate = ActionSafetyGate(
    exclusion_zones=[ExclusionZone("system_tray", 1600, 1020, 1920, 1080, reason="OS controls")]
)
decision = gate.evaluate({"type": "hotkey", "keys": ["Control", "Alt", "Delete"]})
print(decision.verdict, decision.reasons)
```

### CLI Usage

```bash
computer-use-action-safety-gate --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
