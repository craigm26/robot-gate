"""The so-arm101 preset ROBOT.md for test cells that move Bob to his named poses.

robot-gate 0.10.0 checks every named pose at the point its joints reach by the SO-101 URDF
(arm_model.py). Before the 0.10.0 retune of ``home`` and ``ready`` those two sat past the
preset's keep-in (x up to 0.34 m) and test cells used a copy reaching x 0.40 m. They now sit
inside it with at least 15 mm to spare, so test cells use the preset exactly as shipped.
"""

from __future__ import annotations

from robot_gate.manifest import render_preset_manifest

PRESET_X = "workspace_box_m:\n      x:\n      - -0.2\n      - 0.34\n"


def so_arm101_test_manifest() -> str:
    text = render_preset_manifest("so-arm101")
    assert PRESET_X in text, "the so-arm101 preset's keep-in changed; update this helper"
    return text
