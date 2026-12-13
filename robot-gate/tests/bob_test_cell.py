"""The so-arm101 preset ROBOT.md for test cells that move Bob to his named poses.

robot-gate 0.10.0 checks every named pose at the point its joints reach by the SO-101 URDF
(arm_model.py). That puts ``home`` at x 0.341 m and ``ready`` at x 0.352 m, past the preset's
keep-in x limit of 0.34 m, so a cell made from the preset now refuses those two poses. Test cells
that drive those poses use this copy, whose keep-in reaches x 0.40 m. Test data only: the preset
itself (manifest.PRESET_EMBODIMENTS) is unchanged, never widened.
"""

from __future__ import annotations

from robot_gate.manifest import render_preset_manifest

PRESET_X = "workspace_box_m:\n      x:\n      - -0.2\n      - 0.34\n"
TEST_X = "workspace_box_m:\n      x:\n      - -0.2\n      - 0.4\n"


def so_arm101_test_manifest() -> str:
    text = render_preset_manifest("so-arm101")
    assert PRESET_X in text, "the so-arm101 preset's keep-in changed; update this helper"
    return text.replace(PRESET_X, TEST_X, 1)
