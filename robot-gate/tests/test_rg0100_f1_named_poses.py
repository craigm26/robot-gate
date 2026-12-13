"""F1: every named pose sits inside the so-arm101 preset keep-in, by FK, with 15 mm to spare.

0.10.0 checks named poses at the point their joints reach (SO-101 URDF). With the 0.9.1 joints,
``home`` (x 0.341 m) and ``ready`` (x 0.352 m) were past the preset keep-in (x up to 0.34 m), so
the chess plan's last step (``pose=ready``), the autonomy runner's ``ready`` and a move with no
target (``home``) were refused. The joints were retuned; the keep-in was not touched.
"""

from __future__ import annotations

import pytest
from hold_support import build_cell

import test_hitl_authorize as tha
from robot_gate import arm_model as A
from robot_gate.manifest import PRESET_EMBODIMENTS, render_preset_manifest
from robot_gate.server import (
    BOB_IK_SAFE_LIMITS_DEG,
    BOB_JOINT_LIMITS_DEG,
    BOB_NAMED_POSES,
    bob_ik_limits_deg,
    bob_named_pose_report,
    bob_named_pose_xyz_m,
)

MARGIN_M = 0.015
PRESET = PRESET_EMBODIMENTS["so-arm101"]


def _inside_with_margin(p: tuple[float, float, float], margin: float) -> list[str]:
    bad = []
    box = PRESET["workspace_box_m"]
    for i, ax in enumerate("xyz"):
        lo, hi = box[ax]
        if not (lo + margin <= p[i] <= hi - margin):
            bad.append(f"{ax}={p[i]:.4f} not in [{lo + margin:.3f}, {hi - margin:.3f}]")
    for ko in PRESET.get("exclusion_boxes_m", []):
        inside_grown = all(ko["min"][i] - margin <= p[i] <= ko["max"][i] + margin for i in range(3))
        if inside_grown:
            bad.append(f"within {margin} m of keep-out {ko['name']}")
    return bad


@pytest.mark.parametrize("name", sorted(BOB_NAMED_POSES))
def test_every_named_pose_fk_point_is_inside_the_preset_keep_in_with_15mm(name: str) -> None:
    p = bob_named_pose_xyz_m(name)
    assert p == A.fk_gate_xyz_m(BOB_NAMED_POSES[name]["joints_deg"])
    assert not _inside_with_margin(p, MARGIN_M), (name, p, _inside_with_margin(p, MARGIN_M))


def test_the_preset_keep_in_is_not_widened() -> None:
    assert PRESET["workspace_box_m"] == {"x": [-0.20, 0.34], "y": [-0.34, 0.34], "z": [0.00, 0.25]}


@pytest.mark.parametrize("name", ["home", "ready"])
def test_home_and_ready_are_inside_x_032_well_above_the_base_and_inside_every_limit(name: str) -> None:
    j = BOB_NAMED_POSES[name]["joints_deg"]
    x, _y, z = bob_named_pose_xyz_m(name)
    assert x <= 0.32 and z >= 0.10, (name, x, z)
    ik = bob_ik_limits_deg()
    for jn, v in j.items():
        assert BOB_JOINT_LIMITS_DEG[jn][0] <= v <= BOB_JOINT_LIMITS_DEG[jn][1]
        assert BOB_IK_SAFE_LIMITS_DEG[jn][0] <= v <= BOB_IK_SAFE_LIMITS_DEG[jn][1]
        assert ik[jn][0] <= v <= ik[jn][1]
    # The typed point is the FK point (within the 10 mm report tolerance).
    assert bob_named_pose_report()[name]["typed_disagrees"] is False


def _preset_cell(tmp_path, monkeypatch):
    monkeypatch.setattr(tha, "so_arm101_test_manifest", lambda: render_preset_manifest("so-arm101"))
    return build_cell(tmp_path, monkeypatch)


def test_a_cell_made_from_the_preset_allows_every_named_pose_and_the_default(tmp_path, monkeypatch) -> None:
    c = _preset_cell(tmp_path, monkeypatch)
    for name in sorted(BOB_NAMED_POSES):
        _code, v = c.runtime.move_bob(pose=name, preview_only=True)
        assert v["decision"] == "ALLOW", (name, v.get("reason"))
    # No target: the gate moves to home.
    _code, v = c.runtime.move_bob(preview_only=True)
    assert v["decision"] == "ALLOW" and v["pose"] == "home", v.get("reason")


def test_a_chess_move_ending_at_ready_previews_on_the_preset_cell(tmp_path, monkeypatch) -> None:
    """The chess plan's shape: hover, grab, lift, place, then ``pose=ready`` ("back to rest")."""
    c = _preset_cell(tmp_path, monkeypatch)
    prev = None
    # a1 on the chess bridge's default board (hover, grab, hover), then back to rest.
    a1 = [0.2975, -0.0875]
    for step in ({"xyz_m": [*a1, 0.09]}, {"xyz_m": [*a1, 0.022]}, {"xyz_m": [*a1, 0.09]}, {"pose": "ready"}):
        _code, v = c.runtime.move_bob(preview_only=True, _sequence={"preview_from": prev}, **step)
        assert v["decision"] == "ALLOW", (step, v.get("reason"))
        prev = v["target_xyz_m"]
