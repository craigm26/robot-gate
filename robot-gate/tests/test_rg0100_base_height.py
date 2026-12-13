"""robot-gate 0.10.0: the optional ``kinematics.base_to_surface_m`` in the signed ROBOT.md.

Absent: the gate behaves as before (no surface check; the envelope's own keep-outs decide).
Present: the surface sits at z = -base_to_surface_m in the base frame; no tool point may go below
it, and arm status reports the named poses' heights above it. No default is ever invented.
"""

from __future__ import annotations

import pytest
import test_hitl_authorize as tha
from bob_test_cell import so_arm101_test_manifest
from hold_support import build_cell

from robot_gate import arm_model as A
from robot_gate.manifest import load_manifest
from robot_gate.server import BOB_NAMED_POSES, base_to_surface_from_manifest

#: A grasp from Bob's audit log (12-07): the URDF puts the fingertips about 15 cm below the base.
GRASP = {"shoulder_pan": 0.0, "shoulder_lift": 66.0, "elbow_flex": 20.0, "wrist_flex": 0.0, "wrist_roll": 0.0}


def _manifest(base_to_surface: object | None, *, deep: bool = False) -> str:
    text = so_arm101_test_manifest()
    if deep:  # keep-in down to -0.30 m and the table keep-out moved out of the way, like Bob's cell
        text = text.replace("      z:\n      - 0.0\n      - 0.25\n", "      z:\n      - -0.3\n      - 0.25\n", 1)
        text = text.replace("      - -0.2\n      max:\n      - 0.5\n      - 0.5\n      - 0.0\n",
                            "      - -0.6\n      max:\n      - 0.5\n      - 0.5\n      - -0.5\n", 1)
        assert "- -0.3\n" in text and "- -0.5\n" in text
    if base_to_surface is not None:
        text = text.replace("    dof: 6\n", f"    dof: 6\n    kinematics:\n      base_to_surface_m: {base_to_surface}\n", 1)
    return text


def _cell(tmp_path, monkeypatch, text: str):
    monkeypatch.setattr(tha, "so_arm101_test_manifest", lambda: text)
    return build_cell(tmp_path, monkeypatch)


def test_absent_means_no_surface_and_no_default(tmp_path, monkeypatch) -> None:
    c = _cell(tmp_path, monkeypatch, _manifest(None))
    assert base_to_surface_from_manifest(load_manifest(c.root / "ROBOT.md"), "so_arm101") == (None, None)
    surf = c.client.get("/v1/bob/status").json()["surface"]
    assert surf["declared"] is False and surf["base_to_surface_m"] is None and surf["surface_z_m"] is None
    code, v = c.runtime.move_bob(pose="retract", preview_only=True)
    assert v["decision"] == "ALLOW", v


def test_absent_keeps_todays_behaviour_below_the_base(tmp_path, monkeypatch) -> None:
    c = _cell(tmp_path, monkeypatch, _manifest(None, deep=True))
    assert A.fk_gate(GRASP)[2] < -0.12
    code, v = c.runtime.move_bob(joints_deg=GRASP, preview_only=True)
    assert v["decision"] == "ALLOW", v


def test_present_refuses_a_point_below_the_surface(tmp_path, monkeypatch) -> None:
    c = _cell(tmp_path, monkeypatch, _manifest(0.10, deep=True))
    code, v = c.runtime.move_bob(joints_deg=GRASP, preview_only=True)
    assert v["decision"] == "DENY" and v["code"] == "BELOW_SURFACE", v
    surf = c.client.get("/v1/bob/status").json()["surface"]
    assert surf["declared"] is True and surf["surface_z_m"] == -0.1
    for name in BOB_NAMED_POSES:
        want = round(A.fk_gate_xyz_m(BOB_NAMED_POSES[name]["joints_deg"])[2] + 0.10, 4)
        assert surf["named_pose_height_above_surface_m"][name] == pytest.approx(want, abs=1e-4)


def test_present_and_deep_enough_allows_the_grasp(tmp_path, monkeypatch) -> None:
    c = _cell(tmp_path, monkeypatch, _manifest(0.20, deep=True))
    code, v = c.runtime.move_bob(joints_deg=GRASP, preview_only=True)
    assert v["decision"] == "ALLOW", v


def test_an_invalid_value_refuses_every_move(tmp_path, monkeypatch) -> None:
    c = _cell(tmp_path, monkeypatch, _manifest("-0.5"))
    code, v = c.runtime.move_bob(pose="retract", preview_only=True)
    assert v["decision"] == "DENY" and v["code"] == "BASE_TO_SURFACE_INVALID", v
    surf = c.client.get("/v1/bob/status").json()["surface"]
    assert surf["declared"] is False and "base_to_surface_m" in surf["problem"]
