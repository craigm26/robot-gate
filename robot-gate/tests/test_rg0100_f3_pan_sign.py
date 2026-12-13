"""F3: xyz moves are not mirrored against robot-gate 0.9.1.

0.9.1 turned the pan toward a target with ``atan2(y, x)``: a target on the left (y > 0) got a
positive pan. The pan direction is not measured on Bob, and 0.9.1's direction is the one the
chess bridge and every past live run used, so 0.10.0 keeps it (arm_model.BOB_PAN_SIGN = -1).
"""

from __future__ import annotations

import math

from robot_gate import arm_model as A
from robot_gate import server as S


def _pan_091(xyz: tuple[float, float, float]) -> float:
    # The 0.9.1 IK's pan (server.py in e008c3f): atan2(y, x), clamped to the IK safe range.
    return math.degrees(math.atan2(xyz[1], xyz[0]))


def test_a_left_target_gets_the_same_pan_sign_as_091() -> None:
    for target in ((0.28, 0.10, 0.08), (0.25, 0.05, 0.12), (0.22, 0.15, 0.05)):
        sol = S.RobotGateRuntime._bob_ik_joints_deg(target)
        assert _pan_091(target) > 0
        assert sol["shoulder_pan"] > 0, (target, sol)
    right = S.RobotGateRuntime._bob_ik_joints_deg((0.28, -0.10, 0.08))
    assert right["shoulder_pan"] < 0


def test_positive_pan_puts_the_tool_on_the_left() -> None:
    base = {"shoulder_lift": -20.0, "elbow_flex": 40.0, "wrist_flex": 10.0, "wrist_roll": 0.0}
    left = A.fk_gate_xyz_m({"shoulder_pan": 20.0, **base})
    right = A.fk_gate_xyz_m({"shoulder_pan": -20.0, **base})
    assert left[1] > 0.05 and right[1] < -0.05


def test_the_pan_sign_is_one_named_constant_and_reported_unmeasured() -> None:
    assert A.BOB_PAN_SIGN == -1.0
    assert A.BOB_URDF_JOINT_MAP["shoulder_pan"].sign == A.BOB_PAN_SIGN
    facts = A.model_facts()
    assert facts["pan_sign"] == -1.0 and facts["pan_sign_measured"] is False
