"""F2: the point the gate checks is always the point the joints that would be sent reach.

Before 0.10.0 F2, a ``pose`` set the checked point to the pose's point and ``joints_deg`` then
replaced the joints without touching it: ``pose=retract`` plus ``shoulder_lift 70, elbow_flex 53``
was checked at retract's point and moved somewhere else entirely. With ``pose`` and ``xyz_m``
the pose's joints moved and ``xyz_m`` was checked. Now the checked point is the FK of the joints
that would be sent, and a pose or xyz_m that names a point more than 5 mm away is refused with
``TARGET_MISMATCH``, on every move path.
"""

from __future__ import annotations

import pytest
from hold_support import build_cell

from robot_gate import arm_model as A
from robot_gate import sequence as seqmod
from robot_gate import server as S
from robot_gate.mcp_server import RobotGateMCPServer
from robot_gate.server import BOB_NAMED_POSES, bob_named_pose_xyz_m

#: The S0 check's example: retract with a lift of 70 and an elbow of 53.
RETRACT_PLUS = {"shoulder_lift": 70.0, "elbow_flex": 53.0}


@pytest.fixture()
def c(tmp_path, monkeypatch):
    return build_cell(tmp_path, monkeypatch)


def _sent(joints_over: dict[str, float], base: str = "retract") -> tuple[float, float, float]:
    return A.fk_gate_xyz_m({**BOB_NAMED_POSES[base]["joints_deg"], **joints_over})


def test_the_example_is_far_from_retract_and_outside_the_keep_in() -> None:
    sent = _sent(RETRACT_PLUS)
    assert sent[2] < 0.0  # below the base: outside the preset keep-in (z 0 to 0.25)
    assert A.fk_gate_xyz_m(BOB_NAMED_POSES["retract"]["joints_deg"])[2] > 0.10
    assert getattr(S, "BOB_TARGET_MATCH_TOLERANCE_M", None) == 0.005


def test_route_pose_plus_joints_is_refused_target_mismatch(c) -> None:
    r = c.client.post("/v1/bob/move", json={"pose": "retract", "joints_deg": RETRACT_PLUS})
    body = r.json()
    assert body["decision"] == "DENY" and body["code"] == "TARGET_MISMATCH", body
    # The reply names the point the joints reach, never the pose's point.
    assert body["target_xyz_m"] == pytest.approx([round(v, 4) for v in _sent(RETRACT_PLUS)], abs=1e-4)
    assert c.writes == []


def test_route_the_same_joints_alone_are_checked_where_they_go(c) -> None:
    joints = {**BOB_NAMED_POSES["retract"]["joints_deg"], **RETRACT_PLUS}
    body = c.client.post("/v1/bob/move", json={"joints_deg": joints}).json()
    assert body["decision"] == "DENY" and "ENVELOPE_0_2_DENY" in body["reason"], body


def test_route_pose_plus_xyz_is_refused_and_the_pose_is_never_checked_at_xyz(c) -> None:
    body = c.client.post("/v1/bob/move", json={"pose": "retract", "xyz_m": [0.2, 0.0, 0.1]}).json()
    assert body["decision"] == "DENY" and body["code"] == "TARGET_MISMATCH", body
    assert body["target_xyz_m"] == pytest.approx(list(bob_named_pose_xyz_m("retract")), abs=1e-4)


def test_route_joints_plus_xyz_far_apart_is_refused(c) -> None:
    joints = dict(BOB_NAMED_POSES["ready"]["joints_deg"])
    body = c.client.post("/v1/bob/move", json={"joints_deg": joints, "xyz_m": [0.2, 0.0, 0.1]}).json()
    assert body["decision"] == "DENY" and body["code"] == "TARGET_MISMATCH", body


def test_agreeing_targets_still_pass_and_are_checked_at_fk(c) -> None:
    ready = dict(BOB_NAMED_POSES["ready"]["joints_deg"])
    fk = list(bob_named_pose_xyz_m("ready"))
    near = [fk[0] + 0.003, fk[1], fk[2]]  # 3 mm off: inside the 5 mm rule
    for payload in (
        {"pose": "ready", "joints_deg": ready},
        {"pose": "ready", "xyz_m": near},
        {"joints_deg": ready, "xyz_m": near},
        {"pose": "ready", "joints_deg": {"gripper_pct": 30}},
    ):
        body = c.client.post("/v1/bob/move", json=payload).json()
        assert body["decision"] == "ALLOW", (payload, body.get("reason"))
        assert body["target_xyz_m"] == pytest.approx([round(v, 4) for v in fk], abs=1e-4)


def test_preview_and_propose_refuse_the_mismatch_and_draw_no_card(c) -> None:
    _code, v = c.runtime.move_bob(pose="retract", joints_deg=RETRACT_PLUS, preview_only=True)
    assert v["decision"] == "DENY" and v["code"] == "TARGET_MISMATCH"
    view = c.client.post(
        "/v1/plan/dry-run", json={"kind": "bob.move", "args": {"pose": "retract", "joints_deg": RETRACT_PLUS}}
    ).json()
    assert view["approved"] is False and view["verdict"]["code"] == "TARGET_MISMATCH", view
    assert c.client.get("/v1/pending").json()["pending"] is None
    view2 = c.client.post(
        "/v1/plan/dry-run", json={"kind": "bob.move", "args": {"pose": "retract", "xyz_m": [0.2, 0.0, 0.1]}}
    ).json()
    assert view2["approved"] is False and view2["verdict"]["code"] == "TARGET_MISMATCH", view2


def test_a_sequence_step_has_exactly_one_target_and_no_joints(c) -> None:
    base = {"kind": "bob.sequence", "goal": "one step", "proposer_id": "test", "model_id": "none"}
    both = {**base, "steps": [{"name": "s", "pose": "ready", "xyz_m": [0.2, 0.0, 0.1]}]}
    with pytest.raises(seqmod.SequenceInvalid, match="exactly one of xyz_m and pose"):
        seqmod.canonical_sequence(both)
    joints = {**base, "steps": [{"name": "s", "pose": "retract", "joints_deg": RETRACT_PLUS}]}
    with pytest.raises(seqmod.SequenceInvalid, match="unknown member 'joints_deg'"):
        seqmod.canonical_sequence(joints)
    for plan in (both, joints):
        view = c.client.post("/v1/plan/dry-run", json=plan).json()
        assert view.get("approved") is False, view
    assert c.client.get("/v1/pending").json()["pending"] is None
    assert seqmod._WORDS.get("TARGET_MISMATCH")


def test_the_mcp_plan_tools_refuse_a_pose_or_joints_that_disagree_with_the_target(c) -> None:
    srv = RobotGateMCPServer(c.root, c.cfg)
    retract = list(bob_named_pose_xyz_m("retract"))
    for tool in ("robot_dry_run_plan", "robot_execute_plan"):
        for step in (
            {"name": "a", "target_xyz_m": retract, "pose": "retract", "joints_deg": RETRACT_PLUS},
            {"name": "b", "target_xyz_m": [0.2, 0.0, 0.1], "pose": "retract"},
            {"name": "c", "target_xyz_m": retract, "joints_deg": [0, 70, 53, 10, 0]},
        ):
            out = srv._call_tool(tool, {"goal": "g", "steps": [step]})
            assert out["ok"] is False and "TARGET_MISMATCH" in out["error"], (tool, step, out)
    ok = srv._call_tool(
        "robot_dry_run_plan", {"goal": "g", "steps": [{"name": "a", "target_xyz_m": retract, "pose": "retract"}]}
    )
    assert "TARGET_MISMATCH" not in str(ok.get("error"))
