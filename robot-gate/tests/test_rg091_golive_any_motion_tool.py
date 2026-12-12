"""0.9.1, item 1: go-live's L0 check run uses the motion tool the gate itself would use.

Found in the field on 2026-12-12: a cell whose ROBOT.md names ``arm.reach`` (an older preset)
and not ``arm.move_bounded`` could not record its L0 check run, because go-live looked only
for ``arm.move_bounded``. The check point now accepts any motion tool ``gate.pick_motion_tool``
picks from the envelope's ``allowed_tools``, and the one step of the check run names it.

Everything runs against a throwaway cell (``RealGateRig``): mock servos, made-up keys.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

pytest.importorskip("rcan.hitl")

from test_golive import _safe_process, go, paired, posts, ready, rig, sent  # noqa: E402,F401

from robot_gate import golive  # noqa: E402
from robot_gate.manifest import _strip_sig_footer, sign_manifest  # noqa: E402

BOB_TOOLS = ["arm.pick", "arm.place", "arm.reach", "arm.home", "status.report", "arm.move_to",
             "arm.state", "arm.estop", "arm.estop.clear", "tool.grip", "tool.release"]
BOB_ENVELOPE = {
    "workspace": {"min": [-0.2, -0.34, -0.3], "max": [0.34, 0.34, 0.25]},
    "exclusions": [],
    "max_tcp_velocity_mps": 0.35,
    "allowed_tools": BOB_TOOLS,
}


def test_bob_like_envelope_gets_a_check_point_and_its_tool() -> None:
    pick = golive.pick_check_point(BOB_ENVELOPE)
    assert pick is not None, "an envelope that allows arm.reach must get a check point"
    xyz, speed = pick
    ws = BOB_ENVELOPE["workspace"]
    assert all(lo < c < hi for c, lo, hi in zip(xyz, ws["min"], ws["max"]))
    assert speed == 0.05
    assert golive.check_point_tool(BOB_ENVELOPE) == "arm.reach"
    plan = golive.check_run_plan(xyz, speed, tool="arm.reach")
    assert len(plan["steps"]) == 1 and plan["steps"][0]["tool"] == "arm.reach"


@pytest.mark.parametrize("tools,want", [
    (["arm.move_bounded", "arm.reach"], "arm.move_bounded"),
    (["arm.move_to", "status.report"], "arm.move_to"),
    (["arm.pick", "arm.place"], "arm.pick"),
    (["arm.custom_reach", "arm.home"], "arm.custom_reach"),
])
def test_any_motion_tool_the_gate_would_use_is_accepted(tools: list[str], want: str) -> None:
    env = {**BOB_ENVELOPE, "allowed_tools": tools}
    assert golive.pick_check_point(env) is not None
    assert golive.check_point_tool(env) == want


@pytest.mark.parametrize("tools", [[], ["arm.state", "status.report"], ["arm.home", "arm.stop", "arm.estop"]])
def test_no_motion_tool_allowed_means_no_check_point(tools: list[str]) -> None:
    env = {**BOB_ENVELOPE, "allowed_tools": tools}
    assert golive.pick_check_point(env) is None
    assert golive.check_point_tool(env) is None


def test_check_run_plan_default_tool_is_unchanged() -> None:
    plan = golive.check_run_plan([0.1, 0.0, 0.1], 0.05)
    assert plan["steps"][0]["tool"] == "arm.move_bounded"


def _bob_manifest(rig: Any) -> None:
    """Rewrite the throwaway cell's ROBOT.md to Bob's tools and workspace, and sign it again."""
    md: Path = rig.root / "ROBOT.md"
    body, _, _ = _strip_sig_footer(md.read_text(encoding="utf-8"))
    data = yaml.safe_load(body)
    emb = data["embodiments"]["so_arm101"]
    emb["allowed_tools"] = list(BOB_TOOLS)
    emb["workspace_box_m"] = {"x": [-0.2, 0.34], "y": [-0.34, 0.34], "z": [-0.3, 0.25]}
    emb["exclusion_boxes_m"] = []
    md.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    sign_manifest(md, rig.root / rig.cell.cfg.private_key_path, rig.cell.cfg.signing_kid)


def test_a_cell_that_names_arm_reach_records_its_l0_check_run(rig, sent) -> None:  # noqa: F811
    _bob_manifest(rig)
    paired(rig)
    assert ready(rig)["tier"] == "L0_OBSERVE"
    rc, term = go(rig, ["", ""])
    out = term.text()
    assert rc == 0, out
    assert f"[ok] {golive.CHECK_RUN_DONE}" in out
    plans = [b for p, b in posts(sent) if p == "/v1/plan/dry-run"]
    assert len(plans) == 1 and plans[0]["steps"][0]["tool"] == "arm.reach"
    after = ready(rig)
    assert after["evidence"]["ok"] is True and after["card"]["waiting"] is False
    assert rig.cell.writes == []


# --- FIXLIST-091 C4 (Q2 L5): the check point stays at or above z = 0.05 m when it can ------------


def test_bob_check_point_is_above_the_table_plane() -> None:
    xyz, _speed = golive.pick_check_point(BOB_ENVELOPE)
    assert xyz[2] >= golive.CHECK_POINT_MIN_Z_M == 0.05, xyz
    ws = BOB_ENVELOPE["workspace"]
    assert all(lo + 0.01 < c < hi - 0.01 for c, lo, hi in zip(xyz, ws["min"], ws["max"]))


def test_check_point_avoids_exclusions_above_the_floor() -> None:
    env = {**BOB_ENVELOPE, "exclusions": [{"min": [-0.2, -0.34, 0.05], "max": [0.1, 0.34, 0.25]}]}
    xyz, _ = golive.pick_check_point(env)
    assert xyz[2] >= 0.05 and xyz[0] > 0.1 + 0.01, xyz


def test_a_workspace_wholly_below_the_floor_still_gets_its_point() -> None:
    env = {**BOB_ENVELOPE, "workspace": {"min": [-0.2, -0.2, -0.3], "max": [0.3, 0.2, 0.04]}}
    xyz, _ = golive.pick_check_point(env)
    assert -0.3 < xyz[2] < 0.04, xyz  # no point at or above 0.05 m: the old choice stands
