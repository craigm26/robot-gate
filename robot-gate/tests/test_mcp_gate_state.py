"""The Python tool server tells HOLD and motors from the gate that serves the cell, and runs no
plan during a HOLD. The gate is robot-gate's real app on a random loopback port, or a socket that
never answers. Software only (0 PL/SIL).
"""

from __future__ import annotations

import socket
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from hitl_support import gate_clean_dry_run  # noqa: E402
from phone_link_support import RealGateRig  # noqa: E402

from robot_gate.gate import acquire_serve_lock  # noqa: E402
from robot_gate.mcp_server import TOOL_DEFINITIONS, RobotGateMCPServer  # noqa: E402
from robot_gate.server import write_hold_file  # noqa: E402

PLAN = {"goal": "look", "steps": [{"name": "look", "tool": "arm.move_bounded", "target_xyz_m": [0.2, 0.0, 0.2], "force_n": 1.0}]}


@pytest.fixture()
def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.delenv("GRAFT_CELL_URL", raising=False)
    r = RealGateRig(tmp_path / "bob", monkeypatch)
    lock = acquire_serve_lock(r.root)
    lock.write_info(host="127.0.0.1", port=r.gate_port)
    try:
        yield r
    finally:
        lock.release()
        r.close()


def _server(rig: Any) -> RobotGateMCPServer:
    return RobotGateMCPServer(rig.root, rig.cell.cfg)


def test_status_says_the_motors_are_on_and_starts_with_the_glance(rig: RealGateRig) -> None:
    c = rig.cell.client
    assert c.post("/v1/snapshot", json={"live": True}).status_code == 200
    assert c.post("/v1/check", json={"live": True}).json()["passed"] is True
    rig.cell.cockpit.attest()
    gate_clean_dry_run(c)
    assert rig.cell.cockpit.promote(arm=True).json().get("armed") is True
    rig.requests.clear()
    st = _server(rig)._call_tool("robot_get_status", {})
    assert next(iter(st)) == "glance_lines"
    assert st["glance_lines"][0] == f"[!] AMBER  bob: {st['glance']['reason']}"
    assert st["glance"]["trust"]["motors"] == "on" and "  L1 · ATOMIC ASSIST: motors on" in st["glance_lines"]
    assert st["gate"]["motors"] == "on" and st["gate"]["hold_latched"] is False
    assert st["mode"] == "armed" and st["estop_latched"] is False and st["trust_tier"] == "L1_ATOMIC_ASSIST"
    assert st["plain"]["mode"] == "The motors are on."
    assert {r[0] for r in rig.requests} == {"GET"}


def test_a_hold_at_the_gate_is_in_the_status_and_refuses_a_plan(rig: RealGateRig) -> None:
    srv = _server(rig)
    assert rig.cell.client.post("/v1/hold", json={"reason": "console_operator_hold"}).status_code == 200
    st = srv._call_tool("robot_get_status", {})
    assert st["glance_lines"][0].startswith("[X] ON HOLD  bob: ")
    assert st["estop_latched"] is True and st["gate"]["hold_latched"] is True
    assert st["plain"]["hold"] == st["glance"]["reason"]
    rows = (rig.root / ".robot-gate" / "audit_log.jsonl").read_text().count("\n")
    rig.requests.clear()
    out = srv._call_tool("robot_execute_plan", PLAN)
    assert out["ok"] is False and out["succeeded"] is False and out["executed_on_hardware"] is False
    assert out["code"] == "SOFTWARE_HOLD_LATCHED"
    assert out["error"] == f"{st['glance']['reason']} Nothing was run. The arm did not move."
    assert out["next_step"].startswith("Next, on the Pi")
    assert {r[0] for r in rig.requests} == {"GET"}
    assert (rig.root / ".robot-gate" / "audit_log.jsonl").read_text().count("\n") == rows


def test_a_plan_without_a_hold_says_the_arm_did_not_move(rig: RealGateRig) -> None:
    srv = _server(rig)
    srv._call_tool("robot_dry_run_plan", PLAN)
    out = srv._call_tool("robot_execute_plan", PLAN)
    assert out["executed_on_hardware"] is False and "The arm did not move." in str(out)
    desc = next(t["description"] for t in TOOL_DEFINITIONS if t["name"] == "robot_execute_plan")
    assert "The arm does not move" in desc and "Refused while a HOLD is on." in desc


def test_a_gate_that_runs_and_does_not_answer_is_not_known(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from hold_support import build_cell

    from robot_gate import phone_cli as pc

    cell = build_cell(tmp_path, monkeypatch)
    srv = RobotGateMCPServer(cell.root, cell.cfg)
    quiet = socket.socket()
    quiet.bind(("127.0.0.1", 0))
    quiet.listen(8)  # accepts, never answers
    lock = acquire_serve_lock(cell.root)
    lock.write_info(host="127.0.0.1", port=quiet.getsockname()[1])
    monkeypatch.setattr(pc, "HTTP_TIMEOUT_S", 0.3, raising=False)
    try:
        st = srv._call_tool("robot_get_status", {})
        out = srv._call_tool("robot_execute_plan", PLAN)
    finally:
        lock.release()
        quiet.close()
    assert st["gate"]["answered"] is False and st["gate"]["running"] is True
    assert st["estop_latched"] is None and st["gate"]["hold_latched"] is None and st["mode"] is None
    assert st["gate"]["motors"] == "not known"
    assert st["plain"]["hold"] == "It is not known if a HOLD is on. The gate did not say."
    assert "did not answer in time" in st["glance_lines"][0]
    assert out["code"] == "GATE_STATE_UNKNOWN" and out["ok"] is False and "Nothing was run." in out["error"]


def test_a_hold_kept_by_a_stopped_gate_counts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from hold_support import build_cell

    from robot_gate import phone_cli as pc

    monkeypatch.setattr(pc, "user_manager_running", lambda: True)
    cell = build_cell(tmp_path, monkeypatch)
    srv = RobotGateMCPServer(cell.root, cell.cfg)
    assert srv._call_tool("robot_get_status", {})["estop_latched"] is False
    write_hold_file(cell.root, "console_operator_hold")
    st = srv._call_tool("robot_get_status", {})
    assert st["estop_latched"] is True and st["glance_lines"][0].startswith("[X] ON HOLD  ")
    assert srv._call_tool("robot_execute_plan", PLAN)["code"] == "SOFTWARE_HOLD_LATCHED"
