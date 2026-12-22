from __future__ import annotations

import io
import json
from pathlib import Path

from fastapi.testclient import TestClient

from robot_gate.gate import GateConfig, run_gate_check
from robot_gate.intent import (
    IntentPlan,
    PlanStep,
    Postcondition,
    dry_run_plan,
    execute_verified_plan,
    freeze_verified_skill,
    verify_postcondition,
)
from robot_gate.manifest import (
    EmbodimentSpec,
    generate_ed25519_keypair,
    load_manifest,
    render_preset_manifest,
    sign_manifest,
)
from robot_gate.mcp_server import RobotGateMCPServer
from robot_gate.server import RobotGateRuntime, create_app
from robot_gate.telemetry import HardwareSnapshot, StaticBaselineProvider, TelemetryProvider


class _LiveMockProvider(TelemetryProvider):
    def __init__(self, snap: HardwareSnapshot) -> None:
        self._snap = snap

    def read_snapshot(self, embodiment: EmbodimentSpec) -> HardwareSnapshot:
        from dataclasses import replace

        return replace(self._snap, source="mock_live_bus")


def _make_fairino_workspace(root: Path) -> GateConfig:
    m = root / "ROBOT.md"
    m.write_text(render_preset_manifest("fairino-fr5"), encoding="utf-8")
    cfg = GateConfig(embodiment="fairino_fr5", require_signed_manifest=True, signing_kid="intent-1")
    priv = root / cfg.private_key_path  # type: ignore[operator]
    pub = root / cfg.public_key_path  # type: ignore[operator]
    generate_ed25519_keypair(priv, pub)
    sign_manifest(m, priv, cfg.signing_kid)
    cfg.save(root / "gate.yaml")
    emb = load_manifest(m).get_embodiment(cfg.embodiment)
    snap = StaticBaselineProvider().read_snapshot(emb)
    snap.save(root / cfg.hardware_profile_path)
    receipt = run_gate_check(root, cfg, telemetry_provider=_LiveMockProvider(snap), sim_only=False)
    assert receipt.passed
    return cfg


def test_swept_path_collision_blocked_even_when_endpoints_are_safe(tmp_path: Path) -> None:
    cfg = _make_fairino_workspace(tmp_path)
    # Fairino spindle exclusion zone: X[0.32..0.85], Y[-0.25..0.25], Z[0.55..1.15]
    # Both endpoints are SAFE (below spindle at Z=0.45 and behind spindle at X=0.10, Z=0.80),
    # OR passing across Y=-0.40 -> Y=+0.40 at X=0.55, Z=0.75 slices straight through the spindle!
    plan = IntentPlan(
        goal="Move across spindle without retracting",
        steps=[
            PlanStep(name="left_of_spindle", tool="arm.move_bounded", target_xyz_m=(0.55, -0.40, 0.75)),
            PlanStep(name="right_of_spindle", tool="arm.move_bounded", target_xyz_m=(0.55, 0.40, 0.75)),
        ],
    )
    res = dry_run_plan(tmp_path, cfg, plan)
    assert not res.approved
    assert any("swept path" in f and "cnc_spindle_head" in f for f in res.failures)


def test_postcondition_retry_and_recovery_then_skill_freeze(tmp_path: Path) -> None:
    cfg = _make_fairino_workspace(tmp_path)
    rt = RobotGateRuntime(tmp_path, cfg)
    # Arming needs a signed AUTHORIZE (covered in test_hitl_authorize.py); the retry and recovery
    # logic under test runs the same way in simulation.
    armed, arm_msg = rt.arm()
    assert armed is False and "HITL_AUTHORIZATION_REQUIRED" in arm_msg

    plan = IntentPlan(
        goal="Pick aluminum blank and seat in vise",
        steps=[
            PlanStep(
                name="grasp_blank",
                tool="arm.move_bounded",
                target_xyz_m=(0.05, -0.20, 0.30),
                force_n=12.0,
                max_retries=1,
                postcondition=Postcondition(
                    gripper_width_mm=(14.0, 24.0),
                    min_load_ratio=0.10,
                    tcp_tolerance_mm=5.0,
                    camera_object_detected="al_blank",
                ),
            ),
            PlanStep(
                name="seat_in_vise",
                tool="arm.move_bounded",
                target_xyz_m=(0.20, 0.0, 0.30),
                force_n=18.0,
                postcondition=Postcondition(tcp_tolerance_mm=3.0),
            ),
        ],
    )
    dry = dry_run_plan(tmp_path, cfg, plan)
    assert dry.approved, dry.failures

    # Attempt 1 simulates EMPTY_GRASP (gripper closed to 2mm); Attempt 2 succeeds!
    def flaky_sensor(step: PlanStep, attempt: int) -> dict:
        if step.name == "grasp_blank" and attempt == 1:
            return {
                "gripper_width_mm": 2.0,
                "load_ratio": 0.02,
                "tcp_mm": [50.0, -200.0, 300.0],
                "detected_objects": ["al_blank"],
            }
        return {
            "gripper_width_mm": 18.5,
            "load_ratio": 0.24,
            "tcp_mm": [step.target_xyz_m[0] * 1000.0, step.target_xyz_m[1] * 1000.0, step.target_xyz_m[2] * 1000.0],
            "detected_objects": ["al_blank"],
        }

    ex = execute_verified_plan(rt, plan, dry_run=dry, sensor_observer=flaky_sensor)
    assert ex.succeeded, ex.error
    assert ex.step_records[0].attempts == 2
    assert ex.step_records[0].postcondition_code == "VERIFIED"
    # A plan writes nothing to a servo, and the reply says so next to ``succeeded``.
    said = ex.to_dict()
    assert said["succeeded"] is True and said["executed_on_hardware"] is False
    assert said["plain"] == "The plan passed its checks. The arm did not move."

    skill_path = freeze_verified_skill(tmp_path, cfg, plan, ex, "load_al_blank")
    assert skill_path.exists() and skill_path.name == "load_al_blank.yaml"


def test_postcondition_tcp_mismatch_gives_actionable_recovery_hint() -> None:
    res = verify_postcondition(
        Postcondition(tcp_tolerance_mm=2.0),
        target_xyz_m=(0.10, 0.20, 0.30),
        observed={"tcp_mm": [108.5, 200.0, 297.0]},
    )
    assert not res.passed
    assert res.code == "TCP_MISMATCH"
    assert "+8.5" in res.recovery_hint


def test_mcp_stdio_full_closed_loop_session(tmp_path: Path) -> None:
    cfg = _make_fairino_workspace(tmp_path)
    srv = RobotGateMCPServer(tmp_path, cfg)

    plan_args = {
        "goal": "Pick and place verified block",
        "steps": [
            {
                "name": "approach_and_pick",
                "tool": "arm.move_bounded",
                "target_xyz_m": [0.05, -0.15, 0.28],
                "force_n": 10.0,
                "postcondition": {"gripper_width_mm": [15.0, 22.0], "min_load_ratio": 0.12},
            },
            {
                "name": "place_block",
                "tool": "arm.move_bounded",
                "target_xyz_m": [0.15, 0.10, 0.28],
                "force_n": 8.0,
                "postcondition": {"tcp_tolerance_mm": 2.0},
            },
        ],
    }

    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "robot_get_status", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "robot_dry_run_plan", "arguments": plan_args}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "robot_execute_plan", "arguments": plan_args}},
        {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "robot_freeze_skill", "arguments": {"skill_name": "mcp_pick_place"}}},
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "robot_verify_audit", "arguments": {}}},
    ]

    inp = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
    out = io.StringIO()
    srv.serve_stdio(inp=inp, out=out)

    responses = [json.loads(ln) for ln in out.getvalue().splitlines() if ln.strip()]
    by_id = {r["id"]: r for r in responses}
    assert by_id[1]["result"]["serverInfo"]["name"] == "graft-robot-gate"
    tool_names = {t["name"] for t in by_id[2]["result"]["tools"]}
    assert len(by_id[2]["result"]["tools"]) == 35
    assert {
        "robot_get_status",
        "robot_scaffold_cell",
        "compliance_pack",
        "ros2_generate_bundle",
        "vault_status",
        "connect_agent",
        "graft_passport_verify",
        "graft_registry_check",
    }.issubset(tool_names)

    dry_payload = json.loads(by_id[4]["result"]["content"][0]["text"])
    assert dry_payload["approved"] is True and dry_payload["swept_samples_checked"] == 9

    exec_payload = json.loads(by_id[5]["result"]["content"][0]["text"])
    assert exec_payload["succeeded"] is True and exec_payload["completed_steps"] == 2

    # robot-gate 0.10.0 (G2): the MCP tool carries no person's approval, so a freeze is refused.
    freeze_payload = json.loads(by_id[6]["result"]["content"][0]["text"])
    assert freeze_payload["ok"] is False and freeze_payload["code"] == "SKILL_FREEZE_APPROVAL_REQUIRED"
    assert not (tmp_path / "skills" / "mcp_pick_place.yaml").exists()

    audit_payload = json.loads(by_id[7]["result"]["content"][0]["text"])
    assert audit_payload["valid"] is True


def test_http_plan_endpoints(tmp_path: Path) -> None:
    cfg = _make_fairino_workspace(tmp_path)
    client = TestClient(create_app(tmp_path, cfg))
    plan_payload = {
        "goal": "HTTP verified move",
        "steps": [
            {"name": "p1", "tool": "arm.move_bounded", "target_xyz_m": [0.05, 0.0, 0.30], "force_n": 8.0},
            {"name": "p2", "tool": "arm.move_bounded", "target_xyz_m": [0.15, 0.1, 0.30], "force_n": 8.0},
        ],
    }
    # Executing before dry-run must refuse
    unapproved = client.post("/v1/plan/execute", json=plan_payload).json()
    assert unapproved["succeeded"] is False

    # Dry-run -> execute -> freeze -> list skills
    assert client.post("/v1/plan/dry-run", json=plan_payload).json()["approved"] is True
    assert client.post("/v1/plan/execute", json=plan_payload).json()["succeeded"] is True
    # robot-gate 0.10.0 (G2): the token alone cannot freeze; a person's skill.freeze approval is needed.
    refused = client.post("/v1/skills/freeze", json={"skill_name": "http_move"})
    assert refused.status_code == 403 and refused.json()["code"] == "SKILL_FREEZE_APPROVAL_REQUIRED"
    assert "http_move.yaml" not in client.get("/v1/skills").json()["skills"]
