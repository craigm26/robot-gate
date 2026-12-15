"""P0-P2 Datacenter Operations Platform controls inside robot-gate:
  (a) P0 Local Gate Enforcement: SensorFabric hard gates & ZoneLease keep-outs
      wired into /v1/plan/dry-run, /v1/plan/execute, /v1/bob/move, /v1/invoke, and gate.py.
  (b) P1 ShopSwarmBoard HTTP & MCP exposure with datacenter + factory roles,
      hierarchical scope_uri filtering, and fail-closed scoped segment HOLD (0 PL/SIL).
  (c) P2 Remote-NOC L0_OBSERVE supervision mode in phone_link.py, device_auth.py, and server.py:
      permits read-only status/fabric/swarm inspection + immediate HOLD over non-LAN/ZTNA links,
      strictly denies (403 ERR_REMOTE_ACTUATION_DENIED) actuation and L1+ escalation unless
      verified local physical-presence E-stop or ISO 13849-1 hardware-interlock attestation is active.

All software checks here carry 0 PL/SIL functional-safety credit and never replace hardwired
ISO 13850 E-stops or ISO 13849-1 safety relays.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import ssl
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from fastapi.testclient import TestClient

from robot_gate import device_auth as da
from robot_gate import phone_link as pl
from robot_gate.gate import GateConfig, evaluate_fabric_and_zone_gates, run_gate_check
from robot_gate.manifest import (
    generate_ed25519_keypair,
    load_manifest,
    render_preset_manifest,
    sign_manifest,
)
from robot_gate.mcp_server import RobotGateMCPServer
from robot_gate.mechanics import EndEffectorConfig, GraspIntent
from robot_gate.server import create_app
from robot_gate.shop_swarm import (
    DATACENTER_AGENT_ROLES,
    FACTORY_AGENT_ROLES,
    SUPPORTED_AGENT_ROLES,
    ShopSwarmBoard,
    normalize_scope_uri,
    scope_matches,
)
from robot_gate.telemetry import StaticBaselineProvider


def _make_signed_cell(root: Path, preset: str = "so-arm101") -> GateConfig:
    emb_map = {"ur5e": "ur5e", "so-arm101": "so_arm101", "fairino-fr5": "fairino_fr5"}
    m_path = root / "ROBOT.md"
    m_path.write_text(render_preset_manifest(preset), encoding="utf-8")
    cfg = GateConfig(
        embodiment=emb_map[preset],
        require_signed_manifest=True,
        signing_kid="dc-p0-p2-test-key",
    )
    priv = root / cfg.private_key_path  # type: ignore[operator]
    pub = root / cfg.public_key_path  # type: ignore[operator]
    generate_ed25519_keypair(priv, pub)
    sign_manifest(m_path, priv, cfg.signing_kid)
    cfg.save(root / "gate.yaml")
    emb = load_manifest(m_path).get_embodiment(cfg.embodiment)
    StaticBaselineProvider().read_snapshot(emb).save(root / cfg.hardware_profile_path)
    rec = run_gate_check(root, cfg, sim_only=True)
    assert rec.sim_only_passed is True
    return cfg


def _sample_intent_plan(extra: dict[str, Any] | None = None) -> dict[str, Any]:
    plan: dict[str, Any] = {
        "goal": "inspect_rack_bay",
        "steps": [
            {
                "name": "approach_safe",
                "tool": "arm.move_bounded",
                "target_xyz_m": [0.16, 0.0, 0.14],
                "force_n": 2.0,
                "velocity_mps": 0.1,
            },
            {
                "name": "inspect_point",
                "tool": "arm.move_bounded",
                "target_xyz_m": [0.18, 0.02, 0.16],
                "force_n": 2.0,
                "velocity_mps": 0.1,
            },
        ],
    }
    if extra:
        plan.update(extra)
    return plan


# ==============================================================================
# (a) P0 Local Gate Enforcement: SensorFabric Hard Gates & ZoneLease Keep-Outs
# ==============================================================================


def test_p0_single_robot_backward_compat_passes_without_fabric_or_leases(tmp_path: Path) -> None:
    cfg = _make_signed_cell(tmp_path)
    app = create_app(tmp_path, cfg)
    client = TestClient(app)

    mv = client.post("/v1/bob/move", json={"pose": "ready", "live_hardware": False})
    assert mv.status_code == 200 and mv.json()["decision"] == "ALLOW"

    dr = client.post("/v1/plan/dry-run", json=_sample_intent_plan())
    assert dr.status_code == 200 and dr.json()["approved"] is True

    ex = client.post("/v1/plan/execute", json=_sample_intent_plan())
    assert ex.status_code == 200 and ex.json()["succeeded"] is True

    inv = client.post(
        "/v1/invoke",
        json={"tool": "arm.move_bounded", "target_xyz_m": [0.16, 0.0, 0.14], "force_n": 1.0, "velocity_mps": 0.1},
    )
    assert inv.status_code == 200 and inv.json()["decision"] == "ALLOW"


def test_p0_sensor_fabric_hard_gate_blocks_all_local_actuation_paths(tmp_path: Path) -> None:
    cfg = _make_signed_cell(tmp_path)
    app = create_app(tmp_path, cfg)
    client = TestClient(app)
    runtime = app.state.runtime

    # Pre-approve a dry-run BEFORE sensor violation so we can verify /v1/plan/execute also fails closed
    pre_dr = client.post("/v1/plan/dry-run", json=_sample_intent_plan())
    assert pre_dr.status_code == 200 and pre_dr.json()["approved"] is True

    # Register a hard_gate sensor with no reading yet -> ERR_SENSOR_STALE
    reg = client.post(
        "/v1/sensors/register",
        json={
            "sensor_id": "row3_spindle_interlock",
            "modality": "process_identity",
            "frame_id": "cell_base",
            "freshness_ttl_ms": 5000,
            "criticality": "hard_gate",
            "drift_bounds": {"require_spindle_stopped": True},
        },
    )
    assert reg.status_code == 200

    # 1. /v1/bob/move fails closed (ERR_SENSOR_STALE)
    mv_stale = client.post("/v1/bob/move", json={"pose": "ready", "live_hardware": False})
    assert mv_stale.status_code == 200
    assert mv_stale.json()["decision"] == "DENY"
    assert mv_stale.json()["code"] == "ERR_SENSOR_STALE"

    # 2. /v1/plan/dry-run (intent.plan and bob.move) fail closed
    dr_stale = client.post("/v1/plan/dry-run", json=_sample_intent_plan())
    assert dr_stale.status_code == 200
    assert dr_stale.json()["approved"] is False
    assert dr_stale.json()["code"] == "ERR_SENSOR_STALE"

    dr_bob_stale = client.post(
        "/v1/plan/dry-run",
        json={"kind": "bob.move", "args": {"pose": "ready"}},
    )
    assert dr_bob_stale.status_code == 200
    assert dr_bob_stale.json()["approved"] is False
    assert dr_bob_stale.json()["code"] == "ERR_SENSOR_STALE"

    # 3. /v1/plan/execute on previously-approved plan fails closed
    ex_stale = client.post("/v1/plan/execute", json=_sample_intent_plan())
    assert ex_stale.status_code == 200
    assert ex_stale.json()["succeeded"] is False
    assert ex_stale.json()["code"] == "ERR_SENSOR_STALE"

    # 4. /v1/invoke fails closed
    inv_stale = client.post(
        "/v1/invoke",
        json={"tool": "arm.move_bounded", "target_xyz_m": [0.16, 0.0, 0.14], "force_n": 1.0, "velocity_mps": 0.1},
    )
    assert inv_stale.status_code == 200
    assert inv_stale.json()["decision"] == "DENY"
    assert inv_stale.json()["code"] == "ERR_SENSOR_STALE"

    # 5. gate.py run_gate_check with sensor_fabric fails closed in sensor_and_zone_gates stage
    rec_stale = run_gate_check(tmp_path, cfg, sim_only=True, sensor_fabric=runtime.sensor_fabric)
    assert rec_stale.sim_only_passed is False
    assert rec_stale.stage_status("sensor_and_zone_gates") == "FAIL"

    # Ingest active violation (spindle running) -> ERR_SPINDLE_INTERLOCK
    ing_bad = client.post(
        "/v1/sensors/ingest",
        json={"sensor_id": "row3_spindle_interlock", "payload": {"spindle_rpm": 4500}},
    )
    assert ing_bad.status_code == 200 and ing_bad.json()["ok"] is False

    mv_spin = client.post("/v1/bob/move", json={"pose": "ready", "live_hardware": False})
    assert mv_spin.json()["decision"] == "DENY"
    assert mv_spin.json()["code"] == "ERR_SPINDLE_INTERLOCK"

    # Ingest nominal safe reading (spindle stopped) -> all local paths recover cleanly
    ing_ok = client.post(
        "/v1/sensors/ingest",
        json={"sensor_id": "row3_spindle_interlock", "payload": {"spindle_rpm": 0}},
    )
    assert ing_ok.status_code == 200 and ing_ok.json()["ok"] is True

    assert client.post("/v1/bob/move", json={"pose": "ready", "live_hardware": False}).json()["decision"] == "ALLOW"
    assert client.post("/v1/plan/dry-run", json=_sample_intent_plan()).json()["approved"] is True
    assert client.post("/v1/plan/execute", json=_sample_intent_plan()).json()["succeeded"] is True
    rec_ok = run_gate_check(tmp_path, cfg, sim_only=True, sensor_fabric=runtime.sensor_fabric)
    assert rec_ok.stage_status("sensor_and_zone_gates") == "PASS"


def test_p0_zone_lease_keepout_enforced_across_local_actuation_and_toctou(tmp_path: Path) -> None:
    cfg = _make_signed_cell(tmp_path)
    app = create_app(tmp_path, cfg)
    client = TestClient(app)
    runtime = app.state.runtime

    # 1. Explicit unheld zone_id fails closed across bob/move, plan/dry-run, invoke, and gate.py
    mv_unheld = client.post(
        "/v1/bob/move",
        json={"pose": "ready", "live_hardware": False, "zone_id": "row3_hot_aisle"},
    )
    assert mv_unheld.status_code == 200
    assert mv_unheld.json()["decision"] == "DENY"
    assert mv_unheld.json()["code"] == "ERR_ZONE_LEASE_CONFLICT"

    grip_unheld = client.post(
        "/v1/gripper/command",
        json={"action": "close", "position_pct": 40.0, "live_hardware": False, "zone_id": "row3_hot_aisle"},
    )
    assert grip_unheld.status_code == 200
    assert grip_unheld.json()["decision"] == "DENY"
    assert grip_unheld.json()["code"] == "ERR_ZONE_LEASE_CONFLICT"

    dr_unheld = client.post(
        "/v1/plan/dry-run",
        json=_sample_intent_plan({"zone_id": "row3_hot_aisle"}),
    )
    assert dr_unheld.status_code == 200
    assert dr_unheld.json()["approved"] is False
    assert dr_unheld.json()["code"] == "ERR_ZONE_LEASE_CONFLICT"

    ok_g, code_g, _, _ = evaluate_fabric_and_zone_gates(
        zone_lease_manager=runtime.zone_lease_manager,
        actor_id="so_arm101",
        zone_id="row3_hot_aisle",
    )
    assert ok_g is False and code_g == "ERR_ZONE_LEASE_CONFLICT"

    # 2. Conflicting lease held by ANOTHER robot blocks local actuation even without explicit zone_id
    acq_other = client.post(
        "/v1/interop/lease",
        json={
            "action": "acquire",
            "zone_id": "row3_hot_aisle",
            "holder_robot_id": "heavy_manipulator_01",
            "ttl_ms": 4000,
        },
    )
    assert acq_other.status_code == 200
    other_lease_id = acq_other.json()["lease"]["lease_id"]

    mv_conflict = client.post("/v1/bob/move", json={"pose": "ready", "live_hardware": False})
    assert mv_conflict.json()["decision"] == "DENY"
    assert mv_conflict.json()["code"] == "ERR_ZONE_LEASE_CONFLICT"

    dr_conflict = client.post("/v1/plan/dry-run", json=_sample_intent_plan())
    assert dr_conflict.json()["approved"] is False
    assert dr_conflict.json()["code"] == "ERR_ZONE_LEASE_CONFLICT"

    # Release other robot's lease and acquire for local cell robot ('so_arm101')
    rel_other = client.post(
        "/v1/interop/lease",
        json={
            "action": "release",
            "zone_id": "row3_hot_aisle",
            "lease_id": other_lease_id,
            "holder_robot_id": "heavy_manipulator_01",
        },
    )
    assert rel_other.status_code == 200

    acq_self = client.post(
        "/v1/interop/lease",
        json={
            "action": "acquire",
            "zone_id": "row3_hot_aisle",
            "holder_robot_id": "so_arm101",
            "ttl_ms": 4000,
        },
    )
    assert acq_self.status_code == 200
    self_lease_id = acq_self.json()["lease"]["lease_id"]

    # Local robot now holds the lease -> bob/move & dry-run ALLOW
    assert (
        client.post(
            "/v1/bob/move",
            json={"pose": "ready", "live_hardware": False, "zone_id": "row3_hot_aisle"},
        ).json()["decision"]
        == "ALLOW"
    )
    dr_held = client.post("/v1/plan/dry-run", json=_sample_intent_plan({"zone_id": "row3_hot_aisle"}))
    assert dr_held.status_code == 200 and dr_held.json()["approved"] is True

    # 3. TOCTOU guard: release lease before /v1/plan/execute -> execute MUST fail closed!
    rel_self = client.post(
        "/v1/interop/lease",
        json={
            "action": "release",
            "zone_id": "row3_hot_aisle",
            "lease_id": self_lease_id,
            "holder_robot_id": "so_arm101",
        },
    )
    assert rel_self.status_code == 200

    ex_after_release = client.post("/v1/plan/execute", json=_sample_intent_plan())
    assert ex_after_release.status_code == 200
    assert ex_after_release.json()["succeeded"] is False
    assert ex_after_release.json()["code"] == "ERR_ZONE_LEASE_CONFLICT"


# ==============================================================================
# (b) P1 ShopSwarmBoard HTTP & MCP Exposure, Datacenter Roles & Scoped Segment HOLD
# ==============================================================================


def test_p1_shop_swarm_datacenter_roles_scopes_and_handoff_segment_hold() -> None:
    expected_dc = {
        "micro_inspector",
        "heavy_manipulator",
        "quadruped_patrol",
        "human_remote_hands",
        "noc_supervisor",
    }
    expected_factory = {
        "cnc-tender",
        "material-handler",
        "qc-inspector",
        "safety-gate",
        "profit-optimizer",
    }
    assert DATACENTER_AGENT_ROLES == expected_dc
    assert FACTORY_AGENT_ROLES == expected_factory
    assert SUPPORTED_AGENT_ROLES == (expected_dc | expected_factory)

    assert normalize_scope_uri("scope://dc-ia/hall-2/pod-a/row-3/") == "scope://dc-ia/hall-2/pod-a/row-3"
    assert scope_matches("scope://dc-ia/hall-2/pod-a/row-3/rack-12", "scope://dc-ia/hall-2/pod-a/row-3") is True
    assert scope_matches("scope://dc-ia/hall-2/pod-b/row-1", "scope://dc-ia/hall-2/pod-a") is False
    assert scope_matches(None, "scope://dc-ia/hall-2") is False

    for bad in ("http://dc-ia/hall-2", "scope://dc-ia/../etc", "scope://", "scope://hall 2"):
        with pytest.raises(ValueError, match="INVALID_SCOPE_URI"):
            normalize_scope_uri(bad)

    board = ShopSwarmBoard(board_id="dc-ia-hall2")
    ee = EndEffectorConfig(family="parallel_2f", name="test_2f", max_payload_kg=2.0, force_range_n=(5.0, 80.0))
    board.register_agent(
        "heavy-01",
        role="heavy_manipulator",
        workspace_min=(-1.0, -1.0, 0.0),
        workspace_max=(1.0, 1.0, 1.5),
        end_effector=ee,
        current_xyz=(0.0, 0.0, 0.5),
        scope_uri="scope://dc-ia/hall-2/pod-a/row-3",
    )
    board.register_agent(
        "duck-r3",
        role="micro_inspector",
        workspace_min=(-1.0, -1.0, 0.0),
        workspace_max=(1.0, 1.0, 1.5),
        end_effector=ee,
        current_xyz=(0.2, 0.0, 0.2),
        scope_uri="scope://dc-ia/hall-2/pod-a/row-3",
    )
    # Engage scoped segment HOLD on Pod A -> handoff inside Pod A/Row 3 fails closed with HOLD
    hold_res = board.engage_segment_hold(
        scope_uri="scope://dc-ia/hall-2/pod-a",
        reason="coolant_drip_detected",
        source="microduck_r3",
    )
    assert hold_res["hold_latched"] is True
    assert hold_res["software_pl_sil_credit"] == 0
    assert hold_res["is_hardware_estop"] is False

    outcome = board.propose_handoff(
        "heavy-01",
        "duck-r3",
        target_xyz=(0.15, 0.0, 0.3),
        grasp_intent=GraspIntent(
            part_id="uqd_cap",
            material="aluminum_6061_t6",
            mass_kg=0.2,
            grasp_width_mm=30.0,
            commanded_force_n=25.0,
        ),
    )
    assert outcome.allowed is False
    assert outcome.status == "HOLD"
    assert any("SEGMENT_HOLD_ACTIVE" in r for r in outcome.reasons)
    assert board.verify_chain().valid is True


def test_p1_swarm_http_routes_and_scoped_segment_hold(tmp_path: Path) -> None:
    cfg = _make_signed_cell(tmp_path)
    # Local cell sits in Pod B Row 1 so we can verify segment HOLD isolation vs global escalation
    app = create_app(tmp_path, cfg, cell_scope_uri="scope://dc-ia/hall-2/pod-b/row-1")
    client = TestClient(app)

    # 1. Create tasks across Pod A (Row 3) and Pod B (Row 1) with datacenter roles
    t_a = client.post(
        "/v1/swarm/tasks",
        json={
            "title": "Verify UQD seating rear Rack A14",
            "role": "micro_inspector",
            "scope_uri": "scope://dc-ia/hall-2/pod-a/row-3/rack-a14",
            "priority": "high",
            "payload": {"ticket": "INC-9041", "u_slot": 4},
        },
    )
    assert t_a.status_code == 200
    body_a = t_a.json()
    assert body_a["ok"] is True
    assert body_a["software_pl_sil_credit"] == 0
    task_a_id = body_a["task"]["task_id"]

    t_b = client.post(
        "/v1/swarm/tasks",
        json={
            "title": "Cold aisle thermal sweep Pod B",
            "role": "quadruped_patrol",
            "scope_uri": "scope://dc-ia/hall-2/pod-b/row-1",
            "priority": "normal",
        },
    )
    assert t_b.status_code == 200
    task_b_id = t_b.json()["task"]["task_id"]

    # Invalid role & invalid scope_uri fail closed with 422
    assert client.post("/v1/swarm/tasks", json={"title": "Bad", "role": "untrusted_role"}).status_code == 422
    assert (
        client.post(
            "/v1/swarm/tasks",
            json={"title": "Bad scope", "role": "noc_supervisor", "scope_uri": "http://bad"},
        ).status_code
        == 422
    )

    # 2. Hierarchical GET /v1/swarm/board?scope_uri=...
    b_pod_a = client.get("/v1/swarm/board", params={"scope_uri": "scope://dc-ia/hall-2/pod-a"}).json()
    assert [t["task_id"] for t in b_pod_a["tasks"]] == [task_a_id]
    assert b_pod_a["chain_integrity"]["valid"] is True
    assert b_pod_a["software_pl_sil_credit"] == 0

    b_hall = client.get("/v1/swarm/board", params={"scope_uri": "scope://dc-ia/hall-2"}).json()
    assert {t["task_id"] for t in b_hall["tasks"]} == {task_a_id, task_b_id}

    b_wild = client.get("/v1/swarm/board", params={"scope_uri": "scope://*"}).json()
    assert {t["task_id"] for t in b_wild["tasks"]} == {task_a_id, task_b_id}
    assert b_wild["scope_filter"] is None

    # 3. Scoped Segment HOLD on Pod A / Row 3 blocks Pod A claims without halting unrelated Pod B
    hold_a = client.post(
        "/v1/swarm/hold",
        json={
            "scope_uri": "scope://dc-ia/hall-2/pod-a/row-3",
            "reason": "HOLD_PINCHED_FIBER",
            "source": "duck-r3",
        },
    )
    assert hold_a.status_code == 200
    ha = hold_a.json()
    assert ha["ok"] is True and ha["hold_latched"] is True
    assert ha["local_cell_latched"] is False  # Pod B cell untouched
    assert task_a_id in ha["affected_task_ids"]
    assert task_b_id not in ha["affected_task_ids"]
    assert ha["software_pl_sil_credit"] == 0
    assert ha["is_hardware_estop"] is False

    # Claiming task in held Pod A fails closed with 409 ERR_SEGMENT_HOLD_ACTIVE
    claim_a = client.post(
        f"/v1/swarm/tasks/{task_a_id}/claim",
        json={"agent_id": "duck-r3", "role": "micro_inspector"},
    )
    assert claim_a.status_code == 409
    assert claim_a.json()["code"] == "ERR_SEGMENT_HOLD_ACTIVE"

    # Unrelated Pod B task can still be claimed and completed cleanly
    bad_role = client.post(
        f"/v1/swarm/tasks/{task_b_id}/claim",
        json={"agent_id": "duck-r3", "role": "micro_inspector"},
    )
    assert bad_role.status_code == 422 and bad_role.json()["code"] == "ERR_ROLE_MISMATCH"

    claim_b = client.post(
        f"/v1/swarm/tasks/{task_b_id}/claim",
        json={"agent_id": "go2-podb", "role": "quadruped_patrol"},
    )
    assert claim_b.status_code == 200 and claim_b.json()["task"]["status"] == "CLAIMED"

    wrong_owner = client.post(
        f"/v1/swarm/tasks/{task_b_id}/complete",
        json={"agent_id": "other-bot", "outcome": "verified"},
    )
    assert wrong_owner.status_code == 403 and wrong_owner.json()["code"] == "ERR_TASK_NOT_OWNER"

    comp_b = client.post(
        f"/v1/swarm/tasks/{task_b_id}/complete",
        json={
            "agent_id": "go2-podb",
            "outcome": "verified",
            "evidence": {"max_temp_c": 24.1, "redfish_ok": True},
        },
    )
    assert comp_b.status_code == 200
    assert comp_b.json()["task"]["status"] == "COMPLETED"
    assert comp_b.json()["task"]["outcome"] == "verified"

    # 4. Wildcard 'scope://*' latches clean global '*', and malformed scope_uri FAILS CLOSED to global '*'
    hold_wild = client.post(
        "/v1/swarm/hold",
        json={"scope_uri": "scope://*", "reason": "wildcard_global_hold"},
    )
    assert hold_wild.status_code == 200
    hw = hold_wild.json()
    assert hw["hold_latched"] is True
    assert hw["scope_uri"] == "*"
    assert hw["local_cell_latched"] is True
    assert "scope_fallback" not in hw

    hold_bad = client.post(
        "/v1/swarm/hold",
        json={"scope_uri": "scope://../malformed", "reason": "emergency_stop_test"},
    )
    assert hold_bad.status_code == 200
    hb = hold_bad.json()
    assert hb["hold_latched"] is True
    assert hb["scope_uri"] == "*"
    assert hb["local_cell_latched"] is True
    assert hb["software_pl_sil_credit"] == 0
    assert "global_fail_closed" in hb["scope_fallback"]
    assert app.state.runtime.estop_latched is True


def test_p1_swarm_mcp_tools_lifecycle_and_hold(tmp_path: Path) -> None:
    cfg = _make_signed_cell(tmp_path)
    srv = RobotGateMCPServer(tmp_path, cfg)

    reqs = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "swarm_create_task",
                "arguments": {
                    "title": "Check rear coolant manifold U04",
                    "role": "micro_inspector",
                    "scope_uri": "scope://dc-ia/hall-1/pod-c/row-2",
                    "priority": "critical",
                },
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "swarm_board_status",
                "arguments": {"scope_uri": "scope://dc-ia/hall-1/pod-c"},
            },
        },
    ]
    inp = io.StringIO("\n".join(json.dumps(r) for r in reqs) + "\n")
    out = io.StringIO()
    srv.serve_stdio(inp=inp, out=out)
    by_id = {r["id"]: r for r in (json.loads(ln) for ln in out.getvalue().splitlines() if ln.strip())}

    created = json.loads(by_id[1]["result"]["content"][0]["text"])
    assert created["ok"] is True and created["software_pl_sil_credit"] == 0
    tid = created["task"]["task_id"]

    snap = json.loads(by_id[2]["result"]["content"][0]["text"])
    assert len(snap["tasks"]) == 1 and snap["tasks"][0]["task_id"] == tid
    assert snap["chain_integrity"]["valid"] is True

    claimed = srv._call_tool("swarm_claim_task", {"task_id": tid, "agent_id": "duck-c2", "role": "micro_inspector"})
    assert claimed["ok"] is True and claimed["task"]["status"] == "CLAIMED"

    completed = srv._call_tool(
        "swarm_complete_task",
        {"task_id": tid, "agent_id": "duck-c2", "outcome": "verified", "evidence": {"dry": True}},
    )
    assert completed["ok"] is True and completed["task"]["status"] == "COMPLETED"

    held = srv._call_tool(
        "swarm_segment_hold",
        {"scope_uri": "scope://dc-ia/hall-1/pod-c", "reason": "noc_inspection_pause"},
    )
    assert held["ok"] is True and held["hold_latched"] is True and held["software_pl_sil_credit"] == 0


# ==============================================================================
# (c) P2 Remote-NOC L0_OBSERVE Mode (device_auth, server.py, phone_link.py)
# ==============================================================================


def test_p2_bind_address_problem_preserves_lan_rules_and_allows_remote_noc_ztna() -> None:
    # Existing local_lan rules stay 100% intact: tailnet/VPN/wildcard remain blocked
    assert pl.lan_address_problem("100.64.10.2", "tailscale0") is not None
    assert pl.bind_address_problem("100.64.10.2", "tailscale0", session_mode="local_lan") is not None
    assert pl.bind_address_problem("10.200.0.4", "wg0", session_mode="local_lan") is not None
    assert pl.bind_address_problem("192.168.1.25", "eth0", session_mode="local_lan") is None

    # Remote-NOC L0_OBSERVE permits explicit ZTNA / tailnet / WireGuard addresses
    assert pl.bind_address_problem("100.64.10.2", "tailscale0", session_mode="remote_noc_observe") is None
    assert pl.bind_address_problem("10.200.0.4", "wg0", session_mode="remote_noc_observe") is None
    assert pl.bind_address_problem("10.200.0.4", "tun0", session_mode="remote_noc_observe") is None
    # Still rejects wildcard and loopback even in remote_noc_observe mode
    assert pl.bind_address_problem("0.0.0.0", None, session_mode="remote_noc_observe") is not None
    assert pl.bind_address_problem("::", None, session_mode="remote_noc_observe") is not None
    assert pl.bind_address_problem("127.0.0.1", "lo", session_mode="remote_noc_observe") is not None


def test_p2_server_remote_noc_observe_allows_observe_and_hold_denies_actuation_and_l1_promotion(
    tmp_path: Path,
) -> None:
    cfg = _make_signed_cell(tmp_path)
    app = create_app(tmp_path, cfg, session_mode=da.SESSION_MODE_REMOTE_NOC_OBSERVE)
    client = TestClient(app)
    runtime = app.state.runtime

    # Issue a cryptographically distinct remote_noc bearer (read + hold only)
    rec, noc_token = runtime.device_bearers.issue(label="noc-console-1", kind="remote_noc")
    assert rec.session_mode == da.SESSION_MODE_REMOTE_NOC_OBSERVE
    assert set(rec.scopes) == {da.SCOPE_READ, da.SCOPE_HOLD}
    with pytest.raises(ValueError):
        runtime.device_bearers.issue(label="bad", kind="remote_noc", session_mode="local_lan")

    noc_headers = {"Authorization": f"Bearer {noc_token}"}

    # 1. Read-only status, sensor fabric, and swarm board succeed
    st = client.get("/v1/status", headers=noc_headers)
    assert st.status_code == 200 and st.json()["session_mode"] == da.SESSION_MODE_REMOTE_NOC_OBSERVE
    assert client.get("/v1/sensors/fabric", headers=noc_headers).status_code == 200
    assert client.get("/v1/swarm/board", headers=noc_headers).status_code == 200

    # 2. Live actuation and L1+ trust escalation are STRICTLY denied with 403 ERR_REMOTE_ACTUATION_DENIED
    # Even if client tries to spoof X-Graft-Session-Mode: local_lan!
    spoof_headers = {**noc_headers, da.SESSION_MODE_HEADER: da.SESSION_MODE_LOCAL_LAN}
    for path, body in (
        ("/v1/plan/dry-run", _sample_intent_plan()),
        ("/v1/plan/execute", _sample_intent_plan()),
        ("/v1/bob/move", {"pose": "ready", "live_hardware": True}),
        ("/v1/gripper/command", {"action": "close", "position_pct": 50.0, "live_hardware": True}),
        ("/v1/chat/command", {"message": "move bob to ready", "execute_if_approved": True}),
        ("/v1/autonomy/runner", {"action": "start"}),
        ("/v1/interop/propose", {"proposal": {}}),
        ("/v1/arm", {}),
        ("/v1/trust/promote", {"target_level": 1}),
        ("/v1/trust/request-promotion", {"arm": True, "to_level": 1}),
        ("/v1/hitl/estop-attest/request", {}),
    ):
        resp = client.post(path, json=body, headers=spoof_headers)
        assert resp.status_code == 403, f"Expected 403 on {path}, got {resp.status_code}: {resp.text}"
        data = resp.json()
        assert data["code"] == da.ERR_REMOTE_ACTUATION_DENIED
        assert data["session_mode"] == da.SESSION_MODE_REMOTE_NOC_OBSERVE
        assert data["software_pl_sil_credit"] == 0

    # 3. Signed ISO 13849-1 hardware-interlock attestation unlocks interlocked actuation path
    # (tampered signature MUST fail closed!)
    from robot_gate import pqsig
    from robot_gate.gate import resolve_key_file

    priv_path = resolve_key_file(tmp_path / cfg.private_key_path)  # type: ignore[operator]
    assert priv_path is not None
    signing_key = pqsig.load_signing_key(priv_path)
    priv_key = signing_key.ed25519
    bad_sig_b64 = base64.b64encode(b"\x00" * 64).decode("ascii")
    with pytest.raises(ValueError, match="signature verification failed"):
        runtime.register_hardware_interlock_attestation(
            interlock_id="plc-cage-row3",
            safety_plc_id="siemens-f-plc-01",
            signature_b64=bad_sig_b64,
            ttl_s=120.0,
        )

    payload_doc = runtime.hardware_interlock_attestation_payload(
        interlock_id="plc-cage-row3",
        safety_plc_id="siemens-f-plc-01",
        ttl_s=120.0,
    )
    canonical = json.dumps(payload_doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
    good_sig_b64 = base64.b64encode(priv_key.sign(canonical)).decode("ascii")
    att = runtime.register_hardware_interlock_attestation(
        interlock_id="plc-cage-row3",
        safety_plc_id="siemens-f-plc-01",
        signature_b64=good_sig_b64,
        ttl_s=120.0,
    )
    assert att.interlock_id == "plc-cage-row3"
    assert runtime.has_verified_local_or_interlock_attestation() == (True, "hardware_interlock_iso13849")

    # With verified hardware interlock active, loopback operator move is no longer blocked by ERR_REMOTE_ACTUATION_DENIED
    mv_interlocked = client.post("/v1/bob/move", json={"pose": "ready", "live_hardware": False})
    assert mv_interlocked.status_code == 200 and mv_interlocked.json()["decision"] == "ALLOW"

    # Remote self-attestation of physical E-stop reach STILL remains strictly denied (403 ERR_REMOTE_ACTUATION_DENIED)!
    rem_estop_req = client.post("/v1/hitl/estop-attest/request", json={})
    assert rem_estop_req.status_code == 403
    assert rem_estop_req.json()["code"] == da.ERR_REMOTE_ACTUATION_DENIED

    # 4. Immediate POST /v1/hold and POST /v1/swarm/hold ALWAYS succeed in remote_noc_observe
    # and automatically void the hardware-interlock attestation!
    sw_hold = client.post(
        "/v1/swarm/hold",
        json={"scope_uri": "scope://dc-ia/hall-2/pod-a/row-3", "reason": "noc_remote_pause"},
        headers=noc_headers,
    )
    assert sw_hold.status_code == 200 and sw_hold.json()["hold_latched"] is True

    hold = client.post("/v1/hold", json={"reason": "noc_immediate_hold"}, headers=noc_headers)
    assert hold.status_code == 200 and hold.json()["hold_latched"] is True
    assert runtime.has_verified_local_or_interlock_attestation() == (False, None)

    # After HOLD voided interlock attestation, actuation returns 403 ERR_REMOTE_ACTUATION_DENIED again!
    mv_after_hold = client.post("/v1/bob/move", json={"pose": "ready", "live_hardware": False})
    assert mv_after_hold.status_code == 403
    assert mv_after_hold.json()["code"] == da.ERR_REMOTE_ACTUATION_DENIED


def test_p2_phone_link_remote_noc_observe_proxy_end_to_end(tmp_path: Path) -> None:
    from phone_link_support import MockGate

    cell_dir = tmp_path / "cell"
    cell_dir.mkdir()
    gate = MockGate(cell_dir)
    dev_rec, noc_token = gate.store.issue(label="noc-operator-ztna", kind="remote_noc")
    gate.devices[dev_rec.device_id] = {"device_id": dev_rec.device_id, "revoked": False}
    gate.answers["/v1/sensors/fabric"] = (200, {"ok": True, "hard_gates": {"passed": True, "violations": []}})
    gate.answers["/v1/swarm/board?scope_uri=scope%3A%2F%2Fdc-ia%2Fhall-2"] = (
        200,
        {"ok": True, "tasks": [], "software_pl_sil_credit": 0},
    )
    gate.answers["/v1/swarm/hold"] = (
        200,
        {"ok": True, "hold_latched": True, "software_pl_sil_credit": 0},
    )

    shared_secret = b"test-ztna-session-hmac-secret-32b"
    link = pl.PhoneLink(
        pl.Config(
            cell_dir=cell_dir,
            bind="127.0.0.1",
            port=0,
            upstream_port=gate.port,
            detect_lan=False,
            detect_mdns=False,
            session_mode=da.SESSION_MODE_REMOTE_NOC_OBSERVE,
            session_secret=shared_secret,
        )
    )
    port = link.start()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    def _call(method: str, path: str, body: dict[str, Any] | None = None, auth: bool = True) -> tuple[int, dict[str, Any]]:
        import http.client

        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Accept": "application/json", "Host": f"127.0.0.1:{port}"}
        if data is not None:
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(data))
        if auth:
            headers["Authorization"] = f"Bearer {noc_token}"
        conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=5)
        try:
            conn.request(method, path, body=data, headers=headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw else {})
        finally:
            conn.close()

    try:
        # 1. /v1/phone/hello explicitly advertises session_mode=remote_noc_observe and pairing_open=False
        st_hello, hello = _call("GET", "/v1/phone/hello", auth=False)
        assert st_hello == 200
        assert hello == {
            "schema": pl.HELLO_SCHEMA,
            "pairing_open": False,
            "session_mode": da.SESSION_MODE_REMOTE_NOC_OBSERVE,
        }

        # 2. Read-only status, sensor fabric, and scoped swarm board inspection succeed and carry HMAC proof
        for path in (
            "/v1/status",
            "/v1/sensors/fabric",
            "/v1/swarm/board?scope_uri=scope%3A%2F%2Fdc-ia%2Fhall-2",
        ):
            st, _doc = _call("GET", path)
            assert st == 200, f"Expected 200 on {path}, got {st}"

        # Verify cryptographic session proof header arrived upstream
        fabric_reqs = [r for r in gate.requests if r["path"] == "/v1/sensors/fabric"]
        assert len(fabric_reqs) == 1
        raw_hdrs = fabric_reqs[0]["headers"]
        fwd_headers = {k.lower(): v for k, v in (raw_hdrs.items() if isinstance(raw_hdrs, dict) else raw_hdrs)}
        assert fwd_headers.get(da.SESSION_MODE_HEADER.lower()) == da.SESSION_MODE_REMOTE_NOC_OBSERVE
        assert da.verify_session_mode_proof(
            shared_secret,
            fwd_headers.get(da.SESSION_PROOF_HEADER.lower()),
            session_mode=da.SESSION_MODE_REMOTE_NOC_OBSERVE,
            device_id=dev_rec.device_id,
        )

        # 3. Actuation, L1+ promotion, and remote pairing are strictly denied at the proxy (never hit gate!)
        before_gate_count = len(gate.requests)
        for path, body in (
            ("/v1/plan/execute", {"plan_hash": "a" * 64, "authorization": {}}),
            ("/v1/plan/dry-run", {"kind": "bob.move", "args": {"pose": "ready"}}),
            ("/v1/bob/move", {"pose": "ready"}),
            ("/v1/arm", {"authorization": {}}),
            ("/v1/trust/promote", {"authorization": {}}),
            ("/v1/trust/request-promotion", {"arm": True, "to_level": 1}),
            ("/v1/pair/complete", {"one_time_code": "A" * 16}),
        ):
            st, doc = _call("POST", path, body=body)
            assert st == 403, f"Expected 403 on {path}, got {st}: {doc}"
            assert doc["code"] == da.ERR_REMOTE_ACTUATION_DENIED
            assert doc["session_mode"] == da.SESSION_MODE_REMOTE_NOC_OBSERVE
        assert len(gate.requests) == before_gate_count  # zero actuation requests forwarded!

        # 4. Immediate HOLD (/v1/hold & /v1/swarm/hold) ALWAYS succeeds over remote_noc_observe
        st_hold, doc_hold = _call("POST", "/v1/hold", body={"reason": "noc_emergency_hold"}, auth=False)
        assert st_hold == 200 and doc_hold.get("hold_latched") is True

        st_shold, _doc_shold = _call(
            "POST",
            "/v1/swarm/hold",
            body={"scope_uri": "scope://dc-ia/hall-2/pod-a/row-3", "reason": "pinched_fiber"},
        )
        assert st_shold == 200
    finally:
        link.stop()
        gate.close()


def test_p2_local_physical_estop_attestation_unlocks_interlocked_remote_noc(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pytest.importorskip("rcan.hitl")
    from test_hitl_authorize import make_cell

    cell = make_cell(tmp_path, monkeypatch)
    client = cell.client
    remote_hdr = {da.SESSION_MODE_HEADER: da.SESSION_MODE_REMOTE_NOC_OBSERVE}

    # Without local physical-presence E-stop attestation -> 403 ERR_REMOTE_ACTUATION_DENIED
    denied = client.post("/v1/bob/move", json={"pose": "ready", "live_hardware": False}, headers=remote_hdr)
    assert denied.status_code == 403
    assert denied.json()["code"] == da.ERR_REMOTE_ACTUATION_DENIED

    # Run live check so the cell holds a fresh passing receipt before local E-stop attestation
    chk = client.post("/v1/check", json={"live": True})
    assert chk.status_code == 200 and chk.json()["passed"] is True

    # On-site local physical-presence operator completes signed E-stop attestation
    req = client.post("/v1/hitl/estop-attest/request", json={})
    assert req.status_code == 200, req.text
    pending = req.json()
    auth = cell.phone.sign({"decision": "PENDING", **pending})
    att = client.post("/v1/hitl/estop-attest", json={"authorization": auth})
    assert att.status_code == 200
    assert cell.runtime.has_verified_local_or_interlock_attestation() == (True, "local_physical_presence_estop")

    # Now remote_noc_observe header passes the remote actuation gate (proceeds to normal checks)
    allowed = client.post("/v1/bob/move", json={"pose": "ready", "live_hardware": False}, headers=remote_hdr)
    assert allowed.status_code == 200 and allowed.json()["decision"] == "ALLOW"

    # Immediate HOLD voids the attestation and restores strict 403 ERR_REMOTE_ACTUATION_DENIED
    assert client.post("/v1/hold", json={"reason": "noc_stop"}, headers=remote_hdr).status_code == 200
    assert cell.runtime.has_verified_local_or_interlock_attestation() == (False, None)
    denied_again = client.post("/v1/bob/move", json={"pose": "ready", "live_hardware": False}, headers=remote_hdr)
    assert denied_again.status_code == 403
    assert denied_again.json()["code"] == da.ERR_REMOTE_ACTUATION_DENIED

    # Unknown/malformed X-Graft-Session-Mode headers fail closed to remote_noc_observe
    for bad_mode in ("remote", "REMOTE_NOC", "unknown_mode"):
        resp = client.post(
            "/v1/bob/move",
            json={"pose": "ready", "live_hardware": False},
            headers={da.SESSION_MODE_HEADER: bad_mode},
        )
        assert resp.status_code == 403
        assert resp.json()["code"] == da.ERR_REMOTE_ACTUATION_DENIED

