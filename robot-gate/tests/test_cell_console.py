from __future__ import annotations

import json
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from robot_gate.bounded_bridge import sha256_canonical
from hitl_support import Cockpit, Phone, enroll, record_gate_run
from test_hitl_authorize import _healthy_servos
from robot_gate.gate import GateConfig
from robot_gate.manifest import (
    generate_ed25519_keypair,
    load_manifest,
    render_preset_manifest,
    sign_manifest,
)
from robot_gate.semantic_guard import SemanticActionProposal
from robot_gate.server import BOB_STS3215_JOINTS, create_app
from robot_gate.telemetry import HardwareSnapshot, StaticBaselineProvider



# Live moves, arming and promotions need a signed RCAN AUTHORIZE; this throwaway approver is pinned
# in the test workspaces and the Cockpit helper drives the approval flows for it.
TEST_PHONE = Phone("test-approver-phone")

def _mock_healthy_servos(*, port=None, min_voltage_v=10.5, max_temp_c=65.0):
    servos = [
        {
            "id": sid,
            "name": jname,
            "online": True,
            "status": "OK",
            "position_steps": zero_steps,
            "position_rad": 0.0,
            "voltage_v": 12.0,
            "temp_c": 29.0,
            "load_ratio": 0.05,
            "load_pct": 5.0,
            "measured_damping": 1.44,
            "measured_frictionloss": 0.066,
        }
        for sid, jname, zero_steps in BOB_STS3215_JOINTS
    ]
    return {
        "ok": True,
        "connected": True,
        "port": port or "/dev/ttyACM0",
        "port_exists": True,
        "source": "bob_sts3215_readonly:/dev/ttyACM0",
        "captured_at": "2026-11-27T00:00:00Z",
        "online_servos": len(servos),
        "expected_servos": len(servos),
        "all_healthy": True,
        "min_voltage_v": 12.0,
        "max_temp_c": 29.0,
        "gripper_position_pct": 50.0,
        "servos": servos,
        "error": None,
    }


def _make_workspace(root: Path, kid: str = "console-test-1") -> GateConfig:
    m_path = root / "ROBOT.md"
    m_path.write_text(render_preset_manifest("so-arm101"), encoding="utf-8")
    cfg = GateConfig(embodiment="so_arm101", require_signed_manifest=True, signing_kid=kid)
    priv = root / cfg.private_key_path  # type: ignore[operator]
    pub = root / cfg.public_key_path  # type: ignore[operator]
    generate_ed25519_keypair(priv, pub)
    enroll(m_path, [TEST_PHONE])
    sign_manifest(m_path, priv, cfg.signing_kid)
    cfg.save(root / "gate.yaml")
    emb = load_manifest(m_path).get_embodiment(cfg.embodiment)
    snap = StaticBaselineProvider().read_snapshot(emb)
    HardwareSnapshot(
        embodiment=snap.embodiment,
        source=snap.source,
        captured_at=snap.captured_at,
        actuators=snap.actuators,
        tcp_mm=(70.0, 0.0, 125.0),
        notes=snap.notes,
    ).save(root / cfg.hardware_profile_path)
    return cfg


#: The name `robot-gate demo` signs its ROBOT.md with: a practice cell.
DEMO_KID = "demo-local-1"


def _no_servo_port(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BOB_SERIAL_PORT", "/dev/no-servo-port-here")


def test_a_real_cell_starts_with_nothing_made_up(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """No demo sensor, obstacle or hazard is shown as this cell's (finding 34)."""
    _no_servo_port(monkeypatch)
    app = create_app(tmp_path, _make_workspace(tmp_path))
    client = TestClient(app)
    st = client.get("/v1/console/state").json()
    assert st["sensors"] == [] and st["stale_sensors"] == [] and st["live_meshes"] == []
    assert st["semantic_ratchet"]["pending_count"] == 0
    assert client.get("/v1/ready").json()["robot"]["kind"] == "real"
    # What a person or a sensor really adds is shown as before.
    app.state.runtime.sensors["door"] = {"sensor_id": "door", "kind": "plc", "ttl_s": 5.0, "last_seen_epoch": time.time()}
    assert [s["sensor_id"] for s in client.get("/v1/console/state").json()["sensors"]] == ["door"]


def test_made_up_notes_an_older_gate_saved_do_not_wait_on_a_real_cell(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from robot_gate.server import _default_ratchet_inbox

    _no_servo_port(monkeypatch)
    cfg = _make_workspace(tmp_path)
    mine = {**_default_ratchet_inbox()[0], "item_id": "ratchet-003", "reason": "A cracked bottle on the bench."}
    path = tmp_path / ".robot-gate" / "ratchet_inbox.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps([*_default_ratchet_inbox(), mine]), encoding="utf-8")
    inbox = TestClient(create_app(tmp_path, cfg)).get("/v1/ratchet/inbox").json()
    assert [i["item_id"] for i in inbox["pending"]] == ["ratchet-003"]
    assert len(inbox["all_items"]) == 3  # nothing is lost, and the next number stays free


def test_a_demo_cell_is_practice_until_a_servo_port_is_there(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _no_servo_port(monkeypatch)
    cfg = _make_workspace(tmp_path, DEMO_KID)
    client = TestClient(create_app(tmp_path, cfg))
    assert client.get("/v1/ready").json()["robot"]["kind"] == "practice"
    assert len(client.get("/v1/console/state").json()["sensors"]) == 4

    port = tmp_path / "ttyACM9"
    port.write_text("", encoding="utf-8")
    monkeypatch.setenv("BOB_SERIAL_PORT", str(port))
    client = TestClient(create_app(tmp_path, cfg))
    assert client.get("/v1/ready").json()["robot"]["kind"] == "real"
    assert client.get("/v1/console/state").json()["sensors"] == []


def test_console_state_and_html_ui(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _no_servo_port(monkeypatch)
    cfg = _make_workspace(tmp_path, DEMO_KID)  # the lists below are a practice cell's
    app = create_app(tmp_path, cfg)
    client = TestClient(app)
    ck = Cockpit(client, TEST_PHONE)

    # 1. Unified console state snapshot
    resp = client.get("/v1/console/state")
    assert resp.status_code == 200
    st = resp.json()
    assert st["schema"] == "graft-cell-console-state/0.1"
    assert st["envelope"]["envelope_version"] == "0.2"
    assert st["envelope"]["embodiment"] == "so_arm101"
    assert len(st["envelope"]["workspace"]["min"]) == 3
    assert isinstance(st["live_meshes"], list) and len(st["live_meshes"]) >= 1
    assert isinstance(st["sensors"], list) and len(st["sensors"]) >= 3
    assert st["trust_ladder"]["active"]["level"] == 0
    assert st["trust_ladder"]["active"]["level_name"] == "L0_OBSERVE"
    assert len(st["trust_ladder"]["policies"]) == 4
    assert st["semantic_ratchet"]["pending_count"] >= 2
    assert isinstance(st["end_effectors"], list) and len(st["end_effectors"]) >= 1
    assert st["hold_latch"]["latched"] is False
    assert st["hold_latch"]["is_hardware_estop"] is False
    assert "ISO 13850" in st["hold_latch"]["iso_13850_notice"]
    assert st["hold_latch"]["watchdog"]["service"] == "graft-watchdog"

    # 2. Both `/` and `/console` serve the Warm Workshop Graft Cell Console with ISO 13850 disclaimer
    for path in ("/", "/console"):
        ui = client.get(path)
        assert ui.status_code == 200
        assert "GRAFT ROBOTICS" in ui.text
        assert "#f5f2eb" in ui.text
        assert "#fffdf9" in ui.text
        assert "#1f6f4a" in ui.text
        assert "#E85D2A" in ui.text
        assert "Hazard notes" in ui.text
        assert "Trust level" in ui.text
        assert "Export EV-03 Bundle" in ui.text
        assert "Software HOLD (0 PL/SIL)" in ui.text
        assert "ISO 13850" in ui.text
        assert "It is not an emergency stop." in ui.text
        # Plain-English viewport-clamped ? / i help system + the how-to of a practice cell
        assert 'id="helpPopover"' in ui.text
        assert 'data-help="envelope_bounds"' in ui.text
        assert 'data-help="trust_ladder"' in ui.text
        assert 'data-help="semantic_ratchet"' in ui.text
        assert 'data-help="end_effector_hal"' in ui.text
        assert 'data-help="servo_bus"' in ui.text
        assert 'data-help="audit_ev03"' in ui.text
        assert 'data-help="software_hold"' in ui.text
        assert "Try this practice cell" in ui.text
        assert "Try a point inside the bounds" in ui.text
        assert "Try a point in the keep-out zone" in ui.text
        assert "Try HOLD" in ui.text
        assert "Add a sample hazard note" in ui.text
        # Bob Live Controls: Gripper Camera, Manual Gripper Control, Ask Bob Chat, Fixed Live Servo Read
        assert "Camera at the gripper" in ui.text
        assert 'data-help="gripper_camera"' in ui.text
        assert "/v1/camera/frame.jpg" in ui.text
        assert "<h3>Gripper</h3>" in ui.text
        assert 'data-help="manual_gripper"' in ui.text
        # The page never offers a live grip behind a tick box: that is a card on the phone.
        assert "live_hardware: false" in ui.text
        assert "Kill Switch" not in ui.text and "confirm_hardware_estop" not in ui.text
        assert "Open (100%)" in ui.text
        assert "Half (50%)" in ui.text
        assert "Close (0%)" in ui.text
        assert "Ask Bob" in ui.text
        assert 'data-help="ask_bob_chat"' in ui.text
        assert "Read again" in ui.text  # the one button that reads the servo bus
        assert "Look through gripper camera" in ui.text
        assert "Open gripper to 50%" in ui.text
        assert "Test moving below table keep-out" in ui.text
        assert "/v1/servos/read" in ui.text
        assert "/v1/gripper/command" in ui.text
        assert "/v1/chat/command" in ui.text
        # P0-3 clear-token UI prompt & the word for a stage that was not measured (never embeds raw token!)
        assert "X-Graft-Clear-Token" in ui.text
        assert "graft_clear_token" in ui.text
        assert "physical_estop_verified" in ui.text
        assert "NOT_MEASURED: 'Not measured'" in ui.text
        assert app.state.clear_token not in ui.text


def test_trust_ladder_promote_and_demote_with_audit_chain(tmp_path: Path) -> None:
    cfg = _make_workspace(tmp_path)
    client = TestClient(create_app(tmp_path, cfg))
    ck = Cockpit(client, TEST_PHONE)

    # A sim_only rehearsal without the E-stop boolean -> refused (412)
    r_no_estop = client.post(
        "/v1/trust/promote", json={"operator": "craig", "hardware_estop_verified": False, "sim_only": True}
    )
    assert r_no_estop.status_code == 412
    assert "HARDWARE_ESTOP_UNVERIFIED" in r_no_estop.json()["detail"]

    # 0 clean runs -> refused (412) when the card is asked for, so no Face ID is spent on it
    # (0.9.0 request-time refusal; the approval step keeps its own check, see test_ready.py)
    ck.ensure_attested(strict=False)
    r_no_runs = client.post("/v1/trust/request-promotion", json={"arm": False, "auth_qr_session_id": "qr-test-1"})
    assert r_no_runs.status_code == 412
    assert r_no_runs.json()["code"] == "EVIDENCE_INCOMPLETE"
    assert "EVIDENCE_INCOMPLETE" in r_no_runs.json()["detail"]

    # Record 1 verified clean run at L0
    # External posts are refused: the gate records clean runs itself from its own receipts.
    assert client.post("/v1/trust/record-run", json={"skill_name": "shadow_mesh_scan"}).status_code == 403
    assert record_gate_run(client)["ready_for_promotion"] is True

    # The booleans alone no longer promote: a live promotion needs a signed AUTHORIZE (403)
    r_bool = client.post(
        "/v1/trust/promote", json={"operator": "craig", "hardware_estop_verified": True, "check_servo_health": False}
    )
    assert r_bool.status_code == 403
    assert r_bool.json()["code"] == "HITL_AUTHORIZATION_REQUIRED"

    # An approved promotion always reads servo health (the body flag cannot switch it off).
    client.app.state.runtime.servo_bus.read_all_servos = _healthy_servos
    prom = ck.promote(**{"operator": "craig", "check_servo_health": False})
    assert prom.status_code == 200
    pdata = prom.json()
    assert pdata["from"] == "L0_OBSERVE"
    assert pdata["to"] == "L1_ATOMIC_ASSIST"
    assert pdata["audit_hash"]

    # Demote back to L0
    dem = client.post(
        "/v1/trust/demote",
        json={"operator": "craig", "reason": "shift_handoff_freeze"},
    )
    assert dem.status_code == 200
    ddata = dem.json()
    assert ddata["from"] == "L1_ATOMIC_ASSIST"
    assert ddata["to"] == "L0_OBSERVE"
    assert ddata["audit_hash"]

    # Verify transitions were recorded in the intact RFC 8785 audit chain
    receipts = client.get("/v1/audit/receipts", params={"event_prefix": "trust."}).json()
    assert receipts["chain_valid"] is True
    events = [r["event"] for r in receipts["receipts"]]
    assert "trust.promote" in events
    assert "trust.demote" in events


def test_semantic_ratchet_inbox_approve_and_dismiss(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _no_servo_port(monkeypatch)
    cfg = _make_workspace(tmp_path, DEMO_KID)
    app = create_app(tmp_path, cfg)
    client = TestClient(app)
    ck = Cockpit(client, TEST_PHONE)

    inbox = client.get("/v1/ratchet/inbox").json()
    assert inbox["pending_count"] >= 2
    first_id = inbox["pending"][0]["item_id"]
    second_id = inbox["pending"][1]["item_id"]

    # Approve first item -> crystallizes bleach + ammonia hazard tags into SemanticWorldRegistry
    appr = client.post(
        "/v1/ratchet/approve",
        json={"item_id": first_id, "operator": "craig"},
    )
    assert appr.status_code == 200
    adata = appr.json()
    assert adata["ok"] is True
    assert len(adata["crystallized"]) >= 1
    assert adata["registry_head_sha256"] != "0" * 64

    # Verify deterministic Tier 2 interaction rule now blocks pouring without any VLM!
    verdict = app.state.runtime.semantic_registry.evaluate_proposal(
        SemanticActionProposal(
            verb="pour",
            source_object_id="unlabeled_shop_jug_01",
            target_object_id="degreaser_basin_ammonia",
        ),
        critic=None,
    )
    assert verdict.decision == "DENY"
    assert verdict.tier_triggered == "tier2_interaction_matrix"

    # Dismiss second item
    dism = client.post(
        "/v1/ratchet/dismiss",
        json={"item_id": second_id, "operator": "craig", "reason": "verified_intact_bottle"},
    )
    assert dism.status_code == 200
    assert dism.json()["status"] == "dismissed"

    # Inbox now has 0 pending items and >=1 crystallized rules
    inbox_after = client.get("/v1/ratchet/inbox").json()
    assert inbox_after["pending_count"] == 0
    assert len(inbox_after["crystallized_rules"]) >= 1


def test_software_hold_release_and_ev03_export(tmp_path: Path, monkeypatch) -> None:
    cfg = _make_workspace(tmp_path)
    app = create_app(tmp_path, cfg)
    monkeypatch.setattr(app.state.runtime.servo_bus, "read_all_servos", _mock_healthy_servos)
    client = TestClient(app, client=("127.0.0.1", 50000))  # release and clear answer only on loopback
    ck = Cockpit(client, TEST_PHONE)
    clear_hdrs = {"X-Graft-Clear-Token": app.state.clear_token}

    # Run LIVE gate check and verify console mutations under .robot-gate/ do NOT break workspace latch
    chk = client.post("/v1/check", json={"live": True})
    assert chk.status_code == 200 and chk.json()["passed"] is True
    assert ck.arm().status_code == 200

    # Engage deterministic software HOLD latch
    hold = client.post("/v1/hold", json={"reason": "operator_console_test"})
    assert hold.status_code == 200
    hdata = hold.json()
    assert hdata["hold_latched"] is True
    assert hdata["mode"] == "sim"
    assert hdata["latch_kind"] == "software_boundary_latch"
    assert hdata["is_hardware_estop"] is False
    assert "ISO 13850" in hdata["iso_13850_notice"]

    # Commands are deterministically DENIED while HOLD is latched
    inv = client.post(
        "/v1/invoke",
        json={"tool": "arm.move_bounded", "target_xyz_m": [0.10, 0.0, 0.12]},
    )
    assert inv.status_code == 200 and inv.json()["decision"] == "DENY"

    # Release requires clear token + commission tier + commissioning attestation
    assert (
        client.post(
            "/v1/release",
            json={"tier": "commission", "operator": "craig", "physical_estop_verified": True},
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/v1/release",
            json={"tier": "read", "operator": "craig", "physical_estop_verified": True},
            headers=clear_hdrs,
        ).status_code
        == 403
    )
    rel = client.post(
        "/v1/release",
        json={"tier": "commission", "operator": "craig", "physical_estop_verified": True},
        headers=clear_hdrs,
    )
    assert rel.status_code == 200
    assert rel.json()["hold_latched"] is False
    assert rel.json()["mode"] == "sim"
    assert rel.json()["is_hardware_estop"] is False

    # Audit receipts endpoint & EV-03 offline-verifiable export bundle
    rec_resp = client.get("/v1/audit/receipts")
    assert rec_resp.status_code == 200
    rdata = rec_resp.json()
    assert rdata["chain_valid"] is True
    assert rdata["canonicalization"] == "RFC-8785-JCS"
    assert rdata["record_count"] >= 4

    ev03_resp = client.get("/v1/audit/export-ev03")
    assert ev03_resp.status_code == 200
    bundle = ev03_resp.json()
    assert bundle["bundle_schema"] == "graft-ev03-offline-summary/0.1"
    assert bundle["audit_chain"]["valid"] is True
    assert bundle["envelope_0_2"]["envelope_version"] == "0.2"
    assert bundle["public_keyring"] is not None
    assert "ISO 13850" in bundle["safety_boundary"]

    # Recompute RFC 8785 JCS SHA-256 offline to prove tamper-evident integrity
    claimed_sha = bundle["bundle_sha256"]
    body_without_sha = {k: v for k, v in bundle.items() if k != "bundle_sha256"}
    assert sha256_canonical(body_without_sha) == claimed_sha
