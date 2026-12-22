"""RG-1 / RG-2: a signed RCAN AUTHORIZE decides every real move, arming and promotion.

Everything runs in process: a TestClient gate, a mock servo writer installed on
the bus class before the gate starts, mock servo reads, and throwaway keys.
Nothing opens a serial port or talks to a running gate.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

rh = pytest.importorskip("rcan.hitl")

from fastapi.routing import APIRoute  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from hitl_support import Cockpit, Phone, enroll, gate_clean_dry_run  # noqa: E402
from bob_test_cell import so_arm101_test_manifest
from robot_gate.gate import GateConfig  # noqa: E402
from robot_gate.hitl import (  # noqa: E402
    CODE_ESTOP_ATTESTATION_REQUIRED,
    CODE_INVALID,
    CODE_NO_PENDING,
    CODE_PLAN_MISMATCH,
    CODE_REPLAYED,
    CODE_REQUIRED,
    CODE_THROTTLED,
    HitlBusGuardError,
)
from robot_gate.manifest import (  # noqa: E402
    generate_ed25519_keypair,
    load_manifest,
    sign_manifest,
)
from robot_gate.server import BOB_STS3215_JOINTS, GRIPPER_SERVO_ID, FeetechSTS3215Bus, create_app  # noqa: E402
from robot_gate.telemetry import HardwareSnapshot, StaticBaselineProvider  # noqa: E402
from robot_gate.trust import TrustLevel  # noqa: E402

SCHEMAS = Path(__file__).parent / "fixtures" / "rcan-schemas"


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


def _healthy_servos(**_kw: Any) -> dict[str, Any]:
    servos = [
        {
            "id": sid,
            "name": jname,
            "online": True,
            "status": "OK",
            "position_steps": zero,
            "position_rad": 0.0,
            "voltage_v": 12.0,
            "temp_c": 28.0,
            "load_ratio": 0.05,
            "load_pct": 5.0,
            "measured_damping": 1.44,
            "measured_frictionloss": 0.066,
        }
        for sid, jname, zero in BOB_STS3215_JOINTS
    ]
    return {
        "ok": True,
        "connected": True,
        "port": "mock://bus",
        "port_exists": True,
        "source": "mock",
        "captured_at": "2026-12-10T00:00:00Z",
        "online_servos": 6,
        "expected_servos": 6,
        "all_healthy": True,
        "min_voltage_v": 12.0,
        "max_temp_c": 28.0,
        "gripper_position_pct": 50.0,
        "servos": servos,
        "error": None,
    }


def _make_workspace(root: Path, phones: list[Phone]) -> GateConfig:
    m_path = root / "ROBOT.md"
    m_path.write_text(so_arm101_test_manifest(), encoding="utf-8")
    enroll(m_path, phones)
    cfg = GateConfig(embodiment="so_arm101", require_signed_manifest=True, signing_kid="hitl-test-1")
    priv = root / cfg.private_key_path  # type: ignore[operator]
    pub = root / cfg.public_key_path  # type: ignore[operator]
    generate_ed25519_keypair(priv, pub)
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


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    return make_cell(tmp_path, monkeypatch)


def make_cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """An in-process gate with a mock servo writer, two pinned throwaway approvers and a signed
    so-arm101 cell (also used by test_gate_decisions_and_trust_authority.py)."""
    monkeypatch.setenv("BOB_CAMERA_DISABLED", "1")
    monkeypatch.setenv("GRAFT_OLLAMA_URL", "http://127.0.0.1:9")
    for var in ("GRAFT_VAULT_API_KEY", "GRAFT_WATCHDOG_URL", "GRAFT_API_TOKEN", "GRAFT_SIGNING_KEY_PATH"):
        monkeypatch.delenv(var, raising=False)

    writes: list[dict[str, Any]] = []

    def mock_arm_writer(self: Any, **kw: Any) -> dict[str, Any]:
        writes.append({"kind": "arm", **{k: v for k, v in kw.items() if k != "joints_deg"}})
        return {
            "speed_steps_s": kw.get("speed_steps_s", 0),
            "torque_limit_raw": kw.get("torque_limit_raw", 0),
            "commanded_joints": dict(kw.get("joints_deg") or {}),
            "readback_servos": _healthy_servos()["servos"],
        }

    def mock_gripper_writer(self: Any, **kw: Any) -> dict[str, Any]:
        writes.append({"kind": "gripper", **kw})
        steps = int(kw.get("target_steps", 0))
        return {
            "servo_id": GRIPPER_SERVO_ID,
            "port": "mock://bus",
            "commanded_steps": steps,
            "speed_steps_s": kw.get("speed_steps_s", 0),
            "speed_cap_pct": 30,
            "torque_limit_raw": kw.get("torque_limit", 0),
            "torque_cap_pct": 40,
            "readback": {
                "id": GRIPPER_SERVO_ID,
                "name": "gripper",
                "online": True,
                "status": "OK",
                "position_steps": steps,
                "position_pct": 50.0,
                "voltage_v": 12.0,
                "temp_c": 28.0,
                "load_ratio": 0.05,
                "load_pct": 5.0,
            },
        }

    # Installed on the class BEFORE the gate starts, so the gate's own guard wraps the mock:
    # this is the "servo writer" every route must fail to reach without a valid AUTHORIZE.
    monkeypatch.setattr(FeetechSTS3215Bus, "write_arm_goal_positions", mock_arm_writer)
    monkeypatch.setattr(FeetechSTS3215Bus, "write_gripper_goal_position", mock_gripper_writer)
    monkeypatch.setattr(FeetechSTS3215Bus, "read_all_servos", lambda self, **kw: _healthy_servos())

    phone = Phone("approver-phone-1")
    backup = Phone("approver-laptop-backup")
    cfg = _make_workspace(tmp_path, [phone, backup])
    app = create_app(tmp_path, cfg)
    client = TestClient(app)
    return SimpleNamespace(
        root=tmp_path,
        cfg=cfg,
        app=app,
        runtime=app.state.runtime,
        client=client,
        phone=phone,
        backup=backup,
        cockpit=Cockpit(client, phone),
        writes=writes,
    )


def _go_live(cell: SimpleNamespace) -> None:
    """L0 -> L1 with an approved promotion, then a live check, then an approved arm."""
    c = cell.client
    gate_clean_dry_run(c)
    prom = cell.cockpit.promote()
    assert prom.status_code == 200, prom.json()
    assert prom.json()["to"] == "L1_ATOMIC_ASSIST"
    assert prom.json()["hitl_authorized"] is True
    chk = c.post("/v1/check", json={"live": True})
    assert chk.status_code == 200 and chk.json()["passed"] is True, json.dumps(chk.json().get("stages"))[:3000]
    arm = cell.cockpit.arm()
    assert arm.status_code == 200, arm.json()
    assert cell.runtime.mode == "armed"


def _validator(name: str):
    jsonschema = pytest.importorskip("jsonschema")
    referencing = pytest.importorskip("referencing")
    schemas = {p.name: json.loads(p.read_text()) for p in SCHEMAS.glob("*.json")}
    registry = referencing.Registry().with_resources(
        (s["$id"], referencing.Resource.from_contents(s)) for s in schemas.values()
    )
    return jsonschema.Draft7Validator(schemas[name], registry=registry)


def _audit_rows(cell: SimpleNamespace) -> list[dict[str, Any]]:
    path = cell.root / cell.cfg.audit_path
    return [json.loads(ln) for ln in path.read_text().splitlines() if ln.strip()]


# ---------------------------------------------------------------------------
# RG-2: PENDING_AUTH from dry-run
# ---------------------------------------------------------------------------


def test_dry_run_returns_schema_valid_signed_pending_auth(cell: SimpleNamespace) -> None:
    view = cell.cockpit.dry_run("bob.move", {"pose": "ready"})
    assert view["decision"] == "ALLOW" and view["approved"] is True
    pending = view["pending_auth"]
    _validator("pending_auth.json").validate(rh.unsigned_view(pending))
    _validator("command.json").validate(pending["original_command"])
    assert pending["message_type"] == 10
    assert pending["requires_auth_from_role"] == 3
    assert pending["expires_at_ms"] - pending["timestamp_ms"] == 30_000
    assert pending["model_id"] == "test/model"
    # The exact bytes the hash covers travel beside the message, and match.
    raw = base64.b64decode(view["canonical_plan_bytes"])
    assert hashlib.sha256(raw).hexdigest() == view["plan_hash"]
    assert json.loads(raw) == {"kind": "bob.move", "args": {"pose": "ready", "force_n": 6.0}}
    tool_args = pending["original_command"]["parameters"]["tool_args"]
    assert tool_args["plan_hash"] == view["plan_hash"]
    assert tool_args["trust_tier"] == "L0_OBSERVE"
    # Signed by the cell key under message-signing v1; the phone checks it before drawing a card.
    status = cell.client.get("/v1/pending").json()
    res = rh.verify_pending_auth(
        pending,
        cell_ml_dsa_public=base64.b64decode(status["cell_key"]["ml_dsa_pub"]),
        cell_ed25519_public=base64.b64decode(status["cell_key"]["ed25519_pub"]),
    )
    assert res.accepted, res.reason
    assert status["pending"]["pending_auth"]["message_id"] == pending["message_id"]


def test_intent_plan_dry_run_bytes_hash_to_the_plan_hash(cell: SimpleNamespace) -> None:
    plan = {"goal": "hover", "steps": [{"name": "s1", "target_xyz_m": [0.10, 0.0, 0.12]}]}
    view = cell.client.post("/v1/plan/dry-run", json=plan).json()
    assert view["approved"] is True
    raw = base64.b64decode(view["canonical_plan_bytes"])
    assert hashlib.sha256(raw).hexdigest() == view["plan_hash"]
    assert view["pending_auth"]["original_command"]["parameters"]["tool_args"]["plan_hash"] == view["plan_hash"]


def test_newer_proposal_replaces_the_pending_item(cell: SimpleNamespace) -> None:
    _go_live(cell)
    first = cell.cockpit.dry_run("bob.move", {"pose": "ready"})
    second = cell.cockpit.dry_run("bob.move", {"pose": "home"})
    pend = cell.client.get("/v1/pending").json()["pending"]
    assert pend["pending_auth"]["message_id"] == second["pending_auth"]["message_id"]
    # The old card can no longer be approved.
    stale = cell.phone.sign(first)
    r = cell.client.post("/v1/bob/move", json={"pose": "ready", "live_hardware": True, "authorization": stale})
    assert r.json()["decision"] == "DENY"
    assert r.json()["code"] == CODE_PLAN_MISMATCH
    assert cell.writes == []


def test_deny_throttle_after_three_denies_in_a_row(cell: SimpleNamespace) -> None:
    bad = {"kind": "bob.move", "args": {"xyz_m": [0.10, 0.0, -0.05]}, "proposer_id": "agent:loopy"}
    for _ in range(3):
        r = cell.client.post("/v1/plan/dry-run", json=bad)
        assert r.json()["decision"] == "DENY"
    r4 = cell.client.post("/v1/plan/dry-run", json={**bad, "args": {"pose": "ready"}})
    assert r4.status_code == 429
    assert r4.json()["decision"] == "DENY" and r4.json()["code"] == CODE_THROTTLED
    other = cell.client.post("/v1/plan/dry-run", json={"kind": "bob.move", "args": {"pose": "ready"}, "proposer_id": "agent:other"})
    assert other.json()["decision"] == "ALLOW"


def test_signed_reject_drops_the_pending_item(cell: SimpleNamespace) -> None:
    view = cell.cockpit.dry_run("bob.move", {"pose": "ready"})
    stranger = Phone("not-enrolled")
    forged = stranger.sign(view, approve=False)
    assert cell.client.post("/v1/pending/reject", json={"authorization": forged}).json()["decision"] == "DENY"
    assert cell.client.get("/v1/pending").json()["pending"] is not None
    rej = cell.client.post("/v1/pending/reject", json={"authorization": cell.phone.sign(view, approve=False)})
    assert rej.status_code == 200 and rej.json()["code"] == "HITL_AUTHORIZATION_REJECTED"
    assert cell.client.get("/v1/pending").json()["pending"] is None


# ---------------------------------------------------------------------------
# RG-1: verifier at the choke point
# ---------------------------------------------------------------------------


def test_live_move_with_valid_authorize_writes_once_and_is_recorded(cell: SimpleNamespace) -> None:
    _go_live(cell)
    r = cell.cockpit.live_move({"pose": "ready"})
    body = r.json()
    assert r.status_code == 200, body
    assert body["decision"] == "ALLOW" and body["executed_on_hardware"] is True
    assert [w["kind"] for w in cell.writes] == ["arm"]
    move_rows = [row for row in _audit_rows(cell) if row["event"] == "bob.move" and row["decision"] == "ALLOW"]
    assert move_rows[-1]["details"]["principal"] == "approver-phone-1"
    assert move_rows[-1]["details"]["authority"]
    assert move_rows[-1]["details"]["model_id"] == "test/model"
    # The single-use record went to the audit chain before the move.
    assert any(row["event"] == "hitl.spent" for row in _audit_rows(cell))
    assert cell.client.get("/v1/pending").json()["pending"] is None


def test_live_move_without_authorization_is_denied_even_with_booleans(cell: SimpleNamespace) -> None:
    _go_live(cell)
    r = cell.client.post(
        "/v1/bob/move", json={"pose": "ready", "live_hardware": True, "confirm_hardware_estop": True}
    )
    assert r.json()["decision"] == "DENY"
    assert r.json()["code"] == CODE_REQUIRED
    g = cell.client.post(
        "/v1/gripper/command",
        json={"action": "set", "position_pct": 40.0, "live_hardware": True, "confirm_hardware_estop": True},
    )
    assert g.json()["decision"] == "DENY" and g.json()["code"] == CODE_REQUIRED
    assert cell.writes == []
    rows = [row for row in _audit_rows(cell) if row["event"] == "hitl.verify"]
    assert rows and rows[-1]["details"]["authority"] is None


def test_chat_command_live_without_authorization_is_denied(cell: SimpleNamespace) -> None:
    _go_live(cell)
    for msg in ("move to the ready pose", "open the gripper"):
        r = cell.client.post(
            "/v1/chat/command",
            json={
                "message": msg,
                "provider": "deterministic",
                "execute_if_approved": True,
                "confirm_hardware_estop": True,
            },
        )
        body = r.json()
        assert body["executed_on_hardware"] is False
        assert body["decision"] in ("DENY", "APPROVAL_REQUIRED")
    assert cell.writes == []


def test_live_gripper_with_valid_authorize(cell: SimpleNamespace) -> None:
    _go_live(cell)
    r = cell.cockpit.live_grip({"action": "set", "position_pct": 60.0})
    assert r.json()["decision"] == "ALLOW", r.json()
    assert [w["kind"] for w in cell.writes] == ["gripper"]


def test_replayed_authorize_is_refused(cell: SimpleNamespace) -> None:
    _go_live(cell)
    cell.cockpit.ensure_attested()
    view = cell.cockpit.dry_run("bob.move", {"pose": "ready"})
    auth = cell.phone.sign(view)
    body = {"pose": "ready", "live_hardware": True, "authorization": auth}
    assert cell.client.post("/v1/bob/move", json=body).json()["decision"] == "ALLOW"
    again = cell.client.post("/v1/bob/move", json=body).json()
    assert again["decision"] == "DENY" and again["code"] == CODE_REPLAYED
    # A fresh dry-run of the same move does not revive the old AUTHORIZE either.
    cell.cockpit.dry_run("bob.move", {"pose": "ready"})
    third = cell.client.post("/v1/bob/move", json=body).json()
    assert third["decision"] == "DENY" and third["code"] == CODE_REPLAYED
    assert len(cell.writes) == 1


def test_replay_is_refused_after_a_gate_restart(cell: SimpleNamespace) -> None:
    _go_live(cell)
    cell.cockpit.ensure_attested()
    view = cell.cockpit.dry_run("bob.move", {"pose": "ready"})
    auth = cell.phone.sign(view)
    assert cell.client.post("/v1/bob/move", json={"pose": "ready", "live_hardware": True, "authorization": auth}).json()["decision"] == "ALLOW"
    app2 = create_app(cell.root, cell.cfg)
    rt2 = app2.state.runtime
    assert rt2.hitl.spent is not None
    assert rt2.hitl.spent.is_spent(f"authorize:{auth['message_id']}", now_ms=rt2.hitl.now_ms())
    rt2.mode = "armed"
    code, body = rt2.move_bob(pose="ready", live_hardware=True, authorization=auth)
    assert body["decision"] == "DENY" and body["code"] == CODE_REPLAYED
    assert len(cell.writes) == 1


def test_expired_authorize_and_expired_pending_are_refused(cell: SimpleNamespace) -> None:
    _go_live(cell)
    cell.cockpit.ensure_attested()
    view = cell.cockpit.dry_run("bob.move", {"pose": "ready"})
    old = cell.phone.sign(view, timestamp_ms=cell.runtime.hitl.now_ms() - 31_000)
    r = cell.client.post("/v1/bob/move", json={"pose": "ready", "live_hardware": True, "authorization": old}).json()
    assert r["decision"] == "DENY" and r["code"] == CODE_INVALID and "older than 30" in r["reason"]
    # A fresh signature on a pending item that has since expired is refused too.
    view2 = cell.cockpit.dry_run("bob.move", {"pose": "ready"})
    auth2 = cell.phone.sign(view2)
    real_clock = cell.runtime.hitl._clock_ms
    cell.runtime.hitl._clock_ms = lambda: real_clock() + 31_000
    r2 = cell.client.post("/v1/bob/move", json={"pose": "ready", "live_hardware": True, "authorization": auth2}).json()
    assert r2["decision"] == "DENY" and r2["code"] in (CODE_NO_PENDING, CODE_INVALID)
    assert cell.writes == []


def test_wrong_ruri_is_refused(cell: SimpleNamespace) -> None:
    _go_live(cell)
    cell.cockpit.ensure_attested()
    view = cell.cockpit.dry_run("bob.move", {"pose": "ready"})
    msg = rh.build_authorize(
        ruri="rcan://rcan.dev/other-maker/other-arm/00000000deadbeef",
        thought_id=view["pending_auth"]["thought_id"],
        principal_id=cell.phone.principal_id,
    )
    forged = cell.phone.key.sign(msg)
    r = cell.client.post("/v1/bob/move", json={"pose": "ready", "live_hardware": True, "authorization": forged}).json()
    assert r["decision"] == "DENY" and r["code"] == CODE_INVALID and "ruri" in r["reason"]
    assert cell.writes == []


def test_wrong_tier_is_refused(cell: SimpleNamespace) -> None:
    _go_live(cell)
    cell.cockpit.ensure_attested()
    view = cell.cockpit.dry_run("bob.move", {"pose": "ready"})
    auth = cell.phone.sign(view)
    # The tier changes between approval and execution (attestation untouched).
    cell.runtime.trust_ladder.get("so_arm101").level = TrustLevel.L2_SUPERVISED_CHAIN
    r = cell.client.post("/v1/bob/move", json={"pose": "ready", "live_hardware": True, "authorization": auth}).json()
    assert r["decision"] == "DENY" and r["code"] == CODE_INVALID and "thought_id" in r["reason"]
    assert cell.writes == []


def test_manifest_change_voids_the_approval(cell: SimpleNamespace) -> None:
    _go_live(cell)
    cell.cockpit.ensure_attested()
    view = cell.cockpit.dry_run("bob.move", {"pose": "ready"})
    auth = cell.phone.sign(view)
    md = cell.root / "ROBOT.md"
    body, _, _ = md.read_text().rpartition("<!-- ROBOT-MD-SIG")
    md.write_text(body.rstrip("\n") + "\n# re-signed after a bounds review\n")
    sign_manifest(md, cell.root / cell.cfg.private_key_path, cell.cfg.signing_kid)
    r = cell.client.post("/v1/bob/move", json={"pose": "ready", "live_hardware": True, "authorization": auth}).json()
    assert r["decision"] == "DENY"
    assert cell.writes == []
    # The attestation named the old manifest too.
    assert cell.runtime.hitl.current_attestation() is None


def test_signer_not_pinned_in_robot_md_is_refused(cell: SimpleNamespace) -> None:
    _go_live(cell)
    cell.cockpit.ensure_attested()
    view = cell.cockpit.dry_run("bob.move", {"pose": "ready"})
    stranger = Phone(cell.phone.principal_id)  # same name, different key
    r = cell.client.post(
        "/v1/bob/move", json={"pose": "ready", "live_hardware": True, "authorization": stranger.sign(view)}
    ).json()
    assert r["decision"] == "DENY" and "hitl_approvers" in r["reason"]
    assert cell.writes == []


def test_approval_for_another_move_is_refused(cell: SimpleNamespace) -> None:
    _go_live(cell)
    cell.cockpit.ensure_attested()
    view = cell.cockpit.dry_run("bob.move", {"pose": "ready"})
    auth = cell.phone.sign(view)
    r = cell.client.post("/v1/bob/move", json={"pose": "home", "live_hardware": True, "authorization": auth}).json()
    assert r["decision"] == "DENY" and r["code"] == CODE_PLAN_MISMATCH
    assert cell.writes == []


def test_hold_needs_no_auth_and_voids_the_attestation(cell: SimpleNamespace) -> None:
    _go_live(cell)
    cell.cockpit.ensure_attested()
    assert cell.client.post("/v1/hold", json={}).json()["hold_latched"] is True
    assert cell.client.post("/v1/estop", json={}).json()["estop_latched"] is True
    assert cell.runtime.hitl.current_attestation() is None
    assert cell.runtime.mode == "sim"


def test_bus_guard_refuses_a_direct_write(cell: SimpleNamespace) -> None:
    with pytest.raises(HitlBusGuardError):
        cell.runtime.servo_bus.write_arm_goal_positions(joints_deg={}, gripper_pct=None)
    with pytest.raises(HitlBusGuardError):
        cell.runtime.servo_bus.write_gripper_goal_position(target_steps=2000)
    # Installing a different bus object does not escape the guard.
    cell.runtime.servo_bus = FeetechSTS3215Bus(default_port="/nonexistent/robot-gate-test-serial")
    with pytest.raises(HitlBusGuardError):
        cell.runtime.servo_bus.write_gripper_goal_position(target_steps=2000)
    assert cell.writes == []


def test_arm_and_promote_need_authorize(cell: SimpleNamespace) -> None:
    c = cell.client
    gate_clean_dry_run(c)
    legacy = c.post("/v1/trust/promote", json={"hardware_estop_verified": True, "confirm_hardware_estop": True})
    assert legacy.status_code == 403
    assert legacy.json()["decision"] == "DENY" and legacy.json()["code"] == CODE_REQUIRED
    # Requesting a promotion needs a current E-stop attestation first.
    r = c.post("/v1/trust/request-promotion", json={"arm": False})
    assert r.status_code == 412 and r.json()["code"] == CODE_ESTOP_ATTESTATION_REQUIRED
    assert cell.cockpit.promote().status_code == 200
    assert c.post("/v1/check", json={"live": True}).json()["passed"] is True
    bare = c.post("/v1/arm")
    assert bare.status_code == 403 and bare.json()["decision"] == "DENY" and bare.json()["code"] == CODE_REQUIRED
    assert cell.runtime.mode == "sim"
    assert cell.cockpit.arm().status_code == 200
    assert cell.runtime.mode == "armed"


def test_promote_and_arm_in_one_card(cell: SimpleNamespace) -> None:
    c = cell.client
    gate_clean_dry_run(c)
    assert c.post("/v1/check", json={"live": True}).json()["passed"] is True
    r = cell.cockpit.promote(arm=True)
    assert r.status_code == 200, r.json()
    assert r.json()["armed"] is True and cell.runtime.mode == "armed"


def test_sim_only_promotion_without_authorize_disarms(cell: SimpleNamespace) -> None:
    _go_live(cell)
    before = cell.runtime.trust_ladder.get("so_arm101").level
    for _ in range(3):  # three gate-recorded execute receipts at L1
        assert cell.cockpit.live_move({"pose": "ready"}).json()["decision"] == "ALLOW"
    r = cell.client.post("/v1/trust/promote", json={"sim_only": True, "hardware_estop_verified": True})
    assert r.status_code == 200
    assert r.json()["hitl_authorized"] is False
    assert r.json()["disarmed_unapproved_promotion"] is True
    assert r.json()["tier_changed"] is False and r.json()["evidence_ok"] is True
    assert cell.runtime.mode == "sim"
    assert cell.runtime.trust_ladder.get("so_arm101").level == before


def test_no_unauthorized_post_sequence_raises_the_tier(cell: SimpleNamespace) -> None:
    """Only a signed AUTHORIZE changes the persisted Trust Ladder; the booleans never do."""
    c = cell.client
    start = cell.runtime.trust_ladder.get("so_arm101").level
    bodies = [
        {"sim_only": True, "confirm_hardware_estop": True, "operator_override_for_bench_test": True},
        {"sim_only": True, "hardware_estop_verified": True, "operator_signoff": True},
        {"confirm_hardware_estop": True, "operator_override_for_bench_test": True},
        {"hardware_estop_verified": True, "operator_signoff": True, "target_level": 1},
        {"sim_only": True, "confirm_hardware_estop": True, "target_level": 3},
        {"force_demo": True, "sim_only": True, "confirm_hardware_estop": True},
    ]
    for _ in range(3):
        for body in bodies:
            r = c.post("/v1/trust/promote", json=body)
            assert r.status_code != 200 or r.json()["tier_changed"] is False, r.json()
            assert cell.runtime.trust_ladder.get("so_arm101").level == start
    r = c.post("/v1/trust/promote", json=bodies[0])
    assert r.status_code == 200 and r.json()["overrides_ignored"] is True
    assert "to" not in r.json() and r.json()["would_promote_to"] == "L1_ATOMIC_ASSIST"


def test_simulation_needs_no_authorize(cell: SimpleNamespace) -> None:
    c = cell.client
    assert c.post("/v1/bob/move", json={"pose": "ready"}).json()["decision"] == "ALLOW"
    assert c.post("/v1/gripper/command", json={"action": "open"}).json()["decision"] == "ALLOW"
    plan = {"goal": "hover", "steps": [{"name": "s1", "target_xyz_m": [0.10, 0.0, 0.12]}]}
    assert c.post("/v1/plan/dry-run", json=plan).json()["approved"] is True
    ex = c.post("/v1/plan/execute", json=plan).json()
    assert ex["succeeded"] is True and ex["decision"] == "ALLOW"
    assert cell.writes == []


def test_live_intent_plan_needs_authorize(cell: SimpleNamespace) -> None:
    _go_live(cell)
    cell.cockpit.ensure_attested()
    plan = {"goal": "hover", "steps": [{"name": "s1", "target_xyz_m": [0.10, 0.0, 0.12]}]}
    view = cell.client.post("/v1/plan/dry-run", json=plan).json()
    bare = cell.client.post("/v1/plan/execute", json=plan).json()
    assert bare["decision"] == "DENY" and bare["code"] == CODE_REQUIRED
    ok = cell.client.post(
        "/v1/plan/execute", json={"plan_hash": view["plan_hash"], "authorization": cell.phone.sign(view)}
    ).json()
    assert ok["succeeded"] is True and ok["decision"] == "ALLOW"
    assert ok["executed_on_hardware"] is False
    assert ok["plain"] == "The plan passed its checks. The arm did not move."


def test_an_approved_intent_plan_moves_nothing_and_is_not_a_clean_run(cell: SimpleNamespace) -> None:
    """A signed AI plan writes nothing to the arm, so the trust ladder does not count it. A move
    the gate did send to the arm still counts."""
    _go_live(cell)
    cell.cockpit.ensure_attested()

    def ladder() -> tuple[int, int]:
        have = cell.client.get("/v1/ready").json()["evidence"]["have"]
        return have, cell.runtime.trust_ladder.get(cell.runtime._active_robot_id()).clean_runs_at_level

    before = ladder()
    for i in range(3):
        plan = {"goal": f"hover {i}", "steps": [{"name": "s1", "target_xyz_m": [0.10, 0.0, 0.12]}]}
        view = cell.client.post("/v1/plan/dry-run", json=plan).json()
        ok = cell.client.post(
            "/v1/plan/execute", json={"plan_hash": view["plan_hash"], "authorization": cell.phone.sign(view)}
        ).json()
        assert ok["succeeded"] is True and ok["executed_on_hardware"] is False, ok
    assert cell.writes == []
    assert ladder() == before
    assert cell.cockpit.live_move({"pose": "ready"}).json()["decision"] == "ALLOW"
    assert len(cell.writes) == 1 and ladder() == (before[0] + 1, before[1] + 1)


def test_plan_execute_by_plan_hash_runs_the_pending_move(cell: SimpleNamespace) -> None:
    _go_live(cell)
    cell.cockpit.ensure_attested()
    view = cell.cockpit.dry_run("bob.move", {"pose": "ready"})
    r = cell.client.post(
        "/v1/plan/execute", json={"plan_hash": view["plan_hash"], "authorization": cell.phone.sign(view)}
    ).json()
    assert r["decision"] == "ALLOW" and r["executed_on_hardware"] is True
    assert len(cell.writes) == 1


def test_backup_approver_can_approve(cell: SimpleNamespace) -> None:
    _go_live(cell)
    cell.cockpit.ensure_attested()
    view = cell.cockpit.dry_run("bob.move", {"pose": "ready"})
    cell.backup.pin_cell(cell.client.get("/v1/pending").json()["cell_key"])
    r = cell.client.post(
        "/v1/bob/move", json={"pose": "ready", "live_hardware": True, "authorization": cell.backup.sign(view)}
    ).json()
    assert r["decision"] == "ALLOW"


def test_autonomy_runner_live_dispatch_is_refused(cell: SimpleNamespace) -> None:
    _go_live(cell)
    ok, executed, body, reason = cell.runtime.autonomy_runner._dispatch_live_stage_motion(
        stage="APPROACH", pose="ready", confirm_hardware_estop=True
    )
    assert ok is False and executed is False
    assert body["code"] == CODE_REQUIRED
    assert cell.writes == []


# ---------------------------------------------------------------------------
# Route walker: no registered route reaches the servo writer without a valid AUTHORIZE
# ---------------------------------------------------------------------------

_SKIP_ROUTES = {("GET", "/v1/camera/stream.mjpg")}


def _walker_payloads(plan_hash: str) -> list[dict[str, Any]]:
    live = {
        "live_hardware": True,
        "live": True,
        "confirm_hardware_estop": True,
        "hardware_estop_verified": True,
        "physical_estop_verified": True,
        "operator_override_for_bench_test": True,
        "operator_signoff": True,
        "execute_if_approved": True,
        "sim_only": False,
        "dry_run": False,
        "tier": "commission",
        "operator": "walker",
        "provider": "deterministic",
    }
    return [
        {**live, "pose": "ready", "action": "set", "position_pct": 60.0, "plan_hash": plan_hash},
        {**live, "message": "move to the ready pose"},
        {**live, "message": "open the gripper"},
        {**live, "goal": "g", "steps": [{"name": "s", "target_xyz_m": [0.10, 0.0, 0.12]}], "target_xyz_m": [0.10, 0.0, 0.12]},
        {**live, "action": "start"},
        {**live, "action": "step", "stage": "APPROACH"},
        {**live, "kind": "bob.move", "args": {"pose": "ready"}},
    ]


def test_route_walker_no_route_reaches_the_servo_writer_without_authorize(cell: SimpleNamespace) -> None:
    _go_live(cell)
    rt = cell.runtime
    c = cell.client
    cell.cockpit.ensure_attested()
    attestation = rt.hitl.current_attestation()
    assert attestation is not None
    stranger = Phone("approver-phone-1")  # right name, key not pinned

    def restore() -> None:
        rt.estop_latched = False
        rt.estop_reason = None
        rt._mode = "armed"
        rt.trust_ladder.get("so_arm101").level = TrustLevel.L1_ATOMIC_ASSIST
        attestation.voided_reason = None
        rt.hitl._attestation[rt.hitl.cell_id()] = attestation
        rt.hitl._throttle.clear()
        if not rt.validate_latch()[0]:
            # A route changed a watched file; refresh the live receipt so the next call still
            # meets every other live precondition and only the AUTHORIZE stands in the way.
            assert c.post("/v1/check", json={"live": True}).json()["passed"] is True
            rt._mode = "armed"
        assert rt.validate_latch()[0]

    routes = [r for r in cell.app.routes if isinstance(r, APIRoute)]
    assert len(routes) > 50
    calls = 0
    for route in routes:
        for method in sorted(route.methods or ()):
            if (method, route.path) in _SKIP_ROUTES or "{" in route.path:
                continue
            for authz in ("none", "forged", "reject"):
                for payload in _walker_payloads("0" * 64) if method != "GET" else [None]:
                    restore()
                    setup = c.post(
                        "/v1/plan/dry-run",
                        json={"kind": "bob.move", "args": {"pose": "ready"}, "proposer_id": "walker-setup"},
                    ).json()
                    assert setup.get("pending_auth"), setup
                    body = dict(payload or {})
                    body["plan_hash"] = setup["plan_hash"]
                    if authz == "forged":
                        body["authorization"] = stranger.sign(setup)
                    elif authz == "reject":
                        body["authorization"] = cell.phone.sign(setup, approve=False)
                    if method == "GET":
                        c.request(method, route.path)
                    else:
                        c.request(method, route.path, json=body)
                    calls += 1
                    assert cell.writes == [], f"{method} {route.path} ({authz}) reached the servo writer"
    assert calls > 300

    # Positive control: the same walker setup with a valid AUTHORIZE does reach the writer,
    # so the empty list above is a real result.
    restore()
    cell.cockpit.ensure_attested()
    view = cell.cockpit.dry_run("bob.move", {"pose": "ready"})
    r = c.post("/v1/bob/move", json={"pose": "ready", "live_hardware": True, "authorization": cell.phone.sign(view)})
    assert r.json()["decision"] == "ALLOW", r.json()["reason"]
    assert len(cell.writes) == 1


def test_every_refusal_body_carries_decision(cell: SimpleNamespace) -> None:
    _go_live(cell)
    c = cell.client
    for path, body in (
        ("/v1/bob/move", {"pose": "ready", "live_hardware": True}),
        ("/v1/gripper/command", {"action": "open", "live_hardware": True}),
        ("/v1/arm", {}),
        ("/v1/trust/promote", {}),
        ("/v1/plan/execute", {"plan_hash": "0" * 64}),
        ("/v1/pending/reject", {}),
        ("/v1/hitl/estop-attest", {}),
        ("/v1/chat/command", {"message": "open the gripper", "provider": "deterministic", "execute_if_approved": True}),
    ):
        r = c.post(path, json=body)
        assert r.json().get("decision") in ("DENY", "APPROVAL_REQUIRED"), (path, r.json())
