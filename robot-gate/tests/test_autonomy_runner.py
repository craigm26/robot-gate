from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from robot_gate import pqsig
from robot_gate.audit import verify_audit_chain
from robot_gate.autonomy_runner import (
    AUTONOMY_LEASE_REL,
    AUTONOMY_LEASE_SCHEMA,
    AUTONOMY_RUNNER_SAFETY_NOTICE,
    AUTONOMY_STAGES,
    MAX_GRASP_RETRIES,
    check_compliant_load_guard,
    mint_autonomy_lease,
    revoke_autonomy_lease,
    sign_autonomy_lease_doc,
    verify_autonomy_lease,
    verify_tactile_grasp,
)
from robot_gate.bounded_bridge import (
    build_envelope_doc,
    canonical_json_bytes,
    sha256_canonical,
    sign_envelope_doc,
)
from robot_gate.cell_memory import init_cell_memory, verify_cell_memory
from robot_gate.gate import GateConfig
from robot_gate.manifest import (
    generate_ed25519_keypair,
    load_manifest,
    render_preset_manifest,
    sign_manifest,
)
from robot_gate.server import (
    BOB_STS3215_JOINTS,
    GRIPPER_CLOSE_STEPS,
    GRIPPER_OPEN_STEPS,
    GRIPPER_SERVO_ID,
    create_app,
)
from robot_gate.telemetry import HardwareSnapshot, StaticBaselineProvider
from robot_gate.trust import TrustLevel

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"


class _FakeClock:
    def __init__(self, start_s: float = 1_750_000_000.0) -> None:
        self.now = float(start_s)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += float(seconds)
        return self.now


def _fake_servos_payload(
    *,
    voltage_v: float = 12.0,
    temp_c: float = 28.0,
    gripper_steps: int = 1450,
    connected: bool = True,
    online_count: int = 6,
) -> dict[str, Any]:
    servos = []
    for idx, (sid, jname, zero_steps) in enumerate(BOB_STS3215_JOINTS):
        is_online = connected and (idx < online_count)
        pos_steps = gripper_steps if sid == GRIPPER_SERVO_ID else zero_steps
        status = "OFFLINE"
        if is_online:
            status = "FAULT" if (voltage_v < 10.5 or temp_c >= 65.0) else "OK"
        servos.append(
            {
                "id": sid,
                "name": jname,
                "online": is_online,
                "status": status,
                "position_steps": pos_steps if is_online else 0,
                "position_rad": 0.0,
                "voltage_v": voltage_v if is_online else 0.0,
                "temp_c": temp_c if is_online else 0.0,
                "load_ratio": 0.05 if is_online else 0.0,
                "load_pct": 5.0 if is_online else 0.0,
                "measured_damping": 1.44,
                "measured_frictionloss": 0.066,
            }
        )
    all_healthy = connected and online_count == 6 and voltage_v >= 10.5 and temp_c < 65.0
    grip_pct = round(
        max(0.0, min(100.0, ((gripper_steps - GRIPPER_CLOSE_STEPS) / (GRIPPER_OPEN_STEPS - GRIPPER_CLOSE_STEPS)) * 100.0)),
        1,
    )
    return {
        "ok": connected and online_count > 0,
        "connected": connected and online_count > 0,
        "port": "/dev/ttyACM0",
        "port_exists": connected,
        "source": "bob_sts3215_readonly:/dev/ttyACM0",
        "captured_at": "2026-12-09T04:45:00Z",
        "online_servos": online_count if connected else 0,
        "expected_servos": 6,
        "all_healthy": all_healthy,
        "min_voltage_v": voltage_v if connected else 0.0,
        "max_temp_c": temp_c if connected else 0.0,
        "gripper_position_pct": grip_pct if connected else None,
        "servos": servos,
        "error": None if connected else "/dev/ttyACM0 not present",
    }


def _make_signed_workspace(root: Path, *, with_envelope: bool = True, with_frozen_skill: bool = False) -> tuple[GateConfig, str | None]:
    m_path = root / "ROBOT.md"
    m_path.write_text(render_preset_manifest("so-arm101"), encoding="utf-8")
    cfg = GateConfig(embodiment="so_arm101", require_signed_manifest=True, signing_kid="bob-l3-test")
    priv = root / cfg.private_key_path  # type: ignore[operator]
    pub = root / cfg.public_key_path  # type: ignore[operator]
    generate_ed25519_keypair(priv, pub)
    sign_manifest(m_path, priv, cfg.signing_kid)

    emb = load_manifest(m_path).get_embodiment(cfg.embodiment)
    if with_envelope:
        env_doc = build_envelope_doc(
            machine_id=emb.name,
            workspace_min=emb.workspace.bmin,
            workspace_max=emb.workspace.bmax,
            exclusions=[(ex.name, ex.bmin, ex.bmax) for ex in emb.exclusions],
            max_tcp_velocity_mps=emb.max_tcp_velocity_mps,
            max_contact_force_n=emb.max_contact_force_n,
        )
        signed_env, _ = sign_envelope_doc(env_doc, priv)
        (root / cfg.envelope_path).write_text(json.dumps(signed_env, indent=2) + "\n", encoding="utf-8")

    cfg.save(root / "gate.yaml")
    snap = StaticBaselineProvider().read_snapshot(emb)
    HardwareSnapshot(
        embodiment=snap.embodiment,
        source=snap.source,
        captured_at=snap.captured_at,
        actuators=snap.actuators,
        tcp_mm=(70.0, 0.0, 125.0),
        notes=snap.notes,
    ).save(root / cfg.hardware_profile_path)

    skill_hash: str | None = None
    if with_frozen_skill:
        skills_dir = root / "skills"
        skills_dir.mkdir(parents=True, exist_ok=True)
        skill_text = "name: watch_space_pick\npose: ready\n"
        (skills_dir / "watch_space_pick.yaml").write_text(skill_text, encoding="utf-8")
        skill_hash = sha256_canonical({"file": "watch_space_pick.yaml", "content": skill_text})

    return cfg, skill_hash


def _promote_runtime_to_l3(runtime) -> None:
    rid = runtime._active_robot_id()
    for _ in range(3):
        ok, _ = runtime.trust_ladder.promote(rid, operator="craig", force_demo=True)
        assert ok
    assert runtime.trust_ladder.get(rid).level == TrustLevel.L3_AUTONOMOUS_FROZEN


def _setup_l3_app(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    with_frozen_skill: bool = False,
    start_s: float = 1_750_000_000.0,
) -> tuple[TestClient, Any, _FakeClock, GateConfig, str | None]:
    monkeypatch.setenv("BOB_CAMERA_DISABLED", "1")
    cfg, skill_hash = _make_signed_workspace(tmp_path, with_envelope=True, with_frozen_skill=with_frozen_skill)
    app = create_app(tmp_path, cfg)
    runtime = app.state.runtime
    clock = _FakeClock(start_s)
    runtime.autonomy_runner._clock = clock
    _promote_runtime_to_l3(runtime)
    mint_autonomy_lease(
        tmp_path,
        lease_minutes=60,
        heartbeat_timeout_s=30,
        now_s=clock(),
        private_key_path=cfg.private_key_path,
    )
    client = TestClient(app)
    return client, runtime, clock, cfg, skill_hash


def test_offline_lease_verification_pqc_hybrid_no_downgrade_and_tamper_guards(tmp_path: Path) -> None:
    cfg, _ = _make_signed_workspace(tmp_path, with_envelope=True)
    t0 = 1_750_000_000.0
    lease_path = tmp_path / AUTONOMY_LEASE_REL

    # 1. Missing lease -> NO_ACTIVE_LEASE
    missing = verify_autonomy_lease(tmp_path, now_s=t0, require_trust_tier3=False)
    assert missing["valid"] is False
    assert missing["code"] == "NO_ACTIVE_LEASE"
    assert "0 PL/SIL" in missing["safety_notice"]
    assert "ISO 13850" in missing["safety_notice"]

    # 2. Mint valid pqc-hybrid-v1 lease and verify offline
    minted = mint_autonomy_lease(
        tmp_path,
        lease_minutes=60,
        heartbeat_timeout_s=30,
        now_s=t0,
        private_key_path=cfg.private_key_path,
    )
    assert minted["schema"] == AUTONOMY_LEASE_SCHEMA
    assert minted["tier"] == "L3_FROZEN"
    assert minted["signature"]["alg"] == "pqc-hybrid-v1"

    ok = verify_autonomy_lease(tmp_path, now_s=t0 + 10.0, require_trust_tier3=False)
    assert ok["valid"] is True
    assert ok["profile"] == "pqc-hybrid-v1"
    assert ok["heartbeat_remaining_s"] == 20.0
    assert ok["remaining_s"] == 3590

    # 3. Stale heartbeat (> 30s) -> L3_HEARTBEAT_EXPIRED
    stale = verify_autonomy_lease(tmp_path, now_s=t0 + 31.0, require_trust_tier3=False)
    assert stale["valid"] is False
    assert stale["code"] == "L3_HEARTBEAT_EXPIRED"

    # 4. Expired lease -> L3_LEASE_EXPIRED
    expired = verify_autonomy_lease(tmp_path, now_s=t0 + 3601.0, require_trust_tier3=False)
    assert expired["valid"] is False
    assert expired["code"] == "L3_LEASE_EXPIRED"

    # 5. Tampered expiresAtUtc -> L3_LEASE_INVALID_SIGNATURE
    raw = json.loads(lease_path.read_text(encoding="utf-8"))
    raw["expiresAtUtc"] = "2026-01-01T00:00:00.000Z"
    lease_path.write_text(json.dumps(raw, indent=2), encoding="utf-8")
    tampered = verify_autonomy_lease(tmp_path, now_s=t0 + 5.0, require_trust_tier3=False)
    assert tampered["valid"] is False
    assert tampered["code"] == "L3_LEASE_INVALID_SIGNATURE"

    # 6. Ed25519-only downgrade attack -> REJECTED (no downgrade!)
    signing_key = pqsig.load_signing_key(tmp_path / cfg.private_key_path)  # type: ignore[operator]
    unsigned = {k: v for k, v in minted.items() if k != "signature"}
    canon = canonical_json_bytes(unsigned)
    ed_sig = pqsig.b64url(signing_key.sign_ed25519_only(canon))
    downgraded = {
        **unsigned,
        "signature": {
            "alg": "ed25519",
            "canonicalization": "RFC8785-JCS",
            "kid": minted["signature"]["kid"],
            "sha256": minted["signature"]["sha256"],
            "sig": ed_sig,
            "signedAtUtc": minted["signature"]["signedAtUtc"],
        },
    }
    lease_path.write_text(json.dumps(downgraded, indent=2), encoding="utf-8")
    dg_res = verify_autonomy_lease(tmp_path, now_s=t0 + 5.0, require_trust_tier3=False)
    assert dg_res["valid"] is False
    assert dg_res["code"] == "L3_LEASE_INVALID_SIGNATURE"

    # 7. Corrupted ML-DSA-65 half -> REJECTED even with valid Ed25519 half
    parts = minted["signature"]["sig"].split(".")
    ml_bytes = bytearray(pqsig.decode_b64_any(parts[2]))
    ml_bytes[0] ^= 0xFF
    corrupted_ml = json.loads(json.dumps(minted))
    corrupted_ml["signature"]["sig"] = f"{parts[0]}.{parts[1]}.{pqsig.b64url(bytes(ml_bytes))}"
    lease_path.write_text(json.dumps(corrupted_ml, indent=2), encoding="utf-8")
    ml_res = verify_autonomy_lease(tmp_path, now_s=t0 + 5.0, require_trust_tier3=False)
    assert ml_res["valid"] is False
    assert ml_res["code"] == "L3_LEASE_INVALID_SIGNATURE"

    # 8. >4h TTL ceiling rejected even when validly signed
    over_ttl_unsigned = {**unsigned, "leaseMinutes": 300, "expiresAtUtc": "2025-06-15T22:26:40.000Z"}
    over_ttl_signed = sign_autonomy_lease_doc(over_ttl_unsigned, signing_key, now_s=t0)
    lease_path.write_text(json.dumps(over_ttl_signed, indent=2), encoding="utf-8")
    ttl_res = verify_autonomy_lease(tmp_path, now_s=t0 + 5.0, require_trust_tier3=False)
    assert ttl_res["valid"] is False
    assert ttl_res["code"] == "L3_LEASE_TTL_EXCEEDED"

    # 9. Wrong tier rejected
    bad_tier_unsigned = {**unsigned, "tier": "L1_ATOMIC"}
    bad_tier_signed = sign_autonomy_lease_doc(bad_tier_unsigned, signing_key, now_s=t0)
    lease_path.write_text(json.dumps(bad_tier_signed, indent=2), encoding="utf-8")
    tier_res = verify_autonomy_lease(tmp_path, now_s=t0 + 5.0, require_trust_tier3=False)
    assert tier_res["valid"] is False
    assert tier_res["code"] == "L3_LEASE_INVALID_TIER"

    # 10. ROBOT.md digest change -> L3_CHARTER_CHANGED
    mint_autonomy_lease(tmp_path, now_s=t0, private_key_path=cfg.private_key_path)
    (tmp_path / "ROBOT.md").write_text((tmp_path / "ROBOT.md").read_text(encoding="utf-8") + "\n# edit\n", encoding="utf-8")
    changed_md = verify_autonomy_lease(tmp_path, now_s=t0 + 5.0, require_trust_tier3=False)
    assert changed_md["valid"] is False
    assert changed_md["code"] == "L3_CHARTER_CHANGED"

    # 11. envelope.json digest change -> L3_CHARTER_CHANGED
    mint_autonomy_lease(tmp_path, now_s=t0, private_key_path=cfg.private_key_path)
    (tmp_path / cfg.envelope_path).write_text((tmp_path / cfg.envelope_path).read_text(encoding="utf-8") + "\n", encoding="utf-8")
    changed_env = verify_autonomy_lease(tmp_path, now_s=t0 + 5.0, require_trust_tier3=False)
    assert changed_env["valid"] is False
    assert changed_env["code"] == "L3_CHARTER_CHANGED"

    # 12. Revocation -> L3_LEASE_REVOKED
    revoke_autonomy_lease(tmp_path, "qa_revoke", now_s=t0 + 6.0, private_key_path=cfg.private_key_path)
    rev = verify_autonomy_lease(tmp_path, now_s=t0 + 6.0, require_trust_tier3=False)
    assert rev["valid"] is False
    assert rev["code"] == "L3_LEASE_REVOKED"


def test_cross_engine_js_minted_lease_verifies_offline_in_python_and_roundtrips(tmp_path: Path) -> None:
    """JS autonomy-lease.mjs <-> Python autonomy_runner.py pqc-hybrid-v1 + RFC 8785 JCS parity."""
    js_mint = (
        f"import {{ scaffoldCell, setTrustTierOnDisk }} from {json.dumps(str(SCRIPTS_DIR / 'cell-scaffolder.mjs'))};"
        f"import {{ mintAutonomyLease }} from {json.dumps(str(SCRIPTS_DIR / 'autonomy-lease.mjs'))};"
        f"const ws = {json.dumps(str(tmp_path))};"
        "scaffoldCell({ workspaceDir: ws, cellName: 'bob-cross-qa', preset: 'so-arm101' });"
        "setTrustTierOnDisk({ workspaceDir: ws, level: 'L3_FROZEN', reason: 'cross_engine_qa' });"
        "const lease = mintAutonomyLease(ws, { leaseMinutes: 60, heartbeatTimeoutS: 30, nowMs: 1750000000000 });"
        "console.log(JSON.stringify({ leaseId: lease.leaseId, alg: lease.signature.alg }));"
    )
    res = subprocess.run(["node", "--input-type=module", "-e", js_mint], capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"node mint failed: {res.stderr}"
    js_out = json.loads(res.stdout.strip().splitlines()[-1])
    assert js_out["alg"] == "pqc-hybrid-v1"

    # Python offline verifier accepts the JS-minted lease with trust tier L3_FROZEN
    py_ver = verify_autonomy_lease(tmp_path, now_s=1_750_000_012.0, require_trust_tier3=True)
    assert py_ver["valid"] is True, f"Python failed to verify JS-minted lease: {py_ver}"
    assert py_ver["lease_id"] == js_out["leaseId"]
    assert py_ver["profile"] == "pqc-hybrid-v1"
    assert py_ver["heartbeat_remaining_s"] == 18.0

    # Python revoke writes pqc-hybrid-v1 revoked lease, and JS verifier sees L3_LEASE_REVOKED
    revoke_autonomy_lease(tmp_path, "python_watchdog_revoke", now_s=1_750_000_015.0)
    js_check = (
        f"import {{ verifyAutonomyLease }} from {json.dumps(str(SCRIPTS_DIR / 'autonomy-lease.mjs'))};"
        f"const r = verifyAutonomyLease({json.dumps(str(tmp_path))}, {{ nowMs: 1750000015000 }});"
        "console.log(JSON.stringify(r));"
    )
    res2 = subprocess.run(["node", "--input-type=module", "-e", js_check], capture_output=True, text=True, check=False)
    assert res2.returncode == 0, f"node verify failed: {res2.stderr}"
    js_after = json.loads(res2.stdout.strip().splitlines()[-1])
    assert js_after["valid"] is False
    assert js_after["code"] == "L3_LEASE_REVOKED"


def test_tactile_grasp_and_arm_load_guard_heuristics() -> None:
    held = verify_tactile_grasp(
        {
            "connected": True,
            "gripperPct": 66.8,
            "servos": [
                {"name": "shoulder_lift", "loadPct": 12.0, "followingErrorDeg": 1.0},
                {"name": "gripper", "deg": 66.8, "loadPct": 20.0, "followingErrorDeg": 2.0},
            ],
        }
    )
    assert held["grasped"] is True

    whiff = verify_tactile_grasp({"connected": True, "gripper_position_pct": 51.0, "servos": [{"name": "gripper", "load_pct": 8.0}]})
    assert whiff["grasped"] is False

    # Gripper clamp load/following error must NOT falsely trip arm load guard
    arm_ok = check_compliant_load_guard(
        {
            "connected": True,
            "servos": [
                {"name": "shoulder_lift", "load_pct": 14.0, "following_error_deg": 1.2},
                {"name": "gripper", "load_pct": 42.0, "following_error_deg": 12.0},
            ],
        }
    )
    assert arm_ok["tripped"] is False

    # Arm >= 35% load trips
    arm_load = check_compliant_load_guard({"servos": [{"name": "shoulder_lift", "load_pct": 35.0, "following_error_deg": 1.0}]})
    assert arm_load["tripped"] is True

    # Arm >= 8 deg following error trips
    arm_err = check_compliant_load_guard({"servos": [{"name": "elbow_flex", "loadPct": 14.0, "followingErrorDeg": 8.0}]})
    assert arm_err["tripped"] is True


def test_full_5_stage_state_machine_dry_run_ratchet_and_audit_chain(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client, runtime, clock, cfg, _ = _setup_l3_app(tmp_path, monkeypatch)
    init_cell_memory(tmp_path, pack_id="bob-watch-qa", cell_id="bob-so101", preset_id="so-arm101")

    # Spy hardware writes to guarantee 0 motor actuation in default dry_run=True
    write_calls: list[Any] = []
    monkeypatch.setattr(runtime.servo_bus, "write_arm_goal_positions", lambda **kw: write_calls.append(("arm", kw)))
    monkeypatch.setattr(runtime.servo_bus, "write_gripper_goal_position", lambda **kw: write_calls.append(("grip", kw)))

    calm = {"connected": True, "gripperPct": 89.2, "servos": [{"name": "shoulder_lift", "loadPct": 10.0}, {"name": "gripper", "loadPct": 2.8}]}
    held = {"connected": True, "gripperPct": 66.8, "servos": [{"name": "shoulder_lift", "loadPct": 14.0}, {"name": "gripper", "loadPct": 20.0}]}

    # GET /v1/autonomy/runner
    g = client.get("/v1/autonomy/runner")
    assert g.status_code == 200
    gs = g.json()
    assert gs["ok"] is True
    assert gs["stage"] == "IDLE"
    assert gs["dry_run"] is True
    assert gs["stages"] == list(AUTONOMY_STAGES)
    assert gs["lease"]["valid"] is True
    assert gs["heartbeat_remaining_s"] == 30.0
    assert gs["safety_credit"] == "0_PL_SIL"
    assert "0 PL/SIL" in gs["safety_notice"]
    assert "ISO 13850" in gs["safety_notice"]

    # POST status (logged to audit chain)
    st = client.post("/v1/autonomy/runner", json={"action": "status"}).json()
    assert st["ok"] is True and st["audit_hash"]

    # POST start (defaults to dry_run=True, 0 torque) -> SCAN_WIGGLE
    r = client.post("/v1/autonomy/runner", json={"action": "start", "target_label": "red_block", "container_label": "open_box"}).json()
    assert r["ok"] is True
    assert r["stage"] == "SCAN_WIGGLE"
    assert r["running"] is True
    assert r["dry_run"] is True
    assert r["executed_on_hardware"] is False

    # SCAN_WIGGLE -> ALIGN_HOVER
    clock.advance(2.0)
    r = client.post("/v1/autonomy/runner", json={"action": "step", "servo_telemetry": calm}).json()
    assert r["stage"] == "ALIGN_HOVER"

    # ALIGN_HOVER holds without visual confirmation
    clock.advance(2.0)
    r = client.post("/v1/autonomy/runner", json={"action": "step", "servo_telemetry": calm, "verified_visual": False}).json()
    assert r["stage"] == "ALIGN_HOVER"

    # ALIGN_HOVER -> COMPLIANT_DESCEND
    clock.advance(2.0)
    r = client.post(
        "/v1/autonomy/runner",
        json={"action": "step", "servo_telemetry": calm, "verified_visual": True, "grasp_xyz_m": [0.16, 0.0, 0.08]},
    ).json()
    assert r["stage"] == "COMPLIANT_DESCEND"

    # COMPLIANT_DESCEND -> CLAMP_VERIFY
    clock.advance(2.0)
    r = client.post("/v1/autonomy/runner", json={"action": "step", "servo_telemetry": calm}).json()
    assert r["stage"] == "CLAMP_VERIFY"

    # CLAMP_VERIFY (tactile held) -> TEST_LIFT
    clock.advance(2.0)
    r = client.post("/v1/autonomy/runner", json={"action": "step", "servo_telemetry": held}).json()
    assert r["stage"] == "TEST_LIFT"
    assert r["tactile_grasp"]["grasped"] is True

    # TEST_LIFT (held + visual) -> TRANSIT_PLACE
    clock.advance(2.0)
    r = client.post(
        "/v1/autonomy/runner",
        json={"action": "step", "servo_telemetry": held, "verified_visual": True, "place_xyz_m": [0.14, 0.06, 0.12]},
    ).json()
    assert r["stage"] == "TRANSIT_PLACE"

    # TRANSIT_PLACE -> RELEASE_VERIFY
    clock.advance(2.0)
    r = client.post("/v1/autonomy/runner", json={"action": "step", "servo_telemetry": held, "verified_visual": True}).json()
    assert r["stage"] == "RELEASE_VERIFY"

    # RELEASE_VERIFY (open jaws + visual) -> RATCHET_MEMORY
    clock.advance(2.0)
    r = client.post(
        "/v1/autonomy/runner",
        json={
            "action": "step",
            "servo_telemetry": calm,
            "verified_visual": True,
            "size_mm": [32, 16, 10],
            "grasp_xyz_m": [0.16, 0.0, 0.08],
        },
    ).json()
    assert r["stage"] == "RATCHET_MEMORY"
    assert r["ratcheted_entry_id"] is not None
    assert r["executed_on_hardware"] is False

    # Signed T1 Cell Swap Memory verifies pqc-hybrid-v1 offline after ratchet
    mem_ver = verify_cell_memory(tmp_path, require_pq=True)
    assert mem_ver["valid"] is True

    # POST stop -> IDLE
    stop_res = client.post("/v1/autonomy/runner", json={"action": "stop"}).json()
    assert stop_res["ok"] is True
    assert stop_res["stage"] == "IDLE"
    assert stop_res["running"] is False

    # Audit chain verifies offline with zero tampering and 0 hardware writes
    audit_ver = verify_audit_chain(tmp_path / cfg.audit_path)
    assert audit_ver.valid is True
    assert audit_ver.record_count >= 10
    assert len(write_calls) == 0


def test_heartbeat_refresh_and_stale_heartbeat_auto_demote_l0(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client, runtime, clock, cfg, _ = _setup_l3_app(tmp_path, monkeypatch)
    orig_lease = json.loads((tmp_path / AUTONOMY_LEASE_REL).read_text(encoding="utf-8"))
    orig_exp = orig_lease["expiresAtUtc"]

    r_start = client.post("/v1/autonomy/runner", json={"action": "start"}).json()
    assert r_start["ok"] is True

    # At +20s, heartbeat refreshes 30s window without extending expiresAtUtc
    clock.advance(20.0)
    hb_ok = client.post("/v1/autonomy/runner", json={"action": "heartbeat"}).json()
    assert hb_ok["ok"] is True
    assert hb_ok["code"] == "L3_HEARTBEAT_OK"
    assert hb_ok["lease_refreshed"] is True
    assert hb_ok["heartbeat_remaining_s"] == 30.0
    assert hb_ok["lease"]["expires_at_utc"] == orig_exp

    # At +45s (25s after refresh), status still sees valid lease with 5.0s HB remaining
    clock.advance(25.0)
    st45 = client.get("/v1/autonomy/runner").json()
    assert st45["lease"]["valid"] is True
    assert st45["heartbeat_remaining_s"] == 5.0

    # At +52s (32s after refresh, > 30s), heartbeat fails closed -> HOLD_WATCHDOG, revokes lease & demotes to L0_OBSERVE
    clock.advance(7.0)
    hb_stale = client.post("/v1/autonomy/runner", json={"action": "heartbeat"}).json()
    assert hb_stale["ok"] is False
    assert hb_stale["decision"] == "DENY"
    assert hb_stale["code"] == "L3_HEARTBEAT_EXPIRED"
    assert hb_stale["stage"] == "HOLD_WATCHDOG"
    assert hb_stale["running"] is False
    assert hb_stale["lease_revoked"] is True
    assert hb_stale["auto_demoted"] is True
    assert hb_stale["trust_level"] == "L0_OBSERVE"
    assert runtime.trust_ladder.get(runtime._active_robot_id()).level == TrustLevel.L0_OBSERVE

    disk_lease = json.loads((tmp_path / AUTONOMY_LEASE_REL).read_text(encoding="utf-8"))
    assert disk_lease["revoked"] is True
    assert verify_audit_chain(tmp_path / cfg.audit_path).valid is True


@pytest.mark.parametrize(
    "fault_kind,expected_code",
    [
        ("sw_hold", "SOFTWARE_ESTOP_LATCHED"),
        ("expired_lease", "L3_LEASE_EXPIRED"),
        ("robot_md_change", "L3_CHARTER_CHANGED"),
        ("hand_intrusion", "HOLD_HAND_INTRUSION"),
        ("stand_drift", "HOLD_STAND_DRIFT"),
        ("arm_load_35", "HOLD_SERVO_RESISTANCE"),
        ("arm_follow_8deg", "HOLD_SERVO_RESISTANCE"),
        ("envelope_deny", "ENVELOPE_0_2_DENY"),
    ],
)
def test_every_watchdog_fault_fails_closed_revokes_lease_and_demotes_l0(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fault_kind: str,
    expected_code: str,
) -> None:
    client, runtime, clock, cfg, _ = _setup_l3_app(tmp_path, monkeypatch)
    assert client.post("/v1/autonomy/runner", json={"action": "start"}).json()["ok"] is True

    step_payload: dict[str, Any] = {"action": "step"}
    if fault_kind == "sw_hold":
        # Engaging /v1/hold while runner is active immediately triggers HOLD_WATCHDOG + L0 demotion + lease revoke
        h = client.post("/v1/hold", json={"reason": "operator_bench_hold"})
        assert h.status_code == 200
        st = client.get("/v1/autonomy/runner").json()
        assert st["stage"] == "HOLD_WATCHDOG"
        assert st["trust_level"] == "L0_OBSERVE"
        assert st["lease"]["revoked"] is True
        # Subsequent step remains fail-closed
        res = client.post("/v1/autonomy/runner", json=step_payload).json()
    elif fault_kind == "expired_lease":
        clock.advance(3605.0)
        res = client.post("/v1/autonomy/runner", json=step_payload).json()
    elif fault_kind == "robot_md_change":
        (tmp_path / "ROBOT.md").write_text((tmp_path / "ROBOT.md").read_text(encoding="utf-8") + "\n# drift\n", encoding="utf-8")
        res = client.post("/v1/autonomy/runner", json=step_payload).json()
    elif fault_kind == "hand_intrusion":
        step_payload["hand_intrusion"] = True
        res = client.post("/v1/autonomy/runner", json=step_payload).json()
    elif fault_kind == "stand_drift":
        step_payload["iphone_participant"] = {"connected": True, "standStable": False, "standMovedMm": 18.2}
        res = client.post("/v1/autonomy/runner", json=step_payload).json()
    elif fault_kind == "arm_load_35":
        step_payload["servo_telemetry"] = {"connected": True, "servos": [{"name": "shoulder_lift", "loadPct": 38.0, "followingErrorDeg": 1.5}]}
        res = client.post("/v1/autonomy/runner", json=step_payload).json()
    elif fault_kind == "arm_follow_8deg":
        step_payload["servo_telemetry"] = {"connected": True, "servos": [{"name": "elbow_flex", "loadPct": 15.0, "followingErrorDeg": 8.4}]}
        res = client.post("/v1/autonomy/runner", json=step_payload).json()
    elif fault_kind == "envelope_deny":
        # Below table keep-out (Z = -0.05 m): NEVER widens ROBOT.md bounds or overrides DENY
        step_payload["grasp_xyz_m"] = [0.10, 0.0, -0.05]
        res = client.post("/v1/autonomy/runner", json=step_payload).json()
    else:
        raise AssertionError(f"unhandled fault_kind: {fault_kind}")

    assert res["ok"] is False
    assert res["decision"] == "DENY"
    assert res["code"] == expected_code
    assert res["stage"] == "HOLD_WATCHDOG"
    assert res["running"] is False
    assert res["executed_on_hardware"] is False
    assert res["trust_level"] == "L0_OBSERVE"
    assert runtime.trust_ladder.get(runtime._active_robot_id()).level == TrustLevel.L0_OBSERVE
    assert json.loads((tmp_path / AUTONOMY_LEASE_REL).read_text(encoding="utf-8"))["revoked"] is True
    assert "0 PL/SIL" in res["safety_notice"]
    assert "ISO 13850" in res["safety_notice"]
    assert verify_audit_chain(tmp_path / cfg.audit_path).valid is True


def test_three_grasp_whiffs_fail_closed_to_hold_watchdog_and_demote_l0(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client, runtime, clock, cfg, _ = _setup_l3_app(tmp_path, monkeypatch)
    calm = {"connected": True, "gripperPct": 89.0, "servos": [{"name": "shoulder_lift", "loadPct": 10.0}, {"name": "gripper", "loadPct": 3.0}]}
    whiff = {"connected": True, "gripperPct": 51.0, "servos": [{"name": "shoulder_lift", "loadPct": 10.0}, {"name": "gripper", "loadPct": 6.0}]}

    assert client.post("/v1/autonomy/runner", json={"action": "start"}).json()["stage"] == "SCAN_WIGGLE"

    for attempt in range(1, MAX_GRASP_RETRIES + 1):
        clock.advance(1.0)
        assert client.post("/v1/autonomy/runner", json={"action": "step", "servo_telemetry": calm}).json()["stage"] == "ALIGN_HOVER"
        clock.advance(1.0)
        assert client.post("/v1/autonomy/runner", json={"action": "step", "servo_telemetry": calm, "verified_visual": True}).json()["stage"] == "COMPLIANT_DESCEND"
        clock.advance(1.0)
        assert client.post("/v1/autonomy/runner", json={"action": "step", "servo_telemetry": calm}).json()["stage"] == "CLAMP_VERIFY"
        clock.advance(1.0)
        r = client.post("/v1/autonomy/runner", json={"action": "step", "servo_telemetry": whiff}).json()
        if attempt < MAX_GRASP_RETRIES:
            assert r["ok"] is True
            assert r["stage"] == "SCAN_WIGGLE"
            assert r["retries"] == attempt
        else:
            assert r["ok"] is False
            assert r["decision"] == "DENY"
            assert r["code"] == "GRASP_WHIFF_CAP_REACHED"
            assert r["stage"] == "HOLD_WATCHDOG"
            assert r["retries"] == MAX_GRASP_RETRIES
            assert r["trust_level"] == "L0_OBSERVE"
            assert runtime.trust_ladder.get(runtime._active_robot_id()).level == TrustLevel.L0_OBSERVE
            assert json.loads((tmp_path / AUTONOMY_LEASE_REL).read_text(encoding="utf-8"))["revoked"] is True

    assert verify_audit_chain(tmp_path / cfg.audit_path).valid is True


def test_live_dispatch_requires_dry_run_false_valid_lease_armed_and_estop_clear(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, runtime, clock, cfg, skill_hash = _setup_l3_app(tmp_path, monkeypatch, with_frozen_skill=True)
    assert skill_hash is not None

    arm_writes: list[dict[str, Any]] = []

    def spy_write_arm(
        *,
        joints_deg,
        gripper_pct=None,
        speed_cap_pct=30,
        torque_cap_pct=45,
        speed_steps_s=None,
        torque_limit_raw=None,
        port=None,
    ):
        arm_writes.append(
            {
                "joints_deg": dict(joints_deg),
                "gripper_pct": gripper_pct,
                "speed_cap_pct": speed_cap_pct,
                "torque_cap_pct": torque_cap_pct,
            }
        )
        return {
            "port": port or "/dev/ttyACM0",
            "commanded_joints": [
                {"id": sid, "name": jn, "commanded_deg": joints_deg.get(jn, 0.0)}
                for sid, jn, _ in BOB_STS3215_JOINTS
                if jn in joints_deg
            ],
            "speed_steps_s": speed_steps_s or 300,
            "speed_cap_pct": speed_cap_pct,
            "torque_limit_raw": torque_limit_raw or 450,
            "torque_cap_pct": torque_cap_pct,
            "readback_servos": _fake_servos_payload(voltage_v=12.0, temp_c=28.0)["servos"],
        }

    monkeypatch.setattr(runtime.servo_bus, "read_all_servos", lambda **kw: _fake_servos_payload(voltage_v=12.0, temp_c=28.0))
    monkeypatch.setattr(runtime.servo_bus, "write_arm_goal_positions", spy_write_arm)

    # 1. dry_run=False while disarmed (mode == "sim") -> DENIED (RUNTIME_NOT_ARMED), 0 hardware writes
    disarmed_start = client.post("/v1/autonomy/runner", json={"action": "start", "dry_run": False}).json()
    assert disarmed_start["ok"] is False
    assert disarmed_start["decision"] == "DENY"
    assert disarmed_start["code"] == "RUNTIME_NOT_ARMED"
    assert disarmed_start["executed_on_hardware"] is False
    assert len(arm_writes) == 0

    # 2. Run /v1/check (live against mocked servo_bus) + /v1/arm so Hard Receipt Latch is armed
    chk = client.post("/v1/check", json={"live": True})
    assert chk.status_code == 200 and chk.json()["passed"] is True
    assert client.post("/v1/arm").status_code == 200
    assert runtime.mode == "armed"

    # 3. dry_run=False + valid L3 lease + armed + estop clear -> start succeeds, step dispatches via move_bob
    live_start = client.post("/v1/autonomy/runner", json={"action": "start", "dry_run": False}).json()
    assert live_start["ok"] is True
    assert live_start["dry_run"] is False
    assert live_start["live_dispatch_eligible"] is True
    assert live_start["stage"] == "SCAN_WIGGLE"
    assert len(arm_writes) == 0

    clock.advance(2.0)
    live_step = client.post(
        "/v1/autonomy/runner",
        json={
            "action": "step",
            "pose": "ready",
            "confirm_hardware_estop": True,
            "skill_hash": skill_hash,
        },
    ).json()
    assert live_step["ok"] is True
    assert live_step["decision"] == "ALLOW"
    assert live_step["stage"] == "ALIGN_HOVER"
    assert live_step["executed_on_hardware"] is True
    assert len(arm_writes) == 1

    # 4. Live step missing confirm_hardware_estop -> move_bob DENY is NEVER overridden; fails closed to HOLD_WATCHDOG & L0
    clock.advance(2.0)
    denied_step = client.post(
        "/v1/autonomy/runner",
        json={
            "action": "step",
            "verified_visual": True,
            "pose": "inspect_mat",
            "confirm_hardware_estop": False,
            "skill_hash": skill_hash,
        },
    ).json()
    assert denied_step["ok"] is False
    assert denied_step["decision"] == "DENY"
    assert denied_step["code"] == "LIVE_DISPATCH_DENIED"
    assert denied_step["stage"] == "HOLD_WATCHDOG"
    assert denied_step["executed_on_hardware"] is False
    assert denied_step["trust_level"] == "L0_OBSERVE"
    assert len(arm_writes) == 1

    # 5. Invalid action & non-finite numeric parameter -> HTTP 422 DENY, audited
    bad_act = client.post("/v1/autonomy/runner", json={"action": "launch_missiles"})
    assert bad_act.status_code == 422
    assert bad_act.json()["decision"] == "DENY"

    bad_num = client.post("/v1/autonomy/runner", json={"action": "step", "force_n": "NaN"})
    assert bad_num.status_code == 422
    assert bad_num.json()["decision"] == "DENY"
    assert bad_num.json()["code"] == "NON_FINITE_PARAMETER"

    assert verify_audit_chain(tmp_path / cfg.audit_path).valid is True
    assert "\u2014" not in AUTONOMY_RUNNER_SAFETY_NOTICE


def test_standing_order_container_open_check_box_closed_stop_and_watching_idle_loop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, _runtime, clock, cfg, _ = _setup_l3_app(tmp_path, monkeypatch)
    calm = {"connected": True, "gripperPct": 89.0, "servos": [{"name": "shoulder_lift", "loadPct": 10.0}, {"name": "gripper", "loadPct": 3.0}]}
    held = {"connected": True, "gripperPct": 66.8, "servos": [{"name": "shoulder_lift", "loadPct": 14.0}, {"name": "gripper", "loadPct": 20.0}]}

    # Enter WATCHING_IDLE with continuous_loop=True
    r = client.post(
        "/v1/autonomy/runner",
        json={"action": "step", "event": "watch", "continuous_loop": True, "servo_telemetry": calm},
    ).json()
    assert r["ok"] is True
    assert r["stage"] == "WATCHING_IDLE"
    assert r["continuous_loop"] is True
    assert r["executed_on_hardware"] is False

    # Brick placed on white box -> CONTAINER_OPEN_CHECK
    clock.advance(2.0)
    r = client.post(
        "/v1/autonomy/runner",
        json={"action": "step", "event": "brick_detected", "target_present": True, "servo_telemetry": calm},
    ).json()
    assert r["ok"] is True
    assert r["stage"] == "CONTAINER_OPEN_CHECK"

    # Box is closed -> polite BOX_CLOSED_STOP with operator_alert & zero hardware dispatch
    clock.advance(2.0)
    r = client.post(
        "/v1/autonomy/runner",
        json={"action": "step", "container_state": "closed", "servo_telemetry": calm},
    ).json()
    assert r["ok"] is False
    assert r["decision"] == "HOLD"
    assert r["code"] == "BOX_CLOSED_STOP"
    assert r["stage"] == "BOX_CLOSED_STOP"
    assert r["executed_on_hardware"] is False
    assert r["operator_alert"] and "closed" in r["operator_alert"]
    assert r["recommended_action"] == "notify_box_closed_stop"

    # Box opened -> resumes SCAN_WIGGLE and completes cycle back to WATCHING_IDLE
    clock.advance(2.0)
    r = client.post(
        "/v1/autonomy/runner",
        json={"action": "step", "event": "container_open", "container_state": "open", "servo_telemetry": calm},
    ).json()
    assert r["ok"] is True
    assert r["stage"] == "SCAN_WIGGLE"

    for payload in (
        {"action": "step", "servo_telemetry": calm},
        {"action": "step", "verified_visual": True, "servo_telemetry": calm},
        {"action": "step", "servo_telemetry": calm},
        {"action": "step", "servo_telemetry": held},
        {"action": "step", "verified_visual": True, "servo_telemetry": held},
        {"action": "step", "verified_visual": True, "servo_telemetry": held},
        {"action": "step", "verified_visual": True, "servo_telemetry": calm},
    ):
        clock.advance(1.0)
        r = client.post("/v1/autonomy/runner", json=payload).json()
        assert r["ok"] is True
    assert r["stage"] == "RATCHET_MEMORY"

    clock.advance(1.0)
    r = client.post("/v1/autonomy/runner", json={"action": "step", "servo_telemetry": calm}).json()
    assert r["ok"] is True
    assert r["stage"] == "WATCHING_IDLE"
    assert r["recommended_action"] == "park_clear_and_watch"
    assert verify_audit_chain(tmp_path / cfg.audit_path).valid is True
