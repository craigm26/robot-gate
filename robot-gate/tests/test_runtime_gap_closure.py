"""Regression tests closing remaining core runtime security & determinism gaps.

Covers:
  1. server.py: Opt-in background `WatchdogHeartbeatPusher` daemon thread on `RobotGateRuntime`
     sending authenticated `Bearer` heartbeats while healthy and immediately stopping
     heartbeats + dispatching fail-safe `POST /stop` when `estop`/`hold` latches.
  2. server.py: `POST /v1/trust/promote` Hard-Latch & `ROBOT.md` / `envelope.json` drift
     enforcement (fail-closed HTTP 412 + SHA-256 audit record, with explicit audited
     `sim_only` bench rehearsal mode).
  3. ros2_adapter.py: `ROS2BoundaryGate(..., audit_async=True)` strictly sequential FIFO
     SHA-256 `prev_hash` hash-chain continuity across bursts + `flush_audit()` + clean `close()`.
  4. ros2_adapter.py: `require_fk_for_joint_trajectory=True` fail-closed `FK_REQUIRED` guard
     on angle-only `JointTrajectory` for unsupported embodiments (no FK model).
"""

from __future__ import annotations

import json
import threading
import time
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient

from robot_gate.audit import GENESIS_HASH, verify_audit_chain
from robot_gate.bounded_bridge import build_envelope_doc, sign_envelope_doc
from hitl_support import Cockpit, Phone, enroll
from robot_gate.gate import GateConfig, run_gate_check
from robot_gate.manifest import (
    generate_ed25519_keypair,
    load_manifest,
    render_preset_manifest,
    sign_manifest,
)
from robot_gate.ros2_adapter import ROS2BoundaryGate, resolve_default_fk
from robot_gate.server import (
    BOB_STS3215_JOINTS,
    RobotGateRuntime,
    WatchdogHeartbeatPusher,
    create_app,
)
from robot_gate.telemetry import HardwareSnapshot, StaticBaselineProvider, TelemetryProvider
from robot_gate.trust import TrustLadder, TrustLevel


class _MockLiveTelemetryProvider(TelemetryProvider):
    def __init__(self, snap: HardwareSnapshot) -> None:
        self._snap = snap

    def read_snapshot(self, embodiment: Any) -> HardwareSnapshot:
        return replace(self._snap, source="mock_live_bus")



# Live moves, arming and promotions need a signed RCAN AUTHORIZE; this throwaway approver is pinned
# in the test workspaces and the Cockpit helper drives the approval flows for it.
TEST_PHONE = Phone("test-approver-phone")

def _mock_healthy_servos(*, port=None, min_voltage_v=10.5, max_temp_c=65.0) -> dict[str, Any]:
    servos = [
        {
            "id": sid,
            "name": jname,
            "online": True,
            "status": "OK",
            "position_steps": zero_steps,
            "position_rad": 0.0,
            "voltage_v": 12.0,
            "temp_c": 28.0,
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
        "max_temp_c": 28.0,
        "gripper_position_pct": 50.0,
        "servos": servos,
        "error": None,
    }


def _make_workspace(
    root: Path,
    *,
    preset: str = "so-arm101",
    custom_embodiment_name: str | None = None,
    run_live_check: bool = False,
    run_sim_check: bool = False,
    trust_level: TrustLevel = TrustLevel.L0_OBSERVE,
    with_signed_envelope: bool = False,
) -> GateConfig:
    m_path = root / "ROBOT.md"
    raw_md = render_preset_manifest(preset)
    emb_name = preset.replace("-", "_")
    if custom_embodiment_name:
        doc = yaml.safe_load(raw_md)
        orig_emb = doc["embodiments"].pop(emb_name)
        doc["embodiments"][custom_embodiment_name] = orig_emb
        raw_md = yaml.safe_dump(doc, sort_keys=False)
        emb_name = custom_embodiment_name
    m_path.write_text(raw_md, encoding="utf-8")

    cfg = GateConfig(
        embodiment=emb_name,
        require_signed_manifest=True,
        signing_kid="gap-closure-1",
    )
    priv = root / cfg.private_key_path  # type: ignore[operator]
    pub = root / cfg.public_key_path  # type: ignore[operator]
    generate_ed25519_keypair(priv, pub)
    enroll(m_path, [TEST_PHONE])
    sign_manifest(m_path, priv, cfg.signing_kid)
    cfg.save(root / "gate.yaml")

    emb = load_manifest(m_path).get_embodiment(cfg.embodiment)
    snap = StaticBaselineProvider().read_snapshot(emb)
    snap.save(root / cfg.hardware_profile_path)

    if with_signed_envelope:
        env_doc = build_envelope_doc(
            machine_id=emb.name,
            workspace_min=emb.workspace.bmin,
            workspace_max=emb.workspace.bmax,
            exclusions=[(ex.name, ex.bmin, ex.bmax) for ex in emb.exclusions],
            max_tcp_velocity_mps=emb.max_tcp_velocity_mps,
            max_contact_force_n=emb.max_contact_force_n,
        )
        signed_env, _kid = sign_envelope_doc(env_doc, priv)
        (root / "envelope.json").write_text(json.dumps(signed_env, indent=2) + "\n", encoding="utf-8")

    if run_live_check:
        rec = run_gate_check(root, cfg, telemetry_provider=_MockLiveTelemetryProvider(snap), sim_only=False)
        assert rec.passed, f"live gate check failed: {rec.stages}"
    elif run_sim_check:
        rec = run_gate_check(root, cfg, sim_only=True)
        assert rec.sim_only_passed and not rec.passed

    if trust_level > TrustLevel.L0_OBSERVE:
        ladder = TrustLadder(root / ".robot-gate" / "trust_ladder.json")
        while ladder.get(emb.name).level < trust_level:
            for i in range(5):
                ladder.record_verified_run(emb.name, f"verified_run_{i}")
            ok, info = ladder.promote(emb.name, operator="safety_engineer")
            assert ok, info

    return cfg


# --------------------------------------------------------------------------- 1. WatchdogHeartbeatPusher
def test_watchdog_heartbeat_pusher_authenticated_and_failsafe_stop_on_estop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("BOB_CAMERA_DISABLED", "1")
    token = "wd-pusher-secret-token-987"
    lock = threading.Lock()
    wd_state: dict[str, Any] = {
        "state": "ARMED",
        "heartbeat_calls": 0,
        "unauthorized_heartbeats": 0,
        "heartbeat_auth_headers": [],
        "stop_calls": 0,
        "stop_reasons": [],
    }

    class _MockWatchdogHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(self, code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/health":
                with lock:
                    st = wd_state["state"]
                    stops = wd_state["stop_calls"]
                self._send(200, {"ok": True, "state": st, "heartbeat_age_ms": 10, "timeout_ms": 3000, "stop_count": stops})
            else:
                self._send(404, {"ok": False})

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length) if length > 0 else b"{}"
            auth = self.headers.get("Authorization")
            if self.path == "/heartbeat":
                with lock:
                    wd_state["heartbeat_auth_headers"].append(auth)
                    if auth != f"Bearer {token}":
                        wd_state["unauthorized_heartbeats"] += 1
                        unauth = True
                    else:
                        wd_state["heartbeat_calls"] += 1
                        unauth = False
                if unauth:
                    self._send(401, {"ok": False, "error": "UNAUTHORIZED"})
                else:
                    self._send(200, {"ok": True, "tripped": False})
            elif self.path == "/stop":
                try:
                    reason = json.loads(raw_body.decode("utf-8")).get("reason")
                except Exception:
                    reason = None
                with lock:
                    wd_state["stop_calls"] += 1
                    wd_state["stop_reasons"].append(reason)
                    wd_state["state"] = "TRIPPED"
                self._send(200, {"ok": True, "state": "TRIPPED"})
            else:
                self._send(404, {"ok": False})

    httpd = HTTPServer(("127.0.0.1", 0), _MockWatchdogHandler)
    port = httpd.server_address[1]
    srv_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    srv_thread.start()

    try:
        cfg = _make_workspace(tmp_path)

        # 1a. Pusher does NOT start when GRAFT_WATCHDOG_URL is unset, even if opted in
        monkeypatch.delenv("GRAFT_WATCHDOG_URL", raising=False)
        monkeypatch.delenv("GRAFT_WATCHDOG_TOKEN", raising=False)
        rt_unconf = RobotGateRuntime(tmp_path, cfg, enable_watchdog_pusher=True)
        assert rt_unconf.watchdog_pusher is None

        # 1b. Pusher does NOT start when enable_watchdog_pusher=False (default opt-in safety)
        monkeypatch.setenv("GRAFT_WATCHDOG_URL", f"http://127.0.0.1:{port}")
        monkeypatch.setenv("GRAFT_WATCHDOG_TOKEN", token)
        rt_disabled = RobotGateRuntime(tmp_path, cfg, enable_watchdog_pusher=False)
        assert rt_disabled.watchdog_pusher is None

        # 1c. Opted-in pusher sends authenticated Bearer heartbeats while healthy,
        #     then immediately stops heartbeating + sends POST /stop on latch_estop()!
        with RobotGateRuntime(
            tmp_path,
            cfg,
            enable_watchdog_pusher=True,
            watchdog_heartbeat_interval_s=0.05,
        ) as runtime:
            pusher = runtime.watchdog_pusher
            assert isinstance(pusher, WatchdogHeartbeatPusher)
            assert pusher.is_running is True

            # Wait up to 1.0s for at least 3 authenticated heartbeats
            deadline = time.monotonic() + 1.0
            while time.monotonic() < deadline:
                with lock:
                    if wd_state["heartbeat_calls"] >= 3:
                        break
                time.sleep(0.02)

            with lock:
                hb_before_estop = wd_state["heartbeat_calls"]
                assert hb_before_estop >= 3
                assert wd_state["unauthorized_heartbeats"] == 0
                assert all(h == f"Bearer {token}" for h in wd_state["heartbeat_auth_headers"])
                assert wd_state["stop_calls"] == 0

            # Latch E-stop -> must immediately dispatch fail-safe POST /stop AND halt heartbeats!
            runtime.latch_estop("runtime_gap_test_estop")
            with lock:
                assert wd_state["stop_calls"] == 1
                assert wd_state["state"] == "TRIPPED"
                assert wd_state["stop_reasons"][-1] == "runtime_gap_test_estop"
                hb_at_estop = wd_state["heartbeat_calls"]

            # Sleep across multiple heartbeat intervals -> ZERO new heartbeats allowed while latched!
            time.sleep(0.25)
            with lock:
                assert wd_state["heartbeat_calls"] == hb_at_estop
                assert wd_state["stop_calls"] == 1

            # Clear E-stop -> heartbeating resumes cleanly!
            ok_clr, _ = runtime.clear_estop(
                "commission",
                operator="craig",
                physical_estop_verified=True,
            )
            assert ok_clr is True
            deadline = time.monotonic() + 1.0
            while time.monotonic() < deadline:
                with lock:
                    if wd_state["heartbeat_calls"] >= hb_at_estop + 2:
                        break
                time.sleep(0.02)
            with lock:
                assert wd_state["heartbeat_calls"] >= hb_at_estop + 2

        # Exiting context manager cleanly stops the daemon thread
        assert pusher.is_running is False
        with lock:
            hb_after_stop = wd_state["heartbeat_calls"]
        time.sleep(0.15)
        with lock:
            assert wd_state["heartbeat_calls"] == hb_after_stop
    finally:
        httpd.shutdown()
        httpd.server_close()


# --------------------------------------------------------------------------- 2. trust_promote Hard-Latch Guard
def test_trust_promote_refuses_tampered_robot_md_and_envelope_and_logs_audit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("BOB_CAMERA_DISABLED", "1")
    monkeypatch.delenv("GRAFT_API_TOKEN", raising=False)
    monkeypatch.delenv("GRAFT_CLEAR_TOKEN", raising=False)

    # 2a. Valid live receipt -> tamper ROBOT.md -> POST /v1/trust/promote MUST refuse (412) + audit!
    ws_live = tmp_path / "ws_live"
    ws_live.mkdir()
    cfg = _make_workspace(ws_live, run_live_check=True, with_signed_envelope=True)
    app = create_app(ws_live, cfg)
    monkeypatch.setattr(app.state.runtime.servo_bus, "read_all_servos", _mock_healthy_servos)
    client = TestClient(app)
    ck = Cockpit(client, TEST_PHONE)

    assert client.post("/v1/trust/record-run", json={"skill_name": "l0_clean"}).status_code == 200

    # Tamper ROBOT.md on disk after signing & live check
    m_path = ws_live / "ROBOT.md"
    orig_md = m_path.read_text(encoding="utf-8")
    m_path.write_text(orig_md + "\n# unauthorized runtime drift\n", encoding="utf-8")

    r_tampered = ck.promote(**{"operator": "craig", "hardware_estop_verified": True, "check_servo_health": False})
    assert r_tampered.status_code == 412
    assert "HARD_RECEIPT_LATCH_INVALID" in r_tampered.json()["detail"]
    assert app.state.runtime.trust_ladder.get("so_arm101").level == TrustLevel.L0_OBSERVE

    # Restore ROBOT.md, tamper signed envelope.json -> MUST also refuse (412)!
    m_path.write_text(orig_md, encoding="utf-8")
    env_path = ws_live / "envelope.json"
    orig_env = env_path.read_text(encoding="utf-8")
    tampered_env = json.loads(orig_env)
    tampered_env["machine_id"] = "tampered_robot"
    env_path.write_text(json.dumps(tampered_env, indent=2) + "\n", encoding="utf-8")

    r_env_tampered = ck.promote(**{"operator": "craig", "hardware_estop_verified": True, "check_servo_health": False})
    assert r_env_tampered.status_code == 412
    assert "HARD_RECEIPT_LATCH_INVALID" in r_env_tampered.json()["detail"]

    # Restore envelope.json, latch estop -> MUST refuse (412)!
    env_path.write_text(orig_env, encoding="utf-8")
    assert client.post("/v1/estop", json={"reason": "estop_blocks_promote"}).status_code == 200
    r_estop = ck.promote(**{"operator": "craig", "hardware_estop_verified": True, "check_servo_health": False})
    assert r_estop.status_code == 412
    assert "SOFTWARE_HOLD_LATCHED" in r_estop.json()["detail"]

    # Clear estop -> with clean ROBOT.md, envelope.json, and valid live receipt -> promotion succeeds (200)!
    assert (
        client.post(
            "/v1/estop/clear",
            json={"tier": "commission", "operator": "craig", "physical_estop_verified": True},
            headers={"X-Graft-Clear-Token": app.state.clear_token},
        ).status_code
        == 200
    )
    r_ok = ck.promote(**{"operator": "craig", "hardware_estop_verified": True, "check_servo_health": False})
    assert r_ok.status_code == 200
    assert r_ok.json()["to"] == "L1_ATOMIC_ASSIST"
    assert r_ok.json()["latch_status"] == "latch_verified"

    # Verify audit records exist for every DENY and ALLOW and chain is 100% intact
    audit_path = ws_live / cfg.audit_path
    ver = verify_audit_chain(audit_path)
    assert ver.valid is True, ver.error
    records = [json.loads(ln) for ln in audit_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    promote_denies = [r for r in records if r["event"] == "trust.promote" and r["decision"] == "DENY"]
    promote_allows = [r for r in records if r["event"] == "trust.promote" and r["decision"] == "ALLOW"]
    assert len(promote_denies) >= 3
    assert len(promote_allows) == 1

    # 2b. Sim-only receipt (Stage 2 NOT_MEASURED): default refuses (412), explicit sim_only=True succeeds & audits!
    ws_sim = tmp_path / "ws_sim"
    ws_sim.mkdir()
    cfg_sim = _make_workspace(ws_sim, run_sim_check=True)
    app_sim = create_app(ws_sim, cfg_sim)
    client_sim = TestClient(app_sim)
    ck_sim = Cockpit(client_sim, TEST_PHONE)
    assert client_sim.post("/v1/trust/record-run", json={"skill_name": "sim_rehearsal"}).status_code == 200

    r_sim_blocked = client_sim.post(
        "/v1/trust/promote",
        json={"operator": "craig", "hardware_estop_verified": True, "check_servo_health": False},
    )
    assert r_sim_blocked.status_code == 412
    assert "NOT_MEASURED" in r_sim_blocked.json()["detail"]

    r_sim_ok = client_sim.post(
        "/v1/trust/promote",
        json={
            "operator": "craig",
            "hardware_estop_verified": True,
            "check_servo_health": False,
            "sim_only": True,
        },
    )
    assert r_sim_ok.status_code == 200
    assert r_sim_ok.json()["sim_only"] is True
    assert r_sim_ok.json()["bench_rehearsal_mode"] is True
    assert r_sim_ok.json()["latch_status"] == "latch_sim_only_verified"
    sim_ver = verify_audit_chain(ws_sim / cfg_sim.audit_path)
    assert sim_ver.valid is True, sim_ver.error


# --------------------------------------------------------------------------- 3. audit_async=True Hash-Chain Continuity
def test_ros2_audit_async_burst_preserves_unbroken_sha256_hash_chain(tmp_path: Path) -> None:
    cfg = _make_workspace(
        tmp_path,
        preset="fairino-fr5",
        run_live_check=True,
        trust_level=TrustLevel.L3_AUTONOMOUS_FROZEN,
    )
    audit_path = tmp_path / cfg.audit_path

    with ROS2BoundaryGate(tmp_path, latch_cache_ttl_s=1.0, audit_async=True) as gate:
        # Burst of 20 poses (mix of safe ALLOW and keep-out/OOB DENY)
        for i in range(20):
            if i % 5 == 0:
                # Inside cnc_spindle_head keep-out -> DENY
                v = gate.evaluate_pose_stamped({"position": [0.55, 0.0, 0.70]})
                assert v.decision == "DENY"
            else:
                # Safe interior pose -> ALLOW
                v = gate.evaluate_pose_stamped({"position": [0.05 + i * 0.005, 0.0, 0.35]})
                assert v.decision == "ALLOW", v.reason

        # Interleave synchronous estop latch & clear mid-stream to confirm zero chain breakage
        gate.trigger_estop("async_burst_interleave")
        assert gate.evaluate_pose_stamped({"position": [0.10, 0.0, 0.35]}).decision == "DENY"
        ok_clr, _ = gate.clear_estop(tier="commission")
        assert ok_clr is True
        assert gate.evaluate_pose_stamped({"position": [0.10, 0.0, 0.35]}).decision == "ALLOW"

        gate.flush_audit()

    # Cryptographic chain verification MUST return valid=True with 0 broken links!
    res = verify_audit_chain(audit_path)
    assert res.valid is True, res.error
    assert res.error is None
    assert res.record_count >= 24

    # Independently assert every single consecutive prev_hash link across the entire ledger
    lines = [json.loads(ln) for ln in audit_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    expected_prev = GENESIS_HASH
    broken_links = 0
    for rec in lines:
        if rec.get("prev_hash") != expected_prev:
            broken_links += 1
        expected_prev = rec.get("hash")
    assert broken_links == 0
    assert len(lines) == res.record_count


# --------------------------------------------------------------------------- 4. require_fk_for_joint_trajectory=True
def test_ros2_require_fk_for_joint_trajectory_fails_closed_on_unknown_embodiment(tmp_path: Path) -> None:
    custom_name = "custom_7dof_arm"
    assert resolve_default_fk(custom_name) is None

    cfg = _make_workspace(
        tmp_path,
        preset="fairino-fr5",
        custom_embodiment_name=custom_name,
        run_live_check=True,
        trust_level=TrustLevel.L3_AUTONOMOUS_FROZEN,
    )
    gate = ROS2BoundaryGate(
        tmp_path,
        embodiment=custom_name,
        require_fk_for_joint_trajectory=True,
    )

    # Angle-only JointTrajectory with ZERO Cartesian points on unknown embodiment -> MUST DENY with FK_REQUIRED!
    angle_only_traj = {
        "header": {"frame_id": "base_link"},
        "joint_names": ["j1", "j2", "j3", "j4", "j5", "j6", "j7"],
        "points": [
            {"positions": [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0], "time_from_start_s": 0.0},
            {"positions": [0.2, -0.1, 0.1, 0.0, 0.1, 0.0, 0.0], "time_from_start_s": 1.0},
        ],
    }
    verdict = gate.evaluate_joint_trajectory(angle_only_traj)
    assert verdict.decision == "DENY"
    assert verdict.allowed is False
    assert verdict.republish_allowed is False
    assert verdict.reason_code == "FK_REQUIRED"
    assert verdict.sanitized_command is None
    assert custom_name in verdict.reason

    # Partial tcp_xyz_m (missing on point[1]) ALSO fails closed with FK_REQUIRED!
    partial_traj = {
        "header": {"frame_id": "base_link"},
        "joint_names": ["j1", "j2"],
        "points": [
            {"positions": [0.0, 0.0], "time_from_start_s": 0.0, "tcp_xyz_m": [0.10, 0.0, 0.35]},
            {"positions": [0.1, 0.1], "time_from_start_s": 1.0},
        ],
    }
    v_partial = gate.evaluate_joint_trajectory(partial_traj)
    assert v_partial.decision == "DENY"
    assert v_partial.reason_code == "FK_REQUIRED"

    # Supplying an explicit fk_fn resolves TCP poses and ALLOWs safe interior trajectory cleanly!
    v_with_fk = gate.evaluate_joint_trajectory(
        angle_only_traj,
        fk_fn=lambda q: (0.10 + 0.05 * q[0], 0.0, 0.35),
    )
    assert v_with_fk.decision == "ALLOW", v_with_fk.reason
    assert v_with_fk.republish_allowed is True
    assert v_with_fk.sanitized_command is not None
    assert v_with_fk.sanitized_command["cartesian_checked"] is True
    assert v_with_fk.sanitized_command["fk_source"] == "explicit_fk"

    # Audit ledger remains 100% valid
    ver = verify_audit_chain(tmp_path / cfg.audit_path)
    assert ver.valid is True, ver.error
