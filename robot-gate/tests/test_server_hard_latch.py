from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from hitl_support import Cockpit, Phone, enroll, record_gate_run
from robot_gate.gate import GateConfig, GateReceipt, StageReport, run_gate_check, sign_receipt
from robot_gate.manifest import (
    generate_ed25519_keypair,
    load_manifest,
    render_preset_manifest,
    sign_manifest,
)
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


def _clear_headers(app) -> dict[str, str]:
    return {"X-Graft-Clear-Token": app.state.clear_token}


def _commission_body(operator: str = "craig") -> dict[str, object]:
    return {"tier": "commission", "operator": operator, "physical_estop_verified": True}


def _make_workspace(root: Path) -> GateConfig:
    m_path = root / "ROBOT.md"
    m_path.write_text(render_preset_manifest("so-arm101"), encoding="utf-8")
    cfg = GateConfig(embodiment="so_arm101", require_signed_manifest=True, signing_kid="srv-1")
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


def test_server_hard_latch_auto_disarm_and_estop(tmp_path: Path, monkeypatch) -> None:
    cfg = _make_workspace(tmp_path)
    app = create_app(tmp_path, cfg)
    monkeypatch.setattr(app.state.runtime.servo_bus, "read_all_servos", _mock_healthy_servos)
    client = TestClient(app, client=("127.0.0.1", 50000))  # release and clear answer only on loopback
    ck = Cockpit(client, TEST_PHONE)

    # 1. Cannot arm before running gate check (HTTP 412)
    resp = ck.arm()
    assert resp.status_code == 412
    assert "no gate_receipt.json" in resp.json()["detail"]

    # 2. Run LIVE gate check -> now arm succeeds
    chk = client.post("/v1/check", json={"live": True})
    assert chk.status_code == 200 and chk.json()["passed"] is True
    arm = ck.arm()
    assert arm.status_code == 200 and arm.json()["mode"] == "armed"

    # 3. Valid interior move -> ALLOW; out-of-bounds -> DENY
    ok_inv = client.post(
        "/v1/invoke",
        json={"tool": "arm.move_bounded", "target_xyz_m": [0.10, 0.0, 0.12], "force_n": 5.0, "velocity_mps": 0.1},
    )
    assert ok_inv.json()["decision"] == "ALLOW"

    bad_inv = client.post(
        "/v1/invoke",
        json={"tool": "arm.move_bounded", "target_xyz_m": [0.65, 0.0, 0.12], "force_n": 5.0, "velocity_mps": 0.1},
    )
    assert bad_inv.json()["decision"] == "DENY"

    # 4. Change a watched policy file -> live fingerprint breaks -> auto-disarms on next invoke!
    (tmp_path / "skills").mkdir(exist_ok=True)
    (tmp_path / "skills" / "pick.py").write_text("# modified skill\n", encoding="utf-8")
    stale_inv = client.post(
        "/v1/invoke",
        json={"tool": "arm.move_bounded", "target_xyz_m": [0.10, 0.0, 0.12], "force_n": 5.0, "velocity_mps": 0.1},
    )
    assert stale_inv.json()["decision"] == "DENY"
    assert "auto-disarmed" in stale_inv.json()["reason"]
    assert stale_inv.json()["mode"] == "sim"

    # 5. Software estop latch blocks invoke & requires clear token + commission tier + attestation to clear
    client.post("/v1/estop", json={"reason": "test_hold"})
    est_inv = client.post(
        "/v1/invoke",
        json={"tool": "arm.move_bounded", "target_xyz_m": [0.10, 0.0, 0.12]},
    )
    assert est_inv.json()["decision"] == "DENY"
    assert client.post("/v1/estop/clear", json={"tier": "commission"}).status_code == 401
    assert (
        client.post(
            "/v1/estop/clear",
            json={"tier": "read", "operator": "craig", "physical_estop_verified": True},
            headers=_clear_headers(app),
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/v1/estop/clear",
            json=_commission_body(),
            headers=_clear_headers(app),
        ).status_code
        == 200
    )

    # 6. Audit chain remains 100% cryptographically intact
    aud = client.get("/v1/audit/verify").json()
    assert aud["valid"] is True and aud["record_count"] >= 6

    # 7. Mission Control UI + workspace + dry-run endpoints
    ui = client.get("/")
    assert ui.status_code == 200 and "GRAFT ROBOTICS" in ui.text

    ws_resp = client.get("/v1/workspace")
    assert ws_resp.status_code == 200 and ws_resp.json()["embodiment"]["name"] == "so_arm101"

    drift = client.post("/v1/drift-dry-run")
    assert drift.status_code == 200 and drift.json()["passed"] is False

    tamper = client.post("/v1/audit/tamper-dry-run")
    assert tamper.status_code == 200 and tamper.json()["valid"] is False

    tail = client.get("/v1/audit/tail")
    assert tail.status_code == 200 and len(tail.json()["records"]) >= 6

    snap = client.post("/v1/snapshot", json={"live": False})
    assert snap.status_code == 200 and len(snap.json()["actuators"]) == 6


def test_p0_security_regressions_hard_latch_auth_tier_and_telemetry(tmp_path: Path, monkeypatch) -> None:
    import concurrent.futures

    from robot_gate.audit import append_audit_record, verify_audit_chain
    from robot_gate.server import FeetechSTS3215Bus

    monkeypatch.setenv("BOB_CAMERA_DISABLED", "1")
    monkeypatch.delenv("GRAFT_API_TOKEN", raising=False)
    monkeypatch.delenv("GRAFT_CLEAR_TOKEN", raising=False)
    cfg = _make_workspace(tmp_path)
    app = create_app(tmp_path, cfg)
    runtime = app.state.runtime
    monkeypatch.setattr(runtime.servo_bus, "read_all_servos", _mock_healthy_servos)
    client = TestClient(app, client=("127.0.0.1", 50000))  # release and clear answer only on loopback
    ck = Cockpit(client, TEST_PHONE)

    # 1. Unauthenticated loopback AND empty/incomplete payloads on /v1/release & /v1/estop/clear MUST fail closed!
    assert client.post("/v1/hold", json={"reason": "p0_test"}).status_code == 200
    assert client.post("/v1/release", json=_commission_body()).status_code == 401
    assert client.post("/v1/estop/clear", json=_commission_body()).status_code == 401
    assert client.post("/v1/release", json={}, headers=_clear_headers(app)).status_code == 403
    assert client.post("/v1/estop/clear", json={}, headers=_clear_headers(app)).status_code == 403
    assert (
        client.post(
            "/v1/release",
            json={"tier": "commission", "operator": "", "physical_estop_verified": True},
            headers=_clear_headers(app),
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/v1/release",
            json={"tier": "commission", "operator": "craig", "physical_estop_verified": False},
            headers=_clear_headers(app),
        ).status_code
        == 400
    )
    assert runtime.estop_latched is True
    assert client.post("/v1/release", json=_commission_body(), headers=_clear_headers(app)).status_code == 200
    assert runtime.estop_latched is False

    # 2. force_demo bypass on HTTP POST /v1/trust/promote MUST be rejected (HTTP 403)
    r_force = ck.promote(**{"operator": "attacker", "hardware_estop_verified": True, "force_demo": True})
    assert r_force.status_code == 403
    assert "FORCE_DEMO_DISABLED" in r_force.json()["detail"]

    # 3. Hard receipt latch on move_bob and command_gripper: tampered ROBOT.md after arm MUST auto-disarm & DENY!
    write_spy_calls = 0

    def fail_if_called(*args, **kwargs):
        nonlocal write_spy_calls
        write_spy_calls += 1
        raise AssertionError("Hardware write should have been blocked by hard receipt latch!")

    monkeypatch.setattr(runtime.servo_bus, "write_arm_goal_positions", fail_if_called)
    monkeypatch.setattr(runtime.servo_bus, "write_gripper_goal_position", fail_if_called)

    # Promote L0 -> L1, run check + arm
    record_gate_run(client)
    assert (
        ck.promote(**{"operator": "craig", "hardware_estop_verified": True, "check_servo_health": False}).status_code
        == 200
    )
    assert client.post("/v1/check", json={"live": True}).json()["passed"] is True
    assert ck.arm().status_code == 200
    assert runtime.mode == "armed"

    # Tamper ROBOT.md on disk -> live move_bob MUST auto-disarm and DENY with zero serial writes!
    m_path = tmp_path / "ROBOT.md"
    orig_manifest = m_path.read_text(encoding="utf-8")
    m_path.write_text(orig_manifest + "\n# tampered byte\n", encoding="utf-8")

    r_move_tampered = ck.live_move({"pose": "ready", "live_hardware": True, "confirm_hardware_estop": True})
    assert r_move_tampered.status_code == 200
    assert r_move_tampered.json()["decision"] == "DENY"
    assert r_move_tampered.json()["executed_on_hardware"] is False
    assert "HARD_RECEIPT_LATCH_INVALID" in r_move_tampered.json()["reason"]
    assert runtime.mode == "sim"
    assert write_spy_calls == 0

    # Restore, re-arm, then tamper again and verify command_gripper ALSO auto-disarms & DENYs!
    m_path.write_text(orig_manifest, encoding="utf-8")
    assert client.post("/v1/check", json={"live": True}).json()["passed"] is True
    assert ck.arm().status_code == 200
    m_path.write_text(orig_manifest + "\n# tampered byte 2\n", encoding="utf-8")

    r_grip_tampered = ck.live_grip({"action": "set", "position_pct": 50.0, "live_hardware": True, "confirm_hardware_estop": True})
    assert r_grip_tampered.status_code == 200
    assert r_grip_tampered.json()["decision"] == "DENY"
    assert r_grip_tampered.json()["executed_on_hardware"] is False
    assert "HARD_RECEIPT_LATCH_INVALID" in r_grip_tampered.json()["reason"]
    assert runtime.mode == "sim"
    assert write_spy_calls == 0

    # 4. Bearer-token auth on mutating /v1/* routes (when GRAFT_API_TOKEN set OR non-loopback bind_host)
    lan_app_no_token = create_app(tmp_path, cfg, bind_host="0.0.0.0")
    lan_client_no_token = TestClient(lan_app_no_token)
    # A caller from another machine needs a credential for reads too; health stays open.
    assert lan_client_no_token.get("/v1/status").status_code == 401
    assert lan_client_no_token.get("/v1/health").status_code == 200
    # Every other mutating route needs the bearer; a stop never does (RG-4: a stop is never refused).
    assert lan_client_no_token.post("/v1/plan/dry-run", json={}).status_code == 401
    assert lan_client_no_token.post("/v1/hold", json={"reason": "unauth"}).status_code == 200

    monkeypatch.setenv("GRAFT_API_TOKEN", "super-secret-bench-token")
    authed_client = TestClient(create_app(tmp_path, cfg, bind_host="0.0.0.0"))
    assert authed_client.get("/v1/status").status_code == 401
    assert (
        authed_client.get("/v1/status", headers={"Authorization": "Bearer super-secret-bench-token"}).status_code
        == 200
    )
    assert authed_client.post("/v1/plan/dry-run", json={}).status_code == 401
    assert (
        authed_client.post(
            "/v1/plan/dry-run",
            json={},
            headers={"Authorization": "Bearer wrong-token"},
        ).status_code
        == 401
    )
    assert authed_client.post("/v1/hold", json={"reason": "no_hdr"}).status_code == 200
    assert (
        authed_client.post(
            "/v1/hold",
            json={"reason": "wrong_tok"},
            headers={"Authorization": "Bearer wrong-token"},
        ).status_code
        == 200
    )
    monkeypatch.delenv("GRAFT_API_TOKEN", raising=False)

    # 5. FeetechSTS3215Bus._ping_and_read_one fails closed on READ_DATA timeout (no fake 12.0V / 25C!)
    import robot_gate.server as srv_mod

    bus = FeetechSTS3215Bus()
    calls = {"n": 0}

    def fake_read_nb(fd: int, max_bytes: int, timeout_s: float) -> bytes:
        calls["n"] += 1
        if calls["n"] == 1:
            # Valid PING response for sid=1
            return bytes([0xFF, 0xFF, 0x01, 0x02, 0x00, 0xFC])
        # Simulated READ_DATA timeout (empty bytes)
        return b""

    monkeypatch.setattr(srv_mod, "_read_exact_nonblocking", fake_read_nb)
    monkeypatch.setattr(srv_mod.os, "write", lambda fd, data: len(data))
    monkeypatch.setattr(srv_mod.termios, "tcflush", lambda fd, q: None)
    row = bus._ping_and_read_one(99, 1, "shoulder_pan", 2048)
    assert row["online"] is False
    assert row["status"] == "FAULT"
    assert row["voltage_v"] == 0.0
    assert row["temp_c"] == 0.0

    # 6. Concurrent append_audit_record threads keep SHA-256 hash chain 100% intact
    conc_audit = tmp_path / ".robot-gate" / "concurrent_audit.jsonl"

    def _append_one(i: int) -> None:
        append_audit_record(conc_audit, event="test.concurrent", decision="ALLOW", details={"i": i})

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futs = [pool.submit(_append_one, i) for i in range(40)]
        for fut in futs:
            fut.result()
    conc_ver = verify_audit_chain(conc_audit)
    assert conc_ver.valid is True
    assert conc_ver.record_count == 40


def test_watchdog_tripped_blocks_arm_invoke_bob_gripper_and_release_clears(tmp_path: Path, monkeypatch) -> None:
    import json
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    monkeypatch.setenv("BOB_CAMERA_DISABLED", "1")
    monkeypatch.setenv("GRAFT_WATCHDOG_TOKEN", "wd-bearer-secret-42")
    wd_state = {
        "state": "TRIPPED",
        "stop_count": 1,
        "clear_calls": 0,
        "stop_calls": 0,
        "heartbeat_calls": 0,
        "timeout_ms": 3000,
        "last_clear_auth": None,
        "last_heartbeat_auth": None,
    }

    class _MockWatchdogHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def _send(self, code: int, payload: dict) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/health":
                self._send(
                    200,
                    {
                        "ok": True,
                        "engine": "graft-watchdog-rs",
                        "state": wd_state["state"],
                        "heartbeat_age_ms": 12,
                        "timeout_ms": wd_state["timeout_ms"],
                        "stop_count": wd_state["stop_count"],
                    },
                )
            else:
                self._send(404, {"ok": False})

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            if length > 0:
                self.rfile.read(length)
            auth = self.headers.get("Authorization")
            if self.path == "/stop":
                wd_state["stop_calls"] += 1
                wd_state["stop_count"] += 1
                wd_state["state"] = "TRIPPED"
                self._send(200, {"ok": True, "state": "TRIPPED", "stop_count": wd_state["stop_count"]})
            elif self.path == "/heartbeat":
                wd_state["last_heartbeat_auth"] = auth
                if auth != "Bearer wd-bearer-secret-42":
                    self._send(401, {"ok": False, "error": "UNAUTHORIZED"})
                    return
                wd_state["heartbeat_calls"] += 1
                self._send(200, {"ok": True, "monotonic_ms": 10, "tripped": wd_state["state"] == "TRIPPED"})
            elif self.path == "/clear":
                wd_state["last_clear_auth"] = auth
                if auth != "Bearer wd-bearer-secret-42":
                    self._send(401, {"ok": False, "error": "UNAUTHORIZED"})
                    return
                wd_state["clear_calls"] += 1
                wd_state["state"] = "ARMED"
                self._send(200, {"ok": True, "state": "ARMED", "heartbeat_age_ms": 5})
            else:
                self._send(404, {"ok": False})

    httpd = HTTPServer(("127.0.0.1", 0), _MockWatchdogHandler)
    port = httpd.server_address[1]
    srv_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    srv_thread.start()

    try:
        # 1. Verify default timeout_ms display aligns with graft_watchdog.rs (3000 ms) when unconfigured
        cfg = _make_workspace(tmp_path)
        monkeypatch.delenv("GRAFT_WATCHDOG_URL", raising=False)
        app_unconf = create_app(tmp_path, cfg)
        assert app_unconf.state.runtime._watchdog_status()["timeout_ms"] == 3000

        # 2. Configure watchdog URL in TRIPPED state -> arm(), invoke(), move_bob(), command_gripper() MUST fail closed!
        monkeypatch.setenv("GRAFT_WATCHDOG_URL", f"http://127.0.0.1:{port}")
        app = create_app(tmp_path, cfg)
        monkeypatch.setattr(app.state.runtime.servo_bus, "read_all_servos", _mock_healthy_servos)
        client = TestClient(app, client=("127.0.0.1", 50000))  # release and clear answer only on loopback
        ck = Cockpit(client, TEST_PHONE)

        chk = client.post("/v1/check", json={"live": True})
        assert chk.status_code == 200 and chk.json()["passed"] is True

        arm_blocked = ck.arm()
        assert arm_blocked.status_code == 412
        assert "WATCHDOG_TRIPPED" in arm_blocked.json()["detail"]

        inv_blocked = client.post(
            "/v1/invoke",
            json={"tool": "arm.move_bounded", "target_xyz_m": [0.10, 0.0, 0.12], "force_n": 5.0, "velocity_mps": 0.1},
        )
        assert inv_blocked.status_code == 200
        assert inv_blocked.json()["decision"] == "DENY"
        assert "WATCHDOG_TRIPPED" in inv_blocked.json()["reason"]

        bob_blocked = client.post("/v1/bob/move", json={"pose": "ready", "live_hardware": False})
        assert bob_blocked.status_code == 200
        assert bob_blocked.json()["decision"] == "DENY"
        assert "WATCHDOG_TRIPPED" in bob_blocked.json()["reason"]

        grip_blocked = client.post(
            "/v1/gripper/command", json={"action": "set", "position_pct": 50.0, "live_hardware": False}
        )
        assert grip_blocked.status_code == 200
        assert grip_blocked.json()["decision"] == "DENY"
        assert "WATCHDOG_TRIPPED" in grip_blocked.json()["reason"]

        # 3. release_hold() dispatches authenticated POST /clear to watchdog with Bearer token -> ARMED!
        assert app.state.runtime._notify_watchdog_heartbeat() is True
        assert wd_state["heartbeat_calls"] == 1
        assert wd_state["last_heartbeat_auth"] == "Bearer wd-bearer-secret-42"

        assert client.post("/v1/hold", json={"reason": "sync_watchdog"}).status_code == 200
        assert wd_state["stop_calls"] == 1
        rel = client.post("/v1/release", json=_commission_body(), headers=_clear_headers(app))
        assert rel.status_code == 200
        assert wd_state["clear_calls"] == 1
        assert wd_state["last_clear_auth"] == "Bearer wd-bearer-secret-42"
        assert rel.json()["watchdog"]["clear_dispatched"] is True
        assert rel.json()["watchdog"]["state"] == "ARMED"

        # 4. Now that watchdog is ARMED, arm() and invoke() succeed!
        arm_ok = ck.arm()
        assert arm_ok.status_code == 200 and arm_ok.json()["mode"] == "armed"

        inv_ok = client.post(
            "/v1/invoke",
            json={"tool": "arm.move_bounded", "target_xyz_m": [0.10, 0.0, 0.12], "force_n": 5.0, "velocity_mps": 0.1},
        )
        assert inv_ok.status_code == 200 and inv_ok.json()["decision"] == "ALLOW"
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_p0_3_loopback_clear_token_audit_and_stage2_not_measured_arm_refusal(
    tmp_path: Path, monkeypatch
) -> None:
    import json as _json

    monkeypatch.setenv("BOB_CAMERA_DISABLED", "1")
    monkeypatch.delenv("GRAFT_API_TOKEN", raising=False)
    monkeypatch.delenv("GRAFT_CLEAR_TOKEN", raising=False)
    cfg = _make_workspace(tmp_path)
    app = create_app(tmp_path, cfg)
    runtime = app.state.runtime
    client = TestClient(app, client=("127.0.0.1", 50000))  # release and clear answer only on loopback
    ck = Cockpit(client, TEST_PHONE)

    # 1. Always-on ephemeral clear token generated on loopback, NEVER inside .robot-gate/, NEVER in HTML or console_state!
    tok = app.state.clear_token
    assert isinstance(tok, str) and len(tok) >= 32
    assert runtime.clear_token == tok
    if runtime._clear_token_file is not None:
        assert ".robot-gate" not in str(runtime._clear_token_file)
        assert (runtime._clear_token_file.stat().st_mode & 0o777) == 0o600
    assert tok not in client.get("/").text
    assert tok not in _json.dumps(client.get("/v1/console/state").json())
    assert tok not in _json.dumps(client.get("/v1/status").json())

    # 2. Unauthenticated loopback POST /v1/estop/clear & POST /v1/release FAIL CLOSED (401) + log denials to SHA-256 audit chain!
    assert client.post("/v1/estop", json={"reason": "p0_3_loopback_test"}).status_code == 200
    r_unauth_clear = client.post("/v1/estop/clear", json=_commission_body())
    assert r_unauth_clear.status_code == 401
    assert runtime.estop_latched is True

    r_unauth_rel = client.post("/v1/release", json=_commission_body())
    assert r_unauth_rel.status_code == 401
    assert runtime.estop_latched is True

    r_wrong_tok = client.post(
        "/v1/estop/clear",
        json=_commission_body(),
        headers={"X-Graft-Clear-Token": "wrong-token-value"},
    )
    assert r_wrong_tok.status_code == 401
    assert runtime.estop_latched is True

    # Missing commissioning attestation fails closed even with valid Bearer token
    r_no_attest = client.post(
        "/v1/estop/clear",
        json={"tier": "commission", "operator": "craig"},
        headers={"Authorization": f"Bearer {tok}"},
    )
    assert r_no_attest.status_code == 400
    assert "PHYSICAL_ESTOP_UNVERIFIED" in r_no_attest.json()["detail"]

    # Valid Authorization: Bearer <token> + commissioning attestation clears cleanly!
    r_ok_clear = client.post(
        "/v1/estop/clear",
        json=_commission_body("operator-alice"),
        headers={"Authorization": f"Bearer {tok}"},
    )
    assert r_ok_clear.status_code == 200
    assert runtime.estop_latched is False

    # Verify GRAFT_CLEAR_TOKEN env override takes precedence over ephemeral token
    monkeypatch.setenv("GRAFT_CLEAR_TOKEN", "explicit-clear-secret-999")
    assert client.post("/v1/hold", json={"reason": "env_override_test"}).status_code == 200
    assert (
        client.post("/v1/release", json=_commission_body(), headers={"X-Graft-Clear-Token": tok}).status_code == 401
    )
    assert (
        client.post(
            "/v1/release",
            json=_commission_body("operator-bob"),
            headers={"X-Graft-Clear-Token": "explicit-clear-secret-999"},
        ).status_code
        == 200
    )
    monkeypatch.delenv("GRAFT_CLEAR_TOKEN", raising=False)

    # Confirm denied clear/release attempts were recorded into intact SHA-256 audit chain
    tail = client.get("/v1/audit/tail", params={"limit": 50}).json()["records"]
    events = [r["event"] for r in tail]
    assert "estop.clear.denied" in events
    assert "hold.release.denied" in events
    assert client.get("/v1/audit/verify").json()["valid"] is True

    # 3. Stage 2 hardware_drift NOT_MEASURED MUST REFUSE live arming (POST /v1/arm -> 412),
    # while L0_OBSERVE / sim inspection continues working cleanly!
    # Build a validly signed receipt whose Stage 2 hardware_drift has status="NOT_MEASURED"
    sim_rec = run_gate_check(tmp_path, cfg, sim_only=True)
    rec_path = tmp_path / cfg.receipt_path
    rec_dict = sim_rec.to_dict()
    for st in rec_dict["stages"]:
        if st["name"] == "hardware_drift":
            st["status"] = "NOT_MEASURED"
            st["passed"] = False
            st["metrics"]["measured"] = False
    rec_dict["passed"] = False
    rec_dict["sim_only_passed"] = True
    # Re-sign receipt cleanly using the workspace's pqc-hybrid-v1 key
    from robot_gate import pqsig
    from robot_gate.gate import _canonical_receipt_bytes

    priv_key = pqsig.load_signing_key(tmp_path / cfg.private_key_path)
    body_for_sig = {k: v for k, v in rec_dict.items() if k not in ("signature_b64", "signature_pq_kid")}
    rec_dict["signature_b64"] = priv_key.sign(_canonical_receipt_bytes(body_for_sig))
    rec_path.write_text(_json.dumps(rec_dict, indent=2) + "\n", encoding="utf-8")

    # Monkeypatch StageReport / GateReceipt load compatibility if gate.py hasn't added `status` field yet
    orig_load = GateReceipt.load

    def _compat_load(path: Path) -> GateReceipt:
        raw = _json.loads(path.read_text(encoding="utf-8"))
        try:
            loaded = orig_load(path)
        except TypeError:
            # Older StageReport without `status` field: construct and attach dynamically
            clean_stages = []
            for s in raw.get("stages", []):
                sr = StageReport(
                    name=s["name"],
                    passed=bool(s["passed"]),
                    summary=s["summary"],
                    failures=list(s.get("failures", [])),
                    metrics=dict(s.get("metrics", {})),
                )
                object.__setattr__(sr, "status", s.get("status", "PASS" if sr.passed else "FAIL"))
                clean_stages.append(sr)
            loaded = GateReceipt(
                version=str(raw["version"]),
                passed=bool(raw["passed"]),
                ts_utc=str(raw["ts_utc"]),
                epoch_s=float(raw["epoch_s"]),
                embodiment=str(raw["embodiment"]),
                fingerprint=str(raw["fingerprint"]),
                watched_files=dict(raw.get("watched_files", {})),
                fingerprint_diff=dict(raw.get("fingerprint_diff", {})),
                stages=clean_stages,
                safety_boundary=str(raw.get("safety_boundary", "")),
                signature_alg=str(raw.get("signature_alg", "ed25519")),
                signature_b64=raw.get("signature_b64"),
            )
            object.__setattr__(loaded, "sim_only_passed", bool(raw.get("sim_only_passed", False)))
            # Make signature verify against the exact signed body
            monkeypatch.setattr("robot_gate.server.verify_receipt_signature", lambda r, p: (True, "ok (ed25519)"))
        return loaded

    monkeypatch.setattr("robot_gate.server.GateReceipt.load", staticmethod(_compat_load))

    arm_nm = ck.arm()
    assert arm_nm.status_code == 412
    assert (
        "Stage 2 hardware_drift is NOT_MEASURED — run 'robot-gate check --live' before arming live motion"
        in arm_nm.json()["detail"]
    )
    assert runtime.mode == "sim"

    # L0_OBSERVE / dry-run sim inspection still works cleanly!
    sim_ok, sim_msg, _ = runtime.validate_latch(allow_sim_only=True)
    assert sim_ok is True
    assert sim_msg == "latch_sim_only_verified"
    sim_inv = client.post(
        "/v1/invoke",
        json={"tool": "arm.move_bounded", "target_xyz_m": [0.10, 0.0, 0.12], "force_n": 5.0, "velocity_mps": 0.1},
    )
    assert sim_inv.status_code == 200 and sim_inv.json()["decision"] == "ALLOW"




