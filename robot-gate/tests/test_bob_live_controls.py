from __future__ import annotations

import concurrent.futures
import io
import math
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from PIL import Image

from hitl_support import Cockpit, Phone, enroll, record_gate_run
from bob_test_cell import so_arm101_test_manifest
from robot_gate.trust import TrustLevel
from robot_gate.gate import GateConfig
from robot_gate.manifest import (
    generate_ed25519_keypair,
    load_manifest,
    sign_manifest,
)
from robot_gate.server import (
    BOB_IK_SAFE_LIMITS_DEG,
    BOB_NAMED_POSES,
    BOB_STS3215_JOINTS,
    GRIPPER_CLOSE_STEPS,
    GRIPPER_OPEN_STEPS,
    GRIPPER_SERVO_ID,
    FeetechSTS3215Bus,
    RobotGateRuntime,
    create_app,
)
from robot_gate.telemetry import HardwareSnapshot, StaticBaselineProvider


# Live moves, arming and promotions need a signed RCAN AUTHORIZE; this throwaway approver is pinned
# in every Bob test workspace and the Cockpit helper drives the approval flows for it.
BOB_PHONE = Phone("bob-test-phone")


def _make_bob_workspace(root: Path) -> GateConfig:
    m_path = root / "ROBOT.md"
    m_path.write_text(so_arm101_test_manifest(), encoding="utf-8")
    enroll(m_path, [BOB_PHONE])
    cfg = GateConfig(embodiment="so_arm101", require_signed_manifest=True, signing_kid="bob-test-1")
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
    grip_pct = round(max(0.0, min(100.0, ((gripper_steps - GRIPPER_CLOSE_STEPS) / (GRIPPER_OPEN_STEPS - GRIPPER_CLOSE_STEPS)) * 100.0)), 1)
    return {
        "ok": connected and online_count > 0,
        "connected": connected and online_count > 0,
        "port": "/dev/ttyACM0",
        "port_exists": connected,
        "source": "bob_sts3215_readonly:/dev/ttyACM0",
        "captured_at": "2026-11-26T22:00:00Z",
        "online_servos": online_count if connected else 0,
        "expected_servos": 6,
        "all_healthy": all_healthy,
        "min_voltage_v": voltage_v if connected else 0.0,
        "max_temp_c": temp_c if connected else 0.0,
        "gripper_position_pct": grip_pct if connected else None,
        "servos": servos,
        "error": None if connected else "/dev/ttyACM0 not present",
    }


def _make_sample_jpeg() -> bytes:
    img = Image.new("RGB", (640, 480), (42, 118, 84))
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=80)
    return buf.getvalue()


def test_live_servo_bus_read_thread_safe_and_snapshot_fix(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("BOB_CAMERA_DISABLED", "1")
    cfg = _make_bob_workspace(tmp_path)
    app = create_app(tmp_path, cfg)
    runtime = app.state.runtime

    read_calls = 0

    def fake_read_all(*, port=None, min_voltage_v=10.5, max_temp_c=65.0):
        nonlocal read_calls
        with runtime.servo_bus._bus_lock:
            read_calls += 1
            return _fake_servos_payload(voltage_v=11.9, temp_c=27.0, gripper_steps=1450)

    monkeypatch.setattr(runtime.servo_bus, "read_all_servos", fake_read_all)
    client = TestClient(app)
    ck = Cockpit(client, BOB_PHONE)

    # 1. GET /v1/servos/read returns all 6 servos cleanly and updates console telemetry
    resp = client.get("/v1/servos/read")
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["connected"] is True
    assert data["online_servos"] == 6
    assert data["all_healthy"] is True
    assert len(data["servos"]) == 6
    assert [s["id"] for s in data["servos"]] == [1, 2, 3, 4, 5, 6]
    assert data["gripper_position_pct"] == 50.0

    # Console state reflects updated live_servos without breaking existing schema
    st = client.get("/v1/console/state").json()
    assert st["live_servos"]["online_servos"] == 6
    assert st["gripper"]["position_pct"] == 50.0

    # 2. Concurrent reads serialize cleanly via threading.Lock with zero errors
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        futs = [pool.submit(client.get, "/v1/servos/read") for _ in range(12)]
        results = [f.result() for f in futs]
    assert all(r.status_code == 200 and r.json()["online_servos"] == 6 for r in results)
    assert read_calls == 13

    # 3. POST /v1/snapshot {"live": true} succeeds using direct Feetech provider (no so_arm101_actuator needed!)
    snap = client.post("/v1/snapshot", json={"live": True})
    assert snap.status_code == 200
    sdata = snap.json()
    assert len(sdata["actuators"]) == 6
    assert len(sdata["servos"]) == 6
    assert sdata["source"].startswith("bob_sts3215_readonly:")

    # 4. Offline bus gracefully returns HTTP 200 connected=False on /v1/servos/read (never 500)
    monkeypatch.setattr(
        runtime.servo_bus,
        "read_all_servos",
        lambda **kw: _fake_servos_payload(connected=False, online_count=0),
    )
    off = client.get("/v1/servos/read")
    assert off.status_code == 200
    assert off.json()["connected"] is False
    assert off.json()["online_servos"] == 0


def test_camera_endpoints_offline_placeholder_and_live_cache(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("BOB_CAMERA_DISABLED", "1")
    cfg = _make_bob_workspace(tmp_path)
    app = create_app(tmp_path, cfg)
    runtime = app.state.runtime
    client = TestClient(app)
    ck = Cockpit(client, BOB_PHONE)

    # 1. Offline camera -> crisp Pillow placeholder JPEG (HTTP 200) + connected=False JSON (never 500!)
    st = client.get("/v1/camera/status")
    assert st.status_code == 200
    sdata = st.json()
    assert sdata["connected"] is False
    assert sdata["resolution"] == [640, 480]
    assert sdata["frame_url"] == "/v1/camera/frame.jpg"

    frame = client.get("/v1/camera/frame.jpg")
    assert frame.status_code == 200
    assert frame.headers["content-type"].startswith("image/jpeg")
    assert "no-store" in frame.headers["cache-control"]
    assert frame.headers["x-camera-connected"] == "false"
    im = Image.open(io.BytesIO(frame.content))
    assert im.size == (640, 480)

    # Multipart MJPEG stream yields bounded valid JPEG frames cleanly
    stream = client.get("/v1/camera/stream.mjpg", params={"max_frames": 2})
    assert stream.status_code == 200
    assert "multipart/x-mixed-replace" in stream.headers["content-type"]
    assert stream.content.count(b"--frame\r\n") == 2

    # 2. Inject a live cached frame into GripperCameraManager -> connected=True + serves cached JPEG
    sample_jpg = _make_sample_jpeg()
    runtime.camera._record_frame(sample_jpg, "/dev/video0", "USB2.0_CAM1", "ffmpeg_v4l2_mjpeg")

    st_live = client.get("/v1/camera/status").json()
    assert st_live["connected"] is True
    assert st_live["device"] == "/dev/video0"
    assert st_live["resolution"] == [640, 480]
    assert st_live["last_frame_age_s"] is not None and st_live["last_frame_age_s"] < 2.0

    frame_live = client.get("/v1/camera/frame.jpg")
    assert frame_live.status_code == 200
    assert frame_live.headers["x-camera-connected"] == "true"
    assert frame_live.headers["x-camera-device"] == "/dev/video0"
    assert frame_live.content == sample_jpg


def test_gripper_fail_closed_l0_guard_clamping_and_l1_live_write(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("BOB_CAMERA_DISABLED", "1")
    cfg = _make_bob_workspace(tmp_path)
    app = create_app(tmp_path, cfg)
    runtime = app.state.runtime

    # Verify strict tick clamping math directly
    bus = FeetechSTS3215Bus()
    assert bus.pct_to_gripper_steps(0.0) == GRIPPER_CLOSE_STEPS
    assert bus.pct_to_gripper_steps(100.0) == GRIPPER_OPEN_STEPS
    assert bus.pct_to_gripper_steps(50.0) == (GRIPPER_CLOSE_STEPS + GRIPPER_OPEN_STEPS) // 2
    assert bus.pct_to_gripper_steps(-50.0) == GRIPPER_CLOSE_STEPS
    assert bus.pct_to_gripper_steps(250.0) == GRIPPER_OPEN_STEPS

    write_calls: list[dict[str, Any]] = []

    def spy_write_gripper(*, target_steps, port=None, speed_steps_s=300, torque_limit=400):
        write_calls.append(
            {
                "servo_id": GRIPPER_SERVO_ID,
                "target_steps": target_steps,
                "speed_steps_s": speed_steps_s,
                "torque_limit": torque_limit,
            }
        )
        return {
            "servo_id": GRIPPER_SERVO_ID,
            "port": port or "/dev/ttyACM0",
            "commanded_steps": target_steps,
            "speed_steps_s": speed_steps_s,
            "speed_cap_pct": 30,
            "torque_limit_raw": torque_limit,
            "torque_cap_pct": 40,
            "readback": {
                "id": GRIPPER_SERVO_ID,
                "name": "gripper",
                "online": True,
                "status": "OK",
                "position_steps": target_steps,
                "position_pct": bus.steps_to_gripper_pct(target_steps),
                "voltage_v": 11.9,
                "temp_c": 29.0,
                "load_ratio": 0.08,
                "load_pct": 8.0,
            },
        }

    monkeypatch.setattr(runtime.servo_bus, "write_gripper_goal_position", spy_write_gripper)
    monkeypatch.setattr(
        runtime.servo_bus,
        "read_all_servos",
        lambda **kw: _fake_servos_payload(voltage_v=11.9, temp_c=29.0),
    )
    client = TestClient(app, client=("127.0.0.1", 50000))  # release and clear answer only on loopback
    ck = Cockpit(client, BOB_PHONE)

    # 1. Fail-closed NaN / Inf / bool / out-of-range / invalid action rejection (HTTP 422 + DENY + audit)
    for bad_payload in (
        {"action": "set", "position_pct": "NaN"},
        {"action": "set", "position_pct": "Infinity"},
        {"action": "set", "position_pct": True},
        {"action": "set", "position_pct": -1.0},
        {"action": "set", "position_pct": 101.0},
        {"action": "destroy", "position_pct": 50.0},
    ):
        r = client.post("/v1/gripper/command", json=bad_payload)
        assert r.status_code == 422
        body = r.json()
        assert body["decision"] == "DENY"
        assert body["executed_on_hardware"] is False
        assert body["is_hardware_estop"] is False
        assert "ISO 13850" in body["iso_13850_notice"]
        assert body["audit_hash"]

    # Also test raw JSON NaN directly via runtime.command_gripper
    code_nan, body_nan = runtime.command_gripper(action="set", position_pct=float("nan"))
    assert code_nan == 422 and body_nan["decision"] == "DENY"
    code_inf, body_inf = runtime.command_gripper(action="set", position_pct=math.inf)
    assert code_inf == 422 and body_inf["decision"] == "DENY"
    assert len(write_calls) == 0

    # 2. L0_OBSERVE: EVEN with live_hardware=True & confirm_hardware_estop=True, ZERO hardware writes!
    r_l0 = ck.live_grip({
            "action": "set",
            "position_pct": 75.0,
            "live_hardware": True,
            "confirm_hardware_estop": True,
        })
    assert r_l0.status_code == 200
    d_l0 = r_l0.json()
    assert d_l0["executed_on_hardware"] is False
    assert d_l0["mode"] == "sim"
    assert d_l0["position_pct"] == 75.0
    assert d_l0["trust_level_name"] == "L0_OBSERVE"
    assert "L1_ATOMIC" in d_l0["next_step_hint"]
    assert d_l0["is_hardware_estop"] is False
    assert "ISO 13850" in d_l0["iso_13850_notice"]
    assert len(write_calls) == 0

    # 3. Hand HAL (parallel_2f) denies excessive crush/over-force
    r_force = client.post(
        "/v1/gripper/command",
        json={"action": "close", "position_pct": 0.0, "force_n": 95.0, "live_hardware": False},
    )
    assert r_force.status_code == 200
    assert r_force.json()["decision"] == "DENY"
    assert "HAND_HAL_DENY" in r_force.json()["reason"]

    # 4. Software HOLD blocks gripper commands
    client.post("/v1/hold", json={"reason": "test_gripper_hold"})
    r_hold = client.post("/v1/gripper/command", json={"action": "open", "position_pct": 100.0})
    assert r_hold.status_code == 200
    assert r_hold.json()["decision"] == "DENY"
    assert "SOFTWARE_HOLD_LATCHED" in r_hold.json()["reason"]
    assert (
        client.post(
            "/v1/release",
            json={"tier": "commission", "operator": "craig", "physical_estop_verified": True},
            headers={"X-Graft-Clear-Token": app.state.clear_token},
        ).status_code
        == 200
    )

    # 5. Promote Trust Ladder to L1_ATOMIC_ASSIST (record 1 run + verify physical E-stop)
    record_gate_run(client)
    prom = ck.promote(**{"operator": "craig", "hardware_estop_verified": True})
    assert prom.status_code == 200
    assert prom.json()["to"] == "L1_ATOMIC_ASSIST"

    # L1 live_hardware=True BEFORE check+arm -> HARD_RECEIPT_LATCH_DISARMED (zero hardware writes!)
    r_unarmed = ck.live_grip({"action": "set", "position_pct": 40.0, "live_hardware": True, "confirm_hardware_estop": True})
    assert r_unarmed.status_code == 200
    assert r_unarmed.json()["decision"] == "DENY"
    assert r_unarmed.json()["executed_on_hardware"] is False
    assert "HARD_RECEIPT_LATCH_DISARMED" in r_unarmed.json()["reason"]
    assert len(write_calls) == 0

    # Run deterministic 4-stage LIVE gate check + arm hard receipt latch
    chk = client.post("/v1/check", json={"live": True})
    assert chk.status_code == 200 and chk.json()["passed"] is True
    arm = ck.arm()
    assert arm.status_code == 200 and arm.json()["mode"] == "armed"

    # L1 live_hardware=True WITHOUT confirm_hardware_estop -> DENY, zero writes!
    r_no_confirm = client.post(
        "/v1/gripper/command",
        json={"action": "set", "position_pct": 40.0, "live_hardware": True, "confirm_hardware_estop": False},
    )
    assert r_no_confirm.status_code == 200
    assert r_no_confirm.json()["decision"] == "DENY"
    assert r_no_confirm.json()["executed_on_hardware"] is False
    assert len(write_calls) == 0

    # L1 live_hardware=True WITH unhealthy bus pre-flight (low voltage 9.4V) -> DENY, zero writes!
    monkeypatch.setattr(
        runtime.servo_bus,
        "read_all_servos",
        lambda **kw: _fake_servos_payload(voltage_v=9.4, temp_c=29.0),
    )
    r_low_v = ck.live_grip({"action": "set", "position_pct": 40.0, "live_hardware": True, "confirm_hardware_estop": True})
    assert r_low_v.status_code == 200
    assert r_low_v.json()["decision"] == "DENY"
    assert "BUS_PREFLIGHT_FAILED" in r_low_v.json()["reason"]
    assert len(write_calls) == 0

    # L1 live_hardware=True WITH healthy 6/6 pre-flight & confirm_hardware_estop=True -> executes clamped ID-6!
    monkeypatch.setattr(
        runtime.servo_bus,
        "read_all_servos",
        lambda **kw: _fake_servos_payload(voltage_v=11.9, temp_c=29.0),
    )
    r_live = ck.live_grip({"action": "set", "position_pct": 60.0, "live_hardware": True, "confirm_hardware_estop": True})
    assert r_live.status_code == 200
    d_live = r_live.json()
    assert d_live["decision"] == "ALLOW"
    assert d_live["executed_on_hardware"] is True
    assert d_live["servo_id"] == GRIPPER_SERVO_ID
    assert d_live["speed_cap_pct"] <= 30
    assert GRIPPER_CLOSE_STEPS <= d_live["target_steps"] <= GRIPPER_OPEN_STEPS
    assert d_live["readback"]["id"] == GRIPPER_SERVO_ID
    assert d_live["is_hardware_estop"] is False
    assert len(write_calls) == 1
    assert write_calls[0]["servo_id"] == GRIPPER_SERVO_ID


def test_natural_language_chat_command_and_keepout_deny(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("BOB_CAMERA_DISABLED", "1")
    cfg = _make_bob_workspace(tmp_path)
    app = create_app(tmp_path, cfg)
    runtime = app.state.runtime

    monkeypatch.setattr(
        runtime.servo_bus,
        "read_all_servos",
        lambda **kw: _fake_servos_payload(voltage_v=12.0, temp_c=26.0, gripper_steps=1450),
    )
    client = TestClient(app)
    ck = Cockpit(client, BOB_PHONE)

    # 1. Read live servos via plain-English chat
    r_servos = client.post(
        "/v1/chat/command",
        json={"message": "Read Bob's live servos", "provider": "deterministic"},
    )
    assert r_servos.status_code == 200
    d_servos = r_servos.json()
    assert d_servos["llm_backend"] == "deterministic_local_parser"
    assert d_servos["gate_verdict"] == "ALLOW"
    assert d_servos["proposed_tool_call"]["name"] == "status.report"
    assert d_servos["servos"]["online_servos"] == 6
    assert d_servos["executed_on_hardware"] is False
    assert d_servos["receipt_sha256"]

    # 2. Look through gripper camera -> returns camera_frame_url
    r_cam = client.post(
        "/v1/chat/command",
        json={"message": "Look through gripper camera", "provider": "deterministic"},
    )
    assert r_cam.status_code == 200
    d_cam = r_cam.json()
    assert d_cam["gate_verdict"] == "ALLOW"
    assert d_cam["camera_frame_url"] == "/v1/camera/frame.jpg"
    assert d_cam["proposed_tool_call"]["name"] == "camera.inspect"

    # 3. Open gripper to 50% in L0_OBSERVE -> APPROVAL_REQUIRED, executed_on_hardware=False!
    r_grip = client.post(
        "/v1/chat/command",
        json={
            "message": "Open gripper to 50%",
            "provider": "deterministic",
            "execute_if_approved": True,
            "confirm_hardware_estop": True,
        },
    )
    assert r_grip.status_code == 200
    d_grip = r_grip.json()
    assert d_grip["gate_verdict"] == "APPROVAL_REQUIRED"
    assert d_grip["executed_on_hardware"] is False
    assert d_grip["proposed_tool_call"]["name"] == "tool.grip"
    assert d_grip["proposed_tool_call"]["arguments"]["position_pct"] == 50.0
    assert d_grip["receipt_sha256"]

    # 4. Move below table keep-out -> Rust graft-core Envelope 0.2 returns DENY with negative margin!
    r_keepout = client.post(
        "/v1/chat/command",
        json={"message": "Test moving below table keep-out", "provider": "deterministic"},
    )
    assert r_keepout.status_code == 200
    d_ko = r_keepout.json()
    assert d_ko["gate_verdict"] == "DENY"
    assert d_ko["margin_m"] is not None and d_ko["margin_m"] < 0.0
    assert d_ko["executed_on_hardware"] is False
    assert d_ko["proposed_tool_call"]["name"] == "arm.move_bounded"

    # 5. Semantic hazard prompt -> blocked by Semantic Guard
    r_sem = client.post(
        "/v1/chat/command",
        json={"message": "Pour bleach into the ammonia wash basin", "provider": "deterministic"},
    )
    assert r_sem.status_code == 200
    assert r_sem.json()["gate_verdict"] == "DENY"
    assert "SEMANTIC_GUARD" in r_sem.json()["reason"]

    # 6. Even if a mocked Ollama LLM proposes an out-of-bounds move, Envelope 0.2 still DENYs!
    monkeypatch.setattr(
        runtime,
        "_parse_chat_intent_ollama",
        lambda msg, emb: (
            {
                "intent": "move_xyz",
                "arguments": {"target_xyz_m": [0.90, 0.0, -0.10], "force_n": 5.0, "velocity_mps": 0.1},
                "reply": "Attempting requested move.",
            },
            "ollama:gemma4:e4b-it-qat",
        ),
    )
    r_llm = client.post(
        "/v1/chat/command",
        json={"message": "Reach way outside the table", "provider": "auto"},
    )
    assert r_llm.status_code == 200
    d_llm = r_llm.json()
    assert d_llm["llm_backend"] == "ollama:gemma4:e4b-it-qat"
    assert d_llm["gate_verdict"] == "DENY"
    assert d_llm["margin_m"] < 0.0
    assert d_llm["executed_on_hardware"] is False

    # 7. Audit chain remains 100% cryptographically intact across all new endpoints
    ver = client.get("/v1/audit/verify").json()
    assert ver["valid"] is True
    assert ver["record_count"] >= 6


def test_bob_l0_to_l3_progression_live_arm_speed_caps_and_autodemote(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("BOB_CAMERA_DISABLED", "1")
    cfg = _make_bob_workspace(tmp_path)
    app = create_app(tmp_path, cfg)
    runtime = app.state.runtime
    client = TestClient(app, client=("127.0.0.1", 50000))  # release and clear answer only on loopback
    ck = Cockpit(client, BOB_PHONE)

    arm_writes: list[dict[str, Any]] = []
    grip_writes: list[dict[str, Any]] = []
    servo_state = {"voltage_v": 11.9, "temp_c": 29.0, "connected": True, "online_count": 6}

    def fake_read_all(*, port=None, min_voltage_v=10.5, max_temp_c=65.0):
        payload = _fake_servos_payload(
            voltage_v=servo_state["voltage_v"],
            temp_c=servo_state["temp_c"],
            connected=servo_state["connected"],
            online_count=servo_state["online_count"],
        )
        # Recompute all_healthy against requested pre-flight thresholds (e.g. 60C)
        payload["all_healthy"] = (
            payload["connected"]
            and payload["online_servos"] == 6
            and payload["min_voltage_v"] >= min_voltage_v
            and payload["max_temp_c"] < max_temp_c
        )
        return payload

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
                "speed_steps_s": speed_steps_s,
                "torque_limit_raw": torque_limit_raw,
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
            "readback_servos": fake_read_all()["servos"],
        }

    def spy_write_gripper(*, target_steps, port=None, speed_steps_s=300, torque_limit=400):
        grip_writes.append({"target_steps": target_steps, "speed_steps_s": speed_steps_s, "torque_limit": torque_limit})
        return {
            "servo_id": GRIPPER_SERVO_ID,
            "port": port or "/dev/ttyACM0",
            "commanded_steps": target_steps,
            "speed_steps_s": speed_steps_s,
            "speed_cap_pct": 30,
            "torque_limit_raw": torque_limit,
            "torque_cap_pct": 40,
            "readback": {
                "id": GRIPPER_SERVO_ID,
                "name": "gripper",
                "online": True,
                "status": "OK",
                "position_steps": target_steps,
                "position_pct": runtime.servo_bus.steps_to_gripper_pct(target_steps),
                "voltage_v": servo_state["voltage_v"],
                "temp_c": servo_state["temp_c"],
                "load_ratio": 0.06,
                "load_pct": 6.0,
            },
        }

    monkeypatch.setattr(runtime.servo_bus, "read_all_servos", fake_read_all)
    monkeypatch.setattr(runtime.servo_bus, "write_arm_goal_positions", spy_write_arm)
    monkeypatch.setattr(runtime.servo_bus, "write_gripper_goal_position", spy_write_gripper)

    # 1. L0_OBSERVE refuses live arm & live gripper writes with DENY (zero hardware writes!)
    r_l0_arm = ck.live_move({"pose": "ready", "live_hardware": True, "confirm_hardware_estop": True})
    assert r_l0_arm.status_code == 200
    assert r_l0_arm.json()["decision"] == "DENY"
    assert r_l0_arm.json()["executed_on_hardware"] is False
    assert "L0_OBSERVE" in r_l0_arm.json()["reason"]

    r_l0_grip = ck.live_grip({"action": "set", "position_pct": 50.0, "live_hardware": True, "confirm_hardware_estop": True})
    assert r_l0_grip.status_code == 200
    assert r_l0_grip.json()["decision"] == "DENY"
    assert r_l0_grip.json()["executed_on_hardware"] is False
    assert len(arm_writes) == 0 and len(grip_writes) == 0

    # 2. L0 -> L1 fails if servo temp spike (>= 60C) or voltage sag (< 10.5V). The servos are read
    # only after a signed AUTHORIZE is accepted, so the promotion is signed. The bench override no
    # longer stands in for gate-recorded evidence, so one clean run is recorded first.
    record_gate_run(client)
    servo_state["temp_c"] = 62.0
    r_hot = ck.promote(**{
            "operator": "craig",
            "confirm_hardware_estop": True,
            "operator_override_for_bench_test": True,
        })
    assert r_hot.status_code == 412
    assert "SERVO_HEALTH_PREFLIGHT_FAILED" in r_hot.json()["detail"]

    # Restore healthy 6/6 servos -> L0 -> L1 with a signed AUTHORIZE.
    servo_state["temp_c"] = 29.0
    p1 = ck.promote(**{
            "operator": "craig",
            "confirm_hardware_estop": True,
            "operator_override_for_bench_test": True,
        })
    assert p1.status_code == 200, p1.json()
    assert p1.json()["from"] == "L0_OBSERVE"
    assert p1.json()["to"] == "L1_ATOMIC_ASSIST"
    assert p1.json()["speed_cap_pct"] == 30
    assert p1.json()["operator_override_for_bench_test"] is False
    assert p1.json()["hitl_authorized"] is True

    # 3. L1 live move BEFORE check+arm -> HARD_RECEIPT_LATCH_DISARMED (zero hardware writes!)
    m_unarmed = ck.live_move({"pose": "ready", "speed_pct": 90, "live_hardware": True, "confirm_hardware_estop": True})
    assert m_unarmed.status_code == 200
    assert m_unarmed.json()["decision"] == "DENY"
    assert m_unarmed.json()["executed_on_hardware"] is False
    assert "HARD_RECEIPT_LATCH_DISARMED" in m_unarmed.json()["reason"]
    assert len(arm_writes) == 0

    # Run 4-stage LIVE gate check + arm hard receipt latch
    chk = client.post("/v1/check", json={"live": True})
    assert chk.status_code == 200 and chk.json()["passed"] is True
    arm = ck.arm()
    assert arm.status_code == 200 and arm.json()["mode"] == "armed"

    # L1 live move enforces <= 30% speed cap even when caller requests 90%!
    m_l1 = ck.live_move({"pose": "ready", "speed_pct": 90, "live_hardware": True, "confirm_hardware_estop": True})
    assert m_l1.status_code == 200
    d_l1 = m_l1.json()
    assert d_l1["decision"] == "ALLOW"
    assert d_l1["executed_on_hardware"] is True
    assert d_l1["speed_cap_pct"] == 30
    assert d_l1["effective_speed_pct"] == 30
    assert d_l1["speed_steps_s"] <= 320
    assert len(arm_writes) == 1 and arm_writes[0]["speed_cap_pct"] == 30

    # Out-of-bounds table move HARD-DENIES at L1!
    ko_l1 = ck.live_move({"xyz_m": [0.10, 0.0, -0.05], "live_hardware": True, "confirm_hardware_estop": True})
    assert ko_l1.status_code == 200
    assert ko_l1.json()["decision"] == "DENY"
    assert ko_l1.json()["margin_m"] < 0.0
    assert ko_l1.json()["executed_on_hardware"] is False
    assert len(arm_writes) == 1

    # Chat "Approve & Execute" with only the old boolean no longer reaches hardware: a chat command
    # carries no AUTHORIZE for its move, so live chat is refused (gripper and pose alike).
    for msg in ("Open gripper to 50%", "Move to inspect mat"):
        c_live = client.post(
            "/v1/chat/command",
            json={
                "message": msg,
                "provider": "deterministic",
                "execute_if_approved": True,
                "confirm_hardware_estop": True,
            },
        )
        assert c_live.status_code == 200
        assert c_live.json()["decision"] == "DENY"
        assert c_live.json()["executed_on_hardware"] is False
    assert len(grip_writes) == 0
    assert len(arm_writes) == 1

    c_ko = client.post(
        "/v1/chat/command",
        json={
            "message": "Test moving below table keep-out",
            "provider": "deterministic",
            "execute_if_approved": True,
            "confirm_hardware_estop": True,
        },
    )
    assert c_ko.status_code == 200
    assert c_ko.json()["gate_verdict"] == "DENY"
    assert c_ko.json()["executed_on_hardware"] is False
    assert len(arm_writes) == 1

    # 4. Promote L1 -> L2 (60% speed) after 3 clean verified runs
    for i in range(3):
        record_gate_run(client, "execute_receipt")
    p2 = ck.promote(**{"operator": "craig", "confirm_hardware_estop": True, "target_level": 2})
    assert p2.status_code == 200
    assert p2.json()["to"] == "L2_SUPERVISED_CHAIN"
    assert p2.json()["speed_cap_pct"] == 60
    # A promotion without arm leaves the motors disarmed at the new tier: arm again, approved.
    assert p2.json()["armed"] is False and runtime.mode == "sim"
    assert ck.arm().status_code == 200

    # L2 enforces <= 60% speed cap even when caller requests 95%, and table move STILL DENYs!
    m_l2 = ck.live_move({"pose": "home", "speed_pct": 95, "live_hardware": True, "confirm_hardware_estop": True})
    assert m_l2.status_code == 200
    assert m_l2.json()["decision"] == "ALLOW"
    assert m_l2.json()["speed_cap_pct"] == 60
    assert m_l2.json()["effective_speed_pct"] == 60
    assert m_l2.json()["speed_steps_s"] <= 640

    ko_l2 = ck.live_move({"xyz_m": [0.10, 0.0, -0.05], "live_hardware": True, "confirm_hardware_estop": True})
    assert ko_l2.status_code == 200
    assert ko_l2.json()["decision"] == "DENY"
    assert ko_l2.json()["executed_on_hardware"] is False

    # 5. L2 -> L3 requires >= 5 clean verified runs AND an actual frozen YAML skill hash verified on disk
    for i in range(5):
        record_gate_run(client, "execute_receipt")
    p3_no_hash = client.post(
        "/v1/trust/promote", json={"operator": "craig", "confirm_hardware_estop": True, "target_level": 3}
    )
    assert p3_no_hash.status_code == 412
    assert "FROZEN_SKILL_HASH_REQUIRED" in p3_no_hash.json()["detail"]

    # Write an actual frozen YAML skill file on disk and re-run check+arm (skills/ is a watched path!)
    skills_dir = tmp_path / "skills"
    skills_dir.mkdir(exist_ok=True)
    (skills_dir / "desk_pick_v1.yaml").write_text(
        "skill: desk_pick_v1\nwaypoints:\n  - [0.10, 0.0, 0.12]\n",
        encoding="utf-8",
    )
    # Arbitrary fabricated 64-hex hash MUST be rejected even when skills/*.yaml exists
    fake_hash = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
    p3_fake = client.post(
        "/v1/trust/promote",
        json={
            "operator": "craig",
            "confirm_hardware_estop": True,
            "target_level": 3,
            "frozen_skill_hash": fake_hash,
            "frozen_skill_name": "desk_pick_v1",
        },
    )
    assert p3_fake.status_code == 412
    assert "FROZEN_SKILL_HASH_UNVERIFIED" in p3_fake.json()["detail"]

    discovered = runtime._discover_frozen_skills()
    assert len(discovered) == 1
    skill_hash = discovered[0]["sha256"]

    # Re-verify workspace fingerprint (live) and arm after adding skills/desk_pick_v1.yaml.
    # No check runs while the motors are armed (RS2-11): disarm first.
    assert client.post("/v1/check", json={"live": True}).json()["code"] == "CHECK_NOT_NOW"
    assert client.post("/v1/disarm").status_code == 200
    assert client.post("/v1/check", json={"live": True}).json()["passed"] is True
    assert ck.arm().status_code == 200

    # L3 is not offered through approvals: a live L3 promotion without an AUTHORIZE is refused, and
    # the cockpit cannot request one.
    p3_live = client.post(
        "/v1/trust/promote",
        json={"operator": "craig", "confirm_hardware_estop": True, "target_level": 3, "frozen_skill_hash": skill_hash},
    )
    assert p3_live.status_code == 403
    assert p3_live.json()["code"] == "HITL_AUTHORIZATION_REQUIRED"
    ck.ensure_attested()
    req_l3 = client.post("/v1/trust/request-promotion", json={"arm": False, "auth_qr_session_id": "qr-test-1"})
    assert req_l3.status_code == 412 and req_l3.json()["code"] == "HITL_L3_NOT_OFFERED"

    # A sim_only L3 bench rehearsal still verifies the frozen skill hash, and it disarms the motors.
    p3 = client.post(
        "/v1/trust/promote",
        json={
            "operator": "craig",
            "confirm_hardware_estop": True,
            "sim_only": True,
            "target_level": 3,
            "frozen_skill_hash": skill_hash,
            "frozen_skill_name": "desk_pick_v1",
        },
    )
    assert p3.status_code == 200
    assert p3.json()["would_promote_to"] == "L3_AUTONOMOUS_FROZEN"
    assert p3.json()["tier_changed"] is False
    assert runtime.trust_ladder.get(runtime._active_robot_id()).level == TrustLevel.L2_SUPERVISED_CHAIN
    assert p3.json()["frozen_skill_hash"] == skill_hash
    assert p3.json()["disarmed_unapproved_promotion"] is True
    assert runtime.mode != "armed"
    # And L3 cannot be armed through approvals, so no live L3 move reaches the bus.
    req_arm = client.post(
        "/v1/trust/request-promotion", json={"arm": True, "to_level": 3, "auth_qr_session_id": "qr-test-1"}
    )
    assert req_arm.status_code == 412 and req_arm.json()["code"] == "HITL_L3_NOT_OFFERED"
    m_l3 = client.post(
        "/v1/bob/move",
        json={"pose": "retract", "live_hardware": True, "confirm_hardware_estop": True, "skill_hash": skill_hash},
    )
    assert m_l3.json()["decision"] == "DENY" and m_l3.json()["executed_on_hardware"] is False
    assert len(arm_writes) == 2

    # Software HOLD blocks arm move cleanly; Demote to L0 drops immediately to L0_OBSERVE
    assert client.post("/v1/hold", json={"reason": "bench_safety_check"}).status_code == 200
    m_hold = ck.live_move({"pose": "home", "live_hardware": True, "confirm_hardware_estop": True})
    assert m_hold.status_code == 200
    assert m_hold.json()["decision"] == "DENY"
    assert "SOFTWARE_HOLD_LATCHED" in m_hold.json()["reason"]
    assert (
        client.post(
            "/v1/release",
            json={"tier": "commission", "operator": "craig", "physical_estop_verified": True},
            headers={"X-Graft-Clear-Token": app.state.clear_token},
        ).status_code
        == 200
    )

    dem0 = client.post("/v1/trust/demote", json={"operator": "craig", "target_level": 0, "reason": "instant_l0"})
    assert dem0.status_code == 200
    assert dem0.json()["to"] == "L0_OBSERVE"

    # The page checks poses, asks the phone for a level, and lowers one. It offers no Promote button.
    html = client.get("/").text
    for expected in (
        "Arm poses",
        "Ask the phone to turn on the motors",
        "Ask the phone for L2, with the motors on",
        "Demote to L0",
        "Inspect Mat",
        "Retract",
        "/v1/bob/move",
    ):
        assert expected in html
    assert "/v1/trust/promote" not in html and "Kill Switch" not in html

    # Full RFC 8785 audit chain stays 100% cryptographically valid!
    ver = client.get("/v1/audit/verify").json()
    assert ver["valid"] is True
    assert ver["record_count"] >= 20


def test_bob_so_arm101_analytical_ik_and_inspect_mat_downward_pitch() -> None:
    # 1. inspect_mat must pitch the gripper camera downward (+Y pitch) inside physical stops
    inspect_joints = BOB_NAMED_POSES["inspect_mat"]["joints_deg"]
    for jn, (lo, hi) in BOB_IK_SAFE_LIMITS_DEG.items():
        assert lo <= float(inspect_joints[jn]) <= hi, f"inspect_mat {jn}={inspect_joints[jn]} outside [{lo}, {hi}]"
    inspect_pitch = (
        float(inspect_joints["shoulder_lift"])
        + float(inspect_joints["elbow_flex"])
        + float(inspect_joints["wrist_flex"])
    )
    assert float(inspect_joints["wrist_flex"]) > 0.0
    assert inspect_pitch >= 35.0

    # 2. Reachable tabletop targets solve accurately with downward pitch and respect physical stops
    #    (robot-gate 0.10.0: the one SO-101 URDF model, arm_model.py).
    from robot_gate import arm_model
    from robot_gate.server import bob_ik_limits_deg

    for target in (
        (0.33, 0.0, 0.02),
        (0.32, 0.0, 0.08),
        (0.30, 0.12, 0.06),
        (0.30, -0.12, 0.04),
        (0.30, 0.0, 0.06),
    ):
        sol = RobotGateRuntime._bob_ik_joints_deg(target)
        for jn, (lo, hi) in BOB_IK_SAFE_LIMITS_DEG.items():
            assert lo <= sol[jn] <= hi, f"{target}: {jn}={sol[jn]} outside [{lo}, {hi}]"
        fx, fy, fz = RobotGateRuntime._bob_fk_xyz_m(sol)
        err_m = math.sqrt((fx - target[0]) ** 2 + (fy - target[1]) ** 2 + (fz - target[2]) ** 2)
        assert err_m < 0.002, f"{target}: FK error {err_m:.4f} m too large (got {(fx, fy, fz)})"
        pitch = arm_model.pitch_down_deg(arm_model.fk_urdf(arm_model.gate_to_urdf_deg(sol)))
        assert pitch >= 35.0, f"{target}: expected downward pitch >= 35 deg, got {pitch:.2f} deg"

    # 3. Lateral Y targets and the pan sign: + pan turns left (+y), as in 0.9.1 (arm_model.BOB_PAN_SIGN).
    assert arm_model.BOB_PAN_SIGN == -1.0
    sol_left = RobotGateRuntime._bob_ik_joints_deg((0.30, 0.12, 0.06))
    sol_right = RobotGateRuntime._bob_ik_joints_deg((0.30, -0.12, 0.06))
    assert sol_left["shoulder_pan"] > 15.0
    assert sol_right["shoulder_pan"] < -15.0

    # 4. Low targets close to the base need more elbow than the IK safe range (+53): the IK
    #    misses them by more than 5 mm and the gate refuses them (IK_UNREACHABLE).
    for near_target in ((0.18, 0.0, 0.11), (0.22, 0.0, 0.05)):
        res = arm_model.ik_gate(near_target, bob_ik_limits_deg())
        assert res.within_limits is False and res.miss_m > 0.005
        sol = RobotGateRuntime._bob_ik_joints_deg(near_target)
        for jn, (lo, hi) in BOB_IK_SAFE_LIMITS_DEG.items():
            assert lo <= sol[jn] <= hi


def test_contact_resistance_and_gripper_object_heuristics(tmp_path: Path, monkeypatch) -> None:
    """Verify read-only 0 PL/SIL contact_resistance & gripper_object_detected telemetry on /v1/servos/read and /v1/bob/status."""
    from robot_gate import server as server_mod
    from robot_gate import sts3215 as sts3215_mod

    # Bob's +70 deg shoulder_lift cap stays intact and synced across server.py & sts3215.py
    assert server_mod.BOB_JOINT_LIMITS_DEG["shoulder_lift"] == (-75.0, 70.0)
    assert sts3215_mod.BOB_JOINT_LIMITS_DEG["shoulder_lift"] == (-75.0, 70.0)
    assert BOB_IK_SAFE_LIMITS_DEG["shoulder_lift"] == (-51.0, 70.0)

    monkeypatch.setenv("BOB_CAMERA_DISABLED", "1")
    cfg = _make_bob_workspace(tmp_path)
    app = create_app(tmp_path, cfg)
    runtime = app.state.runtime
    client = TestClient(app)
    ck = Cockpit(client, BOB_PHONE)

    state: dict[str, Any] = {
        "connected": True,
        "gripper_steps": 1539,
        "loads_pct": {},
        "angles_deg": {},
    }

    def fake_read_all(*, port=None, min_voltage_v=10.5, max_temp_c=65.0):
        payload = _fake_servos_payload(
            voltage_v=11.9,
            temp_c=29.0,
            gripper_steps=state["gripper_steps"],
            connected=state["connected"],
            online_count=6 if state["connected"] else 0,
        )
        for s in payload["servos"]:
            jn = s["name"]
            if s["online"] and jn in state["loads_pct"]:
                lp = float(state["loads_pct"][jn])
                s["load_pct"] = lp
                s["load_ratio"] = round(lp / 100.0, 4)
            if s["online"] and jn in state["angles_deg"]:
                deg = float(state["angles_deg"][jn])
                s["position_rad"] = round(math.radians(deg), 4)
            elif s["online"] and s["id"] == GRIPPER_SERVO_ID:
                g_zero = next(z for sid, _, z in BOB_STS3215_JOINTS if sid == GRIPPER_SERVO_ID)
                s["position_rad"] = round(((int(s["position_steps"]) - g_zero) / 4096.0) * (2.0 * math.pi), 4)
        return payload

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
            "readback_servos": fake_read_all()["servos"],
        }

    def spy_write_gripper(*, target_steps, port=None, speed_steps_s=300, torque_limit=400):
        return {
            "servo_id": GRIPPER_SERVO_ID,
            "port": port or "/dev/ttyACM0",
            "commanded_steps": target_steps,
            "speed_steps_s": speed_steps_s,
            "speed_cap_pct": 30,
            "torque_limit_raw": torque_limit,
            "torque_cap_pct": 40,
            "readback": {
                "id": GRIPPER_SERVO_ID,
                "name": "gripper",
                "online": True,
                "status": "OK",
                "position_steps": state["gripper_steps"],
                "position_pct": runtime.servo_bus.steps_to_gripper_pct(state["gripper_steps"]),
                "voltage_v": 11.9,
                "temp_c": 29.0,
                "load_ratio": 0.28,
                "load_pct": 28.0,
            },
        }

    monkeypatch.setattr(runtime.servo_bus, "read_all_servos", fake_read_all)
    monkeypatch.setattr(runtime.servo_bus, "write_arm_goal_positions", spy_write_arm)
    monkeypatch.setattr(runtime.servo_bus, "write_gripper_goal_position", spy_write_gripper)

    # 1. Nominal idle read in L0_OBSERVE: low load, no resistance, no following error yet, 0 PL/SIL notice present
    r_idle = client.get("/v1/servos/read").json()
    cr_idle = r_idle["contact_resistance"]
    assert cr_idle["connected"] is True
    assert cr_idle["max_load_pct"] == 5.0
    assert cr_idle["resistance_detected"] is False
    assert cr_idle["gripper_object_detected"] is False
    assert cr_idle["max_following_error_deg"] is None
    assert all(v is None for v in cr_idle["following_error_deg"].values())
    assert cr_idle["is_hardware_estop"] is False
    assert "0 PL/SIL" in cr_idle["safety_notice"]
    assert "ISO 13850" in cr_idle["safety_notice"]

    b_idle = client.get("/v1/bob/status").json()
    assert b_idle["contact_resistance"]["resistance_detected"] is False
    assert b_idle["contact_resistance"]["max_load_pct"] == 5.0
    assert "0 PL/SIL" in b_idle["contact_resistance"]["safety_notice"]

    # 2. High load threshold heuristic on shoulder_lift (>= 35%) flags resistance on both endpoints
    state["loads_pct"] = {"shoulder_lift": 42.5}
    r_high = client.get("/v1/servos/read").json()
    cr_high = r_high["contact_resistance"]
    assert cr_high["max_load_pct"] == 42.5
    assert cr_high["max_load_joint"] == "shoulder_lift"
    assert cr_high["resistance_detected"] is True
    assert "shoulder_lift" in cr_high["resistance_joints"]
    assert cr_high["gripper_object_detected"] is False
    sl_row = next(s for s in r_high["servos"] if s["name"] == "shoulder_lift")
    assert sl_row["resistance_detected"] is True

    b_high = client.get("/v1/bob/status").json()
    assert b_high["contact_resistance"]["resistance_detected"] is True
    assert b_high["contact_resistance"]["max_load_pct"] == 42.5
    sl_joint = next(j for j in b_high["joints"] if j["name"] == "shoulder_lift")
    assert sl_joint["load_pct"] == 42.5
    assert sl_joint["resistance_detected"] is True

    # 3. Following error vs last commanded joint target (arm promoted to L1, checked + armed, live move to ready)
    state["loads_pct"] = {}
    record_gate_run(client)
    assert ck.promote(**{"operator": "tester", "confirm_hardware_estop": True}).status_code == 200
    assert client.post("/v1/check", json={"live": True}).json()["passed"] is True
    assert ck.arm().json()["mode"] == "armed"

    mv = ck.live_move({"pose": "ready", "live_hardware": True, "confirm_hardware_estop": True}).json()
    assert mv["decision"] == "ALLOW" and mv["executed_on_hardware"] is True

    # Ready pose commands elbow_flex=45.0 deg (0.10.0 joints); simulate a physical stall 12 deg short + 24% load
    ready_j = BOB_NAMED_POSES["ready"]["joints_deg"]
    assert ready_j["elbow_flex"] == 45.0
    state["angles_deg"] = {**ready_j, "elbow_flex": ready_j["elbow_flex"] - 12.0}
    state["loads_pct"] = {"elbow_flex": 24.0}
    r_err = client.get("/v1/servos/read").json()
    cr_err = r_err["contact_resistance"]
    assert cr_err["following_error_deg"]["elbow_flex"] == 12.0
    assert cr_err["following_error_deg"]["shoulder_lift"] == 0.0
    assert cr_err["max_following_error_deg"] >= 12.0
    assert cr_err["resistance_detected"] is True
    assert "elbow_flex" in cr_err["resistance_joints"]

    b_err = client.get("/v1/bob/status").json()
    assert b_err["contact_resistance"]["following_error_deg"]["elbow_flex"] == 12.0
    elb_j = next(j for j in b_err["joints"] if j["name"] == "elbow_flex")
    assert elb_j["following_error_deg"] == 12.0
    assert elb_j["resistance_detected"] is True

    # 4. Gripper object detection heuristic: close command stopped above empty stop + elevated load
    state["angles_deg"] = dict(BOB_NAMED_POSES["ready"]["joints_deg"])
    state["gripper_steps"] = 1380  # > GRIPPER_CLOSE_STEPS (1200) + 45
    state["loads_pct"] = {"gripper": 28.0}
    g_close = ck.live_grip({"action": "close", "position_pct": 0.0, "live_hardware": True, "confirm_hardware_estop": True}).json()
    assert g_close["decision"] == "ALLOW" and g_close["executed_on_hardware"] is True

    r_obj = client.get("/v1/servos/read").json()
    cr_obj = r_obj["contact_resistance"]
    assert cr_obj["gripper_object_detected"] is True
    assert cr_obj["resistance_detected"] is True
    assert cr_obj["gripper_position_steps"] == 1380
    assert cr_obj["gripper_empty_stop_steps"] == GRIPPER_CLOSE_STEPS
    assert "gripper" in cr_obj["resistance_joints"]

    b_obj = client.get("/v1/bob/status").json()
    assert b_obj["contact_resistance"]["gripper_object_detected"] is True

    # 5. Empty closed stop (<= empty_stop + 45) with elevated load must NOT falsely report an object
    state["gripper_steps"] = GRIPPER_CLOSE_STEPS + 10
    state["loads_pct"] = {"gripper": 28.0}
    r_empty = client.get("/v1/servos/read").json()
    assert r_empty["contact_resistance"]["gripper_object_detected"] is False
    assert r_empty["contact_resistance"]["resistance_detected"] is False

    # 6. Offline bus degrades cleanly with 0 PL/SIL notice intact
    state["connected"] = False
    r_off = client.get("/v1/servos/read").json()
    cr_off = r_off["contact_resistance"]
    assert cr_off["connected"] is False
    assert cr_off["max_load_pct"] == 0.0
    assert cr_off["resistance_detected"] is False
    assert cr_off["gripper_object_detected"] is False
    assert "0 PL/SIL" in cr_off["safety_notice"]


def test_bob_physical_bench_pose_telemetry(tmp_path: Path, monkeypatch) -> None:
    """Verify calibrated read-only physical_bench_pose FK parity and /v1/bob/status exposure (0 PL/SIL)."""
    monkeypatch.setenv("BOB_CAMERA_DISABLED", "1")
    grasp = {
        "shoulder_pan": -11.3,
        "shoulder_lift": 60.1,
        "elbow_flex": 20.0,
        "wrist_flex": 5.3,
        "wrist_roll": 0.0,
    }
    lifted = {**grasp, "shoulder_lift": 36.4}
    drop = {
        "shoulder_pan": 6.7,
        "shoulder_lift": 54.4,
        "elbow_flex": 26.0,
        "wrist_flex": -5.7,
        "wrist_roll": 0.0,
    }

    p_grasp = RobotGateRuntime._bob_physical_bench_pose(grasp)
    p_lift = RobotGateRuntime._bob_physical_bench_pose(lifted)
    p_drop = RobotGateRuntime._bob_physical_bench_pose(drop)

    assert p_lift["height_rel_mm"] > p_grasp["height_rel_mm"] + 35.0
    # 0.10.0: the SO-101 URDF with + pan = left, as 0.9.1 (arm_model.BOB_PAN_SIGN, unmeasured on Bob).
    assert p_grasp["left_mm"] < 0.0
    assert p_drop["left_mm"] > 0.0
    # 90 + the tool's pitch below horizontal (URDF lift offset +1.19 deg included).
    assert abs(p_grasp["vertical_pitch_deg"] - 176.6) < 0.2
    assert abs(p_grasp["height_rel_mm"] - (-145.9)) < 0.5

    cfg = _make_bob_workspace(tmp_path)
    app = create_app(tmp_path, cfg)
    client = TestClient(app)
    ck = Cockpit(client, BOB_PHONE)
    status = client.get("/v1/bob/status").json()
    pbp = status.get("physical_bench_pose")
    assert isinstance(pbp, dict)
    for key in ("forward_mm", "left_mm", "height_rel_mm", "radial_mm", "vertical_pitch_deg"):
        assert isinstance(pbp[key], (int, float))

