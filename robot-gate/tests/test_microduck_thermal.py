"""Tests for live MicroDuck Qwiic MLX90640 / AMG8833 thermal streaming in robot-gate (0 PL/SIL)."""

from __future__ import annotations

import json
import socket
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from robot_gate import device_auth as da
from robot_gate.gate import GateConfig, run_gate_check
from robot_gate.manifest import (
    generate_ed25519_keypair,
    load_manifest,
    render_preset_manifest,
    sign_manifest,
)
from robot_gate.microduck_thermal import (
    AMG8833_SENSOR,
    MLX90640_COLS,
    MLX90640_ROWS,
    MLX90640_SENSOR,
    MicroDuckThermalStore,
    THERMAL_FRAME_SCHEMA,
    ThermalSocketClient,
    normalize_thermal_frame,
)
from robot_gate.server import create_app
from robot_gate.telemetry import StaticBaselineProvider


def _make_signed_cell(root: Path) -> GateConfig:
    m_path = root / "ROBOT.md"
    m_path.write_text(render_preset_manifest("so-arm101"), encoding="utf-8")
    cfg = GateConfig(
        embodiment="so_arm101",
        require_signed_manifest=True,
        signing_kid="thermal-test-key",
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


def _mlx90640_grid(ambient: float = 23.0, hot_rc: tuple[int, int] = (12, 16), hot_c: float = 82.5, cold_rc: tuple[int, int] | None = None, cold_c: float = 11.0) -> list[list[float]]:
    grid = [[ambient for _ in range(MLX90640_COLS)] for _ in range(MLX90640_ROWS)]
    grid[hot_rc[0]][hot_rc[1]] = hot_c
    if cold_rc is not None:
        grid[cold_rc[0]][cold_rc[1]] = cold_c
    return grid


def test_mlx90640_ingest_status_tof_fusion_and_zero_pixel_summary(tmp_path: Path) -> None:
    cfg = _make_signed_cell(tmp_path)
    app = create_app(tmp_path, cfg, serving=True)
    client = TestClient(app)

    # 1. Before any frame arrives, GET /v1/microduck/thermal fails closed as disconnected + stale + untrustworthy
    empty = client.get("/v1/microduck/thermal")
    assert empty.status_code == 200
    ej = empty.json()
    assert ej["ok"] is True
    assert ej["connected"] is False
    assert ej["stale"] is True
    assert ej["trustworthy"] is False
    assert ej["hot_spot_detected"] is False
    assert ej["software_pl_sil_credit"] == 0
    assert ej["is_hardware_estop"] is False

    # 2. POST /v1/microduck/thermal with a real 24x32 MLX90640 hotspot + 8x8 ToF distance matrix
    tof_8x8 = [[1.20 for _ in range(8)] for _ in range(8)]
    tof_8x8[4][4] = 0.54
    tof_8x8[3][4] = 0.54
    tof_8x8[4][3] = 0.54
    tof_8x8[3][3] = 0.54
    payload = {
        "sensor": MLX90640_SENSOR,
        "qwiic_bus": "/dev/i2c-pihat",
        "i2c_addr": "0x33",
        "seq": 1,
        "at_us": 100000,
        "status": "ok",
        "grid_24x32_c": _mlx90640_grid(ambient=24.0, hot_rc=(12, 16), hot_c=84.2, cold_rc=(20, 4), cold_c=11.4),
        "tof_grid_8x8_m": tof_8x8,
        "latency_ms": 12.4,
        "source": "thermald",
    }
    post = client.post("/v1/microduck/thermal", json=payload)
    assert post.status_code == 200
    pj = post.json()
    assert pj["ok"] is True
    assert pj["schema"] == THERMAL_FRAME_SCHEMA
    assert pj["sensor"] == MLX90640_SENSOR
    assert pj["connected"] is True
    assert pj["stale"] is False
    assert pj["trustworthy"] is True
    assert pj["max_temp_c"] == pytest.approx(84.2, abs=0.1)
    assert pj["min_temp_c"] == pytest.approx(11.4, abs=0.1)
    assert pj["hot_spot_detected"] is True
    assert pj["cold_leak_detected"] is True
    assert pj["hotspot_rc"] == [12, 16]
    assert pj["fused_hotspot_dist_m"] == pytest.approx(0.54, abs=0.01)
    assert pj["pixels_included"] is False
    assert "grid_24x32_c" not in pj
    assert pj["software_pl_sil_credit"] == 0
    assert pj["is_hardware_estop"] is False

    # 3. GET /v1/microduck/thermal returns full 24x32 grid; include_grid=false returns compact <1.5 KB summary
    full = client.get("/v1/microduck/thermal")
    assert full.status_code == 200
    fj = full.json()
    assert len(fj["grid_24x32_c"]) == 24
    assert len(fj["grid_24x32_c"][0]) == 32
    assert fj["grid_24x32_c"][12][16] == pytest.approx(84.2, abs=0.1)

    compact = client.get("/v1/microduck/thermal?include_grid=false")
    assert compact.status_code == 200
    cj = compact.json()
    assert "grid_24x32_c" not in cj
    assert len(json.dumps(cj).encode("utf-8")) < 1500

    # 4. GET /v1/microduck/status embeds compact thermal telemetry
    st = client.get("/v1/microduck/status")
    assert st.status_code == 200
    sj = st.json()
    assert sj["thermal"]["connected"] is True
    assert sj["thermal"]["hot_spot_detected"] is True
    assert sj["thermal"]["max_temp_c"] == pytest.approx(84.2, abs=0.1)
    assert "grid_24x32_c" not in sj["thermal"]

    # 5. History ring captures compact summaries
    hist = client.get("/v1/microduck/thermal/history?limit=5")
    assert hist.status_code == 200
    assert len(hist.json()["frames"]) == 1
    assert hist.json()["frames"][0]["seq"] == 1


def test_thermal_fail_closed_validation_untrustworthy_staleness_and_remote_noc(tmp_path: Path) -> None:
    cfg = _make_signed_cell(tmp_path)
    app = create_app(tmp_path, cfg, serving=True)
    client = TestClient(app)

    # 1. Bad shape / NaN / missing grid with status=ok -> 422 fail closed
    assert client.post("/v1/microduck/thermal", json={"status": "ok"}).status_code == 422
    assert client.post("/v1/microduck/thermal", json={"temps_c": [22.0] * 10}).status_code == 422
    bad_grid = _mlx90640_grid()
    bad_grid[0][0] = "not-a-float"  # type: ignore[assignment]
    assert client.post("/v1/microduck/thermal", json={"grid_24x32_c": bad_grid}).status_code == 422

    # 2. Explicit I2C error frame (no pixels) is accepted and marked strictly untrustworthy
    err_post = client.post(
        "/v1/microduck/thermal",
        json={
            "sensor": MLX90640_SENSOR,
            "seq": 2,
            "status": "i2c_error",
            "unusable_reason": "NACK on /dev/i2c-pihat addr 0x33",
        },
    )
    assert err_post.status_code == 200
    ej = err_post.json()
    assert ej["trustworthy"] is False
    assert ej["hot_spot_detected"] is False
    assert "NACK" in (ej["unusable_reason"] or "")

    # 3. Remote-NOC L0_OBSERVE allows read-only GET /v1/microduck/thermal but denies POST with 403
    remote_hdr = {da.SESSION_MODE_HEADER: da.SESSION_MODE_REMOTE_NOC_OBSERVE}
    assert client.get("/v1/microduck/thermal", headers=remote_hdr).status_code == 200
    rem_post = client.post(
        "/v1/microduck/thermal",
        json={"grid_24x32_c": _mlx90640_grid()},
        headers=remote_hdr,
    )
    assert rem_post.status_code == 403
    assert rem_post.json()["code"] == da.ERR_REMOTE_ACTUATION_DENIED

    # 4. AMG8833 8x8 fallback supported natively and clamps to 0..80 C
    amg = [[24.0 for _ in range(8)] for _ in range(8)]
    amg[3][4] = 95.0
    amg_res = client.post(
        "/v1/microduck/thermal",
        json={"sensor": AMG8833_SENSOR, "seq": 5, "grid_8x8_c": amg},
    )
    assert amg_res.status_code == 200
    aj = amg_res.json()
    assert aj["sensor"] == AMG8833_SENSOR
    assert aj["max_temp_c"] == pytest.approx(80.0, abs=0.01)
    assert aj["seq_gaps"] == 2  # jumped from seq 2 -> seq 5

    # 5. Staleness TTL fails closed when frame ages out
    store = MicroDuckThermalStore(default_ttl_s=1.0)
    store.ingest({"grid_24x32_c": _mlx90640_grid(hot_c=77.0), "seq": 1}, now_mono=100.0)
    fresh = store.summary(now_mono=100.4)
    assert fresh["stale"] is False and fresh["trustworthy"] is True and fresh["hot_spot_detected"] is True
    stale = store.summary(now_mono=102.0)
    assert stale["stale"] is True
    assert stale["connected"] is False
    assert stale["trustworthy"] is False
    assert stale["hot_spot_detected"] is False


def test_thermal_never_overrides_hold_and_unix_socket_client_roundtrip(tmp_path: Path) -> None:
    cfg = _make_signed_cell(tmp_path)
    app = create_app(tmp_path, cfg, serving=True)
    client = TestClient(app)

    # Latch HOLD, then push a cool healthy MLX90640 frame -> HOLD stays strictly latched!
    assert client.post("/v1/hold", json={"reason": "test_hold_monotonic"}).status_code == 200
    cool = client.post(
        "/v1/microduck/thermal",
        json={"grid_24x32_c": _mlx90640_grid(ambient=22.0, hot_c=24.0), "seq": 1},
    )
    assert cool.status_code == 200
    st = client.get("/v1/microduck/status").json()
    assert st["held"] is True
    assert st["state"] == "held"
    assert st["thermal"]["connected"] is True

    # Real Unix domain socket NDJSON JSON-RPC 2.0 round-trip (`thermal.health`, `thermal.latest`, `thermal.stream`)
    sock_path = tmp_path / "thermald.sock"
    ready = threading.Event()

    def _mock_thermald() -> None:
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock_path))
        srv.listen(2)
        ready.set()
        try:
            conn, _ = srv.accept()
            with conn:
                buf = b""
                while True:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                    while b"\n" in buf:
                        line, buf = buf.split(b"\n", 1)
                        req = json.loads(line.decode("utf-8"))
                        rid = req.get("id")
                        method = req.get("method")
                        if method == "thermal.health":
                            resp: dict[str, Any] = {"jsonrpc": "2.0", "id": rid, "result": {"ok": True, "sensor": MLX90640_SENSOR, "seq": 7}}
                            conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                        elif method == "thermal.latest":
                            frame = normalize_thermal_frame({"grid_24x32_c": _mlx90640_grid(hot_c=71.3), "seq": 7})
                            resp = {"jsonrpc": "2.0", "id": rid, "result": frame}
                            conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                        elif method == "thermal.stream":
                            resp = {"jsonrpc": "2.0", "id": rid, "result": {"accepted": True, "sensor": MLX90640_SENSOR, "rows": 24, "cols": 32, "hz": 4}}
                            conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                            notif = {
                                "jsonrpc": "2.0",
                                "method": "thermal.frame",
                                "params": {"sensor": MLX90640_SENSOR, "seq": 8, "max_temp_c": 72.1, "status": "ok"},
                            }
                            conn.sendall((json.dumps(notif) + "\n").encode("utf-8"))
                            return
        finally:
            srv.close()

    t = threading.Thread(target=_mock_thermald, daemon=True)
    t.start()
    assert ready.wait(timeout=2.0)

    with ThermalSocketClient(str(sock_path), timeout_s=2.0) as tc:
        h = tc.health()
        assert h["ok"] is True and h["sensor"] == MLX90640_SENSOR
        lat = tc.latest()
        assert lat["max_temp_c"] == pytest.approx(71.3, abs=0.1)
        sub = tc.subscribe(hz=4)
        assert sub["accepted"] is True and sub["rows"] == 24 and sub["cols"] == 32
        notif = tc.read_notification()
        assert notif["seq"] == 8 and notif["max_temp_c"] == pytest.approx(72.1, abs=0.1)
    t.join(timeout=2.0)
