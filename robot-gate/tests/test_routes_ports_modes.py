"""Routes, ports and modes (robot-gate 0.9.0, stage 2).

* A promotion reads servos only after its signed AUTHORIZE is accepted, and only on the
  configured port; without one it never reads a servo or opens a device.
* One configured servo port, chosen at start; a request naming any other port is refused on
  every route that takes one, at the bus's own choke point too.
* Release, E-stop clear and interop peers answer only a caller on this machine, decided from
  the request's socket peer.
* On a network bind, a caller from another machine needs a credential for every request, GETs
  and /api/ included, except the stop routes, pairing completion and health.
* Secret folders are created 0700; serve warns about loose ones; a helper lists them.
* Non-finite numbers, long or control-character HOLD reasons and unknown robot ids are refused
  or cleaned, never a 500 and never a new trust record.

In-process gates, temp folders and throwaway keys only. No device is opened: the conftest guard
refuses /dev/tty* and /dev/serial*, and the by-id folders here are temp folders of symlinks.
robot-gate is a software check (0 PL/SIL); a HOLD is not an ISO 13850 E-stop.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

rh = pytest.importorskip("rcan.hitl")

from fastapi.testclient import TestClient  # noqa: E402

from robot_gate import cli  # noqa: E402
from robot_gate import server as server_mod  # noqa: E402
from robot_gate.gate import GateConfig  # noqa: E402
from robot_gate.secret_modes import loose_secret_paths, make_private_dir  # noqa: E402
from robot_gate.serial_port import (  # noqa: E402
    SOURCE_BY_ID,
    SOURCE_DEFAULT,
    SOURCE_ENV,
    SOURCE_GATE_YAML,
    choose_servo_port,
)
from robot_gate.server import (  # noqa: E402
    PORT_NOT_CONFIGURED,
    FeetechSTS3215Bus,
    PortNotConfigured,
    _peer_is_loopback,
    _resolve_clear_token,
    clean_hold_reason,
    create_app,
)
from hitl_support import gate_clean_dry_run  # noqa: E402
from test_hitl_authorize import _healthy_servos, make_cell  # noqa: E402

LOOPBACK = ("127.0.0.1", 50001)
LAN = ("192.168.1.50", 50002)
TOKEN = "t" * 40
OTHER_PORT = "/dev/pts/0"

# The real bus read, kept before make_cell replaces it on the class with a canned answer.
_REAL_READ_ALL = FeetechSTS3215Bus.read_all_servos


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    return make_cell(tmp_path, monkeypatch)


def _rows(root: Path, cfg: GateConfig) -> list[dict[str, Any]]:
    path = root / cfg.audit_path
    out: list[dict[str, Any]] = []
    if not path.exists():
        return out
    for ln in path.read_text(encoding="utf-8").splitlines():
        try:
            out.append(json.loads(ln))
        except ValueError:
            pass
    return out


class RecordingBus(FeetechSTS3215Bus):
    """A bus that records every read and every device open, and never opens anything."""

    def __init__(self, **kw: Any) -> None:
        super().__init__(**kw)
        self.reads: list[dict[str, Any]] = []
        self.opens: list[str] = []

    def _open_port(self, port: str) -> int:
        self.opens.append(port)
        raise PermissionError("tests open no device")

    def read_all_servos(self, *, port: Any = None, **kw: Any) -> dict[str, Any]:
        resolved = self.resolve_port(port)
        self.reads.append({"asked": port, "resolved": resolved})
        return _healthy_servos()


# --- 1. promotion ------------------------------------------------------------------------------


def test_unsigned_promotion_reads_no_servo_and_opens_no_device(cell: SimpleNamespace) -> None:
    bus = RecordingBus(default_port="/nonexistent/robot-gate-test-serial")
    cell.runtime.servo_bus = bus
    cell.runtime.latest_servo_telemetry = None
    for body in (
        {"check_servo_health": True},
        {"confirm_hardware_estop": True, "operator_override_for_bench_test": True},
        {"hardware_estop_verified": True},
    ):
        r = cell.client.post("/v1/trust/promote", json=body)
        assert r.status_code == 403, r.json()
        assert r.json()["decision"] == "DENY"
        assert r.json()["code"] == "HITL_AUTHORIZATION_REQUIRED"
    # Telemetry from an earlier read used to trigger a read too.
    cell.runtime.latest_servo_telemetry = _healthy_servos()
    assert cell.client.post("/v1/trust/promote", json={}).status_code == 403
    assert bus.reads == [] and bus.opens == []


def test_sim_only_rehearsal_never_reads_the_bus(cell: SimpleNamespace) -> None:
    bus = RecordingBus(default_port="/nonexistent/robot-gate-test-serial")
    cell.runtime.servo_bus = bus
    gate_clean_dry_run(cell.client)
    r = cell.client.post(
        "/v1/trust/promote", json={"sim_only": True, "confirm_hardware_estop": True, "check_servo_health": True}
    )
    assert r.status_code == 200 and r.json()["tier_changed"] is False, r.json()
    assert r.json()["servo_preflight"] is None
    assert bus.reads == [] and bus.opens == []


def test_signed_promotion_reads_servos_once_on_the_configured_port(cell: SimpleNamespace) -> None:
    bus = RecordingBus(default_port="/nonexistent/robot-gate-test-serial")
    cell.runtime.servo_bus = bus
    gate_clean_dry_run(cell.client)
    prom = cell.cockpit.promote()
    assert prom.status_code == 200, prom.json()
    assert prom.json()["hitl_authorized"] is True
    assert bus.reads == [{"asked": None, "resolved": "/nonexistent/robot-gate-test-serial"}]
    assert bus.opens == []


# --- 2. one serial port ------------------------------------------------------------------------


def _by_id(tmp_path: Path, names: list[str]) -> tuple[Path, dict[str, Path]]:
    """A temp stand-in for /dev/serial/by-id: symlinks to temp files standing in for ttys."""
    dev = tmp_path / "dev"
    by_id = dev / "serial" / "by-id"
    by_id.mkdir(parents=True)
    ttys: dict[str, Path] = {}
    for i, name in enumerate(names):
        # Named like a real USB serial device, so the "looks like a servo adapter" rule applies.
        tty = dev / f"ttyACM{i}"
        tty.write_text("")
        (by_id / name).symlink_to(tty)
        ttys[name] = tty
    return by_id, ttys


def test_port_order_gate_yaml_then_env_then_single_by_id_then_default(tmp_path: Path) -> None:
    by_id, ttys = _by_id(tmp_path, ["usb-1a86_USB_Single_Serial_ARM-if00"])
    link = str(by_id / "usb-1a86_USB_Single_Serial_ARM-if00")
    env = {"BOB_SERIAL_PORT": "/dev/ttyENV"}

    c = choose_servo_port("/dev/ttyYAML", environ=env, by_id_dir=by_id)
    assert (c.port, c.source) == ("/dev/ttyYAML", SOURCE_GATE_YAML)
    c = choose_servo_port(None, environ=env, by_id_dir=by_id)
    assert (c.port, c.source) == ("/dev/ttyENV", SOURCE_ENV)
    c = choose_servo_port(None, environ={}, by_id_dir=by_id)
    assert (c.port, c.source) == (link, SOURCE_BY_ID)
    empty = tmp_path / "none"
    c = choose_servo_port(None, environ={}, by_id_dir=empty)
    assert (c.port, c.source) == ("/dev/ttyACM0", SOURCE_DEFAULT)
    # Two devices: no guess, the default stays.
    two, _ = _by_id(tmp_path / "two", ["usb-a", "usb-b"])
    assert choose_servo_port(None, environ={}, by_id_dir=two).source == SOURCE_DEFAULT


def test_by_id_name_is_preferred_when_it_names_the_same_device(tmp_path: Path) -> None:
    by_id, ttys = _by_id(tmp_path, ["usb-arm-if00", "usb-other-if00"])
    tty = str(ttys["usb-arm-if00"])
    c = choose_servo_port(tty, environ={}, by_id_dir=by_id)
    assert c.port == str(by_id / "usb-arm-if00")
    assert tty in c.aliases
    # The bus accepts the tty name it had at start, and nothing else.
    bus = FeetechSTS3215Bus(default_port=c.port, port_aliases=c.aliases)
    assert bus.resolve_port(tty) == c.port
    assert bus.resolve_port(c.port) == c.port
    with pytest.raises(PortNotConfigured):
        bus.resolve_port(str(ttys["usb-other-if00"]))


def test_gate_yaml_serial_port_is_the_gate_port_and_older_files_still_load(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cell = make_cell(tmp_path, monkeypatch)
    gate_yaml = cell.root / "gate.yaml"
    data = json.loads(json.dumps(__import__("yaml").safe_load(gate_yaml.read_text())))
    assert "serial_port" not in data, "an unset key stays out of gate.yaml"
    data["serial_port"] = "/nonexistent/by-id/usb-arm"
    data["a_key_from_a_newer_gate"] = 1
    gate_yaml.write_text(__import__("yaml").safe_dump(data), encoding="utf-8")
    cfg = GateConfig.load(gate_yaml)
    assert cfg.serial_port == "/nonexistent/by-id/usb-arm"
    app = create_app(cell.root, cfg)
    assert app.state.runtime.servo_bus.default_port == "/nonexistent/by-id/usb-arm"
    assert app.state.runtime.servo_bus.port_source == SOURCE_GATE_YAML


def test_bus_refuses_another_port_before_looking_at_it(monkeypatch: pytest.MonkeyPatch) -> None:
    bus = FeetechSTS3215Bus(default_port="/nonexistent/robot-gate-test-serial")
    opened: list[str] = []
    looked: list[str] = []
    monkeypatch.setattr(FeetechSTS3215Bus, "_open_port", lambda self, p: opened.append(p) or 1 / 0)
    real_exists = server_mod.Path.exists

    def spy_exists(self: Path, *a: Any, **k: Any) -> bool:
        looked.append(str(self))
        return real_exists(self, *a, **k)

    monkeypatch.setattr(server_mod.Path, "exists", spy_exists)
    res = _REAL_READ_ALL(bus, port=OTHER_PORT)
    assert res["code"] == PORT_NOT_CONFIGURED and res["error"].startswith(PORT_NOT_CONFIGURED)
    assert res["port_exists"] is None and res["connected"] is False
    for bad in (OTHER_PORT, "../../etc/passwd", 5, ["/dev/pts/0"]):
        with pytest.raises(PortNotConfigured):
            bus.resolve_port(bad)
    with pytest.raises(PortNotConfigured):
        bus.write_arm_goal_positions(joints_deg={"shoulder_pan": 0.0}, port=OTHER_PORT)
    with pytest.raises(PortNotConfigured):
        bus.write_gripper_goal_position(target_steps=2048, port=OTHER_PORT)
    assert opened == []
    assert OTHER_PORT not in looked
    # Empty and the configured name are the configured port.
    assert bus.resolve_port(None) == bus.resolve_port("") == bus.resolve_port(bus.default_port)


def test_every_route_that_takes_a_port_refuses_another(cell: SimpleNamespace) -> None:
    bus = RecordingBus(default_port="/nonexistent/robot-gate-test-serial")
    cell.runtime.servo_bus = bus
    c = cell.client
    before = len(_rows(cell.root, cell.cfg))
    replies = {
        "servos.read": c.get("/v1/servos/read", params={"port": OTHER_PORT}),
        "trust.promote": c.post("/v1/trust/promote", json={"check_servo_health": True, "port": OTHER_PORT}),
        "bob.move": c.post("/v1/bob/move", json={"pose": "ready", "port": OTHER_PORT}),
        "gripper": c.post("/v1/gripper/command", json={"action": "open", "port": OTHER_PORT}),
        "check": c.post("/v1/check", json={"live": True, "port": OTHER_PORT}),
        "snapshot": c.post("/v1/snapshot", json={"live": True, "port": OTHER_PORT}),
    }
    for name, r in replies.items():
        assert r.status_code == 400, (name, r.status_code, r.text)
        body = r.json()
        text = body.get("error") or body.get("reason") or ""
        assert PORT_NOT_CONFIGURED in text, (name, body)
    dry = c.post("/v1/plan/dry-run", json={"kind": "bob.move", "args": {"pose": "ready", "port": OTHER_PORT}})
    assert dry.json()["approved"] is False
    assert dry.json()["verdict"]["code"] == PORT_NOT_CONFIGURED
    assert bus.reads == [] and bus.opens == []
    # The configured port and no port still work.
    ok = c.get("/v1/servos/read", params={"port": "/nonexistent/robot-gate-test-serial"})
    assert ok.status_code == 200 and ok.json()["connected"] is True
    assert c.get("/v1/servos/read").status_code == 200
    assert len(bus.reads) == 2
    new_events = [r["event"] for r in _rows(cell.root, cell.cfg)[before:]]
    assert "servos.read" in new_events and new_events.count("servos.snapshot") == 0


def test_servo_read_get_never_writes_the_baseline(cell: SimpleNamespace) -> None:
    profile = cell.root / cell.cfg.hardware_profile_path
    before = profile.read_bytes()
    r = cell.client.get("/v1/servos/read", params={"save_baseline": "true"})
    assert r.status_code == 400 and r.json()["code"] == "BASELINE_NEEDS_POST"
    assert profile.read_bytes() == before
    assert all(row["event"] != "servos.snapshot" for row in _rows(cell.root, cell.cfg))
    # The baseline is a POST, which the console and the CLI already use.
    snap = cell.client.post("/v1/snapshot", json={"live": True})
    assert snap.status_code == 200, snap.text
    assert profile.read_bytes() != before


def test_cli_live_check_names_the_gate_port(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
    arm = "usb-1a86_USB_Single_Serial_ARM-if00"
    by_id, _ = _by_id(tmp_path, [arm])
    cell_dir = tmp_path / "cell"
    cell_dir.mkdir()
    monkeypatch.delenv("BOB_SERIAL_PORT", raising=False)
    args = SimpleNamespace(port=None, dir=str(cell_dir))
    assert cli._choose_live_probe_port(args, by_id_dir=by_id) == str(by_id / arm)
    assert "the only device in /dev/serial/by-id" in capsys.readouterr().out
    GateConfig(serial_port="/nonexistent/from-yaml").save(cell_dir / "gate.yaml")
    args = SimpleNamespace(port=None, dir=str(cell_dir))
    assert cli._choose_live_probe_port(args, by_id_dir=by_id) == "/nonexistent/from-yaml"
    assert "gate.yaml serial_port" in capsys.readouterr().out
    (cell_dir / "gate.yaml").unlink()
    args = SimpleNamespace(port=None, dir=str(cell_dir))
    assert cli._choose_live_probe_port(args, by_id_dir=tmp_path / "none") == "/dev/ttyACM0"
    assert 'set "serial_port" in gate.yaml' in capsys.readouterr().out
    args = SimpleNamespace(port="/dev/ttyUSB3", dir=str(cell_dir))
    assert cli._choose_live_probe_port(args, by_id_dir=by_id) == "/dev/ttyUSB3"


# --- 3. console-only routes --------------------------------------------------------------------


def _commission(clear: str) -> tuple[dict[str, Any], dict[str, str]]:
    body = {"tier": "commission", "operator": "craig", "physical_estop_verified": True}
    return body, {"X-Graft-Clear-Token": clear}


def test_release_clear_and_peers_answer_only_a_caller_on_this_machine(cell: SimpleNamespace) -> None:
    clear = _resolve_clear_token(cell.app.state)
    body, hdrs = _commission(clear)
    lan = TestClient(cell.app, client=LAN)
    local = TestClient(cell.app, client=LOOPBACK)
    assert local.post("/v1/hold", json={"reason": "test"}).status_code == 200
    for path in ("/v1/release", "/v1/estop/clear"):
        r = lan.post(path, json=body, headers=hdrs)
        assert r.status_code == 403 and "CONSOLE_LOOPBACK_ONLY" in r.json()["detail"], r.text
        # A forwarded-for header is not the caller.
        r = lan.post(path, json=body, headers={**hdrs, "X-Forwarded-For": "127.0.0.1", "Forwarded": "for=127.0.0.1"})
        assert r.status_code == 403
    assert cell.runtime.estop_latched is True
    r = lan.post("/v1/interop/peers", json={"peer_id": "x"}, headers=hdrs)
    assert r.status_code == 403 and "CONSOLE_LOOPBACK_ONLY" in r.json()["detail"]
    # At the console it still works.
    assert local.post("/v1/release", json=body, headers=hdrs).status_code == 200
    assert cell.runtime.estop_latched is False


def test_loopback_is_the_peer_address_only() -> None:
    for host in ("127.0.0.1", "127.0.1.1", "::1", "::ffff:127.0.0.1"):
        assert _peer_is_loopback(host), host
    for host in (None, "", "testclient", "localhost", "192.168.1.50", "::ffff:192.168.1.50", "0.0.0.0"):
        assert not _peer_is_loopback(host), host


def test_serve_runs_uvicorn_without_proxy_headers(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    import uvicorn

    seen: dict[str, Any] = {}

    def fake_run(server: Any, sockets: Any = None) -> None:
        cfg = server.config
        seen.update({"host": cfg.host, "port": cfg.port, "proxy_headers": cfg.proxy_headers, "sockets": sockets})
        cfg.app.state.runtime.shutdown()
        cfg.app.state.runtime.full_auto.stop_watchdog()

    monkeypatch.setattr(uvicorn.Server, "run", fake_run)
    assert cli.main(["serve", "--dir", str(cell.root), "--port", "0"]) == 0
    assert seen["proxy_headers"] is False
    assert seen["host"] == "127.0.0.1"


# --- 4. network bind ---------------------------------------------------------------------------


@pytest.fixture()
def lan_gate(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    monkeypatch.setenv("GRAFT_API_TOKEN", TOKEN)
    app = create_app(cell.root, cell.cfg, bind_host="0.0.0.0")
    return SimpleNamespace(
        cell=cell,
        app=app,
        runtime=app.state.runtime,
        lan=TestClient(app, client=LAN),
        local=TestClient(app, client=LOOPBACK),
    )


READ_PATHS = ("/", "/v1/status", "/v1/console/state", "/v1/servos/read", "/v1/audit/receipts", "/v1/pending", "/api/memory")


def test_network_bind_needs_a_credential_for_every_remote_request(lan_gate: SimpleNamespace) -> None:
    lan = lan_gate.lan
    for path in READ_PATHS:
        assert lan.get(path).status_code == 401, path
        assert lan.get(path, headers={"Authorization": "Bearer wrong"}).status_code == 401, path
    assert lan.post("/api/memory/remember", json={"label": "x"}).status_code == 401
    assert lan.post("/api/memory/recall", json={}).status_code == 401
    # Open to anyone: health, the stops, pairing completion.
    assert lan.get("/v1/health").status_code == 200
    hold = lan.post("/v1/hold", json={"reason": "from the lan"})
    assert hold.status_code == 200 and hold.json()["hold_latched"] is True
    pc = lan.post("/v1/pair/complete", json={"one_time_code": "000000"})
    assert "GRAFT_API_TOKEN" not in pc.text and "UNAUTHORIZED: valid" not in pc.text, pc.text
    # A CORS preflight runs no route and needs no credential.
    pre = lan.options(
        "/v1/status",
        headers={"Origin": "https://hearaura.app", "Access-Control-Request-Method": "GET"},
    )
    assert pre.status_code != 401
    # With the token, reads work.
    auth = {"Authorization": f"Bearer {TOKEN}"}
    assert lan.get("/v1/status", headers=auth).status_code == 200
    assert lan.get("/v1/console/state", headers=auth).status_code == 200


def test_network_bind_device_bearer_needs_the_route_scope(lan_gate: SimpleNamespace) -> None:
    _rec, watch = lan_gate.runtime.device_bearers.issue(label="watch", kind="watch")
    hdr = {"Authorization": f"Bearer {watch}"}
    assert lan_gate.lan.get("/v1/status", headers=hdr).status_code == 200
    assert lan_gate.lan.post("/v1/plan/dry-run", json={}, headers=hdr).status_code == 403
    assert lan_gate.lan.post("/api/memory/remember", json={}, headers=hdr).status_code == 403
    assert lan_gate.lan.get("/v1/status", headers={"Authorization": "Bearer rgd_unknown"}).status_code == 401


def test_network_bind_loopback_caller_is_unchanged(lan_gate: SimpleNamespace) -> None:
    for path in READ_PATHS:
        assert lan_gate.local.get(path).status_code == 200, path
    # A configured token is still needed for local mutating routes, as on a loopback bind.
    assert lan_gate.local.post("/v1/plan/dry-run", json={}).status_code == 401


def test_network_bind_without_a_token_refuses_remote_reads(cell: SimpleNamespace) -> None:
    app = create_app(cell.root, cell.cfg, bind_host="0.0.0.0")
    lan = TestClient(app, client=LAN)
    r = lan.get("/v1/status")
    assert r.status_code == 401 and "GRAFT_API_TOKEN_REQUIRED" in r.json()["detail"]
    assert lan.get("/v1/health").status_code == 200


def test_refused_remote_reads_write_coalesced_rows(lan_gate: SimpleNamespace) -> None:
    cell = lan_gate.cell
    before = len(_rows(cell.root, cell.cfg))
    for _ in range(30):
        assert lan_gate.lan.get("/v1/status").status_code == 401
    new = [r for r in _rows(cell.root, cell.cfg)[before:] if r["event"] == "remote.denied"]
    assert len(new) == 1


def test_loopback_bind_is_unchanged_for_reads(cell: SimpleNamespace) -> None:
    # The default TestClient peer is not an address; a loopback bind never asks for one.
    for path in READ_PATHS:
        assert cell.client.get(path).status_code == 200, path


def test_api_routes_follow_the_v1_token_rule(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GRAFT_API_TOKEN", TOKEN)
    app = create_app(cell.root, cell.cfg)
    local = TestClient(app, client=LOOPBACK)
    assert local.post("/api/memory/recall", json={}).status_code == 401
    assert local.post("/api/memory/recall", json={}, headers={"Authorization": f"Bearer {TOKEN}"}).status_code != 401
    assert local.get("/api/memory").status_code == 200


# --- 5. folder modes ---------------------------------------------------------------------------


def test_new_secret_folders_are_private_whatever_the_umask(tmp_path: Path) -> None:
    from robot_gate import pqsig
    from robot_gate.cell_memory import init_cell_memory
    from robot_gate.device_auth import ensure_self_signed_cert

    old = os.umask(0)
    try:
        keys = tmp_path / ".robot-gate" / "keys"
        pqsig.generate_keypair_files(keys / "robot_gate.key.json", keys / "robot_gate.pub.json")
        ensure_self_signed_cert(tmp_path / ".robot-gate" / "tls")
        init_cell_memory(tmp_path)
    finally:
        os.umask(old)
    for rel in (".robot-gate/keys", ".robot-gate/tls", ".robot-gate/memory"):
        assert stat.S_IMODE((tmp_path / rel).stat().st_mode) == 0o700, rel
    assert stat.S_IMODE((keys / "robot_gate.key.json").stat().st_mode) == 0o600
    # An existing folder is reported, not silently changed.
    loose = tmp_path / "loose"
    loose.mkdir(mode=0o755)
    os.chmod(loose, 0o755)
    make_private_dir(loose)
    assert stat.S_IMODE(loose.stat().st_mode) == 0o755


def test_loose_secret_paths_reports_folders_and_files_with_the_fix(cell: SimpleNamespace) -> None:
    root = cell.root
    assert loose_secret_paths(root, cell.cfg) == [] or all(
        p.path.name == ".robot-gate" for p in loose_secret_paths(root, cell.cfg)
    )
    keys = root / ".robot-gate" / "keys"
    os.chmod(root / ".robot-gate", 0o775)
    os.chmod(keys, 0o1777)  # the sticky bit is no excuse
    key_file = keys / "robot_gate.key.json"
    os.chmod(key_file, 0o644)
    found = {p.path: p for p in loose_secret_paths(root, cell.cfg)}
    assert found[keys].kind == "folder" and found[keys].fix == f"chmod 700 {keys}"
    assert found[root / ".robot-gate"].fix == f"chmod go-w {root / '.robot-gate'}"
    assert found[key_file].kind == "file" and found[key_file].fix == f"chmod 600 {key_file}"
    assert "mode 1777" in found[keys].message()
    os.chmod(key_file, 0o600)
    os.chmod(keys, 0o700)
    os.chmod(root / ".robot-gate", 0o755)
    assert loose_secret_paths(root, cell.cfg) == []


def test_serve_warns_about_a_loose_key_folder_and_still_starts(
    cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    import uvicorn

    keys = cell.root / ".robot-gate" / "keys"
    os.chmod(keys, 0o777)
    started: list[bool] = []

    def fake_run(server: Any, sockets: Any = None) -> None:
        started.append(True)
        server.config.app.state.runtime.shutdown()
        server.config.app.state.runtime.full_auto.stop_watchdog()

    monkeypatch.setattr(uvicorn.Server, "run", fake_run)
    try:
        assert cli.main(["serve", "--dir", str(cell.root), "--port", "0"]) == 0
    finally:
        os.chmod(keys, 0o700)
    err = capsys.readouterr().err
    lines = [ln for ln in err.splitlines() if ln.startswith("WARNING:") and str(keys) in ln]
    assert len(lines) == 1 and f"chmod 700 {keys}" in lines[0], err
    assert started == [True]


# --- 6. small ones -----------------------------------------------------------------------------


@pytest.mark.parametrize("raw", ["1e999", "-1e999", "NaN", "Infinity", "2.5", "true", "\"L9\"", "\"x\""])
@pytest.mark.parametrize(
    "path,field",
    [
        ("/v1/trust/promote", "target_level"),
        ("/v1/trust/demote", "target_level"),
        ("/v1/trust/request-promotion", "to_level"),
    ],
)
def test_bad_numbers_are_refused_with_422(cell: SimpleNamespace, path: str, field: str, raw: str) -> None:
    r = cell.client.post(path, content=f'{{"{field}": {raw}}}', headers={"Content-Type": "application/json"})
    assert r.status_code == 422, (path, raw, r.status_code, r.text)
    assert r.json()["decision"] == "DENY"


def test_hold_reason_is_capped_and_has_no_control_characters(cell: SimpleNamespace) -> None:
    nasty = "line one\nline two\r\x1b[31m red ‮ reversed\x00 " + "x" * 5000
    r = cell.client.post("/v1/hold", json={"reason": nasty})
    assert r.status_code == 200
    stored = cell.runtime.estop_reason
    assert stored is not None and len(stored) <= server_mod.HOLD_REASON_MAX_CHARS
    assert stored.startswith("line one line two [31m red reversed")
    assert not any(ord(ch) < 32 or ch in "‮\x7f" for ch in stored)
    shown = cell.client.get("/v1/console/state").json()
    assert nasty not in json.dumps(shown)
    row = [x for x in _rows(cell.root, cell.cfg) if x["event"] == "harness.estop"][-1]
    assert "\n" not in json.dumps(row["details"]).replace("\\n", "\n").split("reason", 1)[-1][:200]
    assert clean_hold_reason("   ", "fallback") == "fallback"
    assert clean_hold_reason(None, "fallback") == "fallback"
    # Software HOLD from code paths keeps plain reasons as they are.
    assert clean_hold_reason("phone_hold:dev-1") == "phone_hold:dev-1"


def test_robot_id_from_a_body_never_creates_a_trust_record(cell: SimpleNamespace) -> None:
    ladder = cell.runtime.trust_ladder
    before = set(ladder.robots)
    for path in ("/v1/trust/promote", "/v1/trust/demote"):
        r = cell.client.post(path, json={"robot_id": "made-up-robot-123", "target_level": 0})
        assert r.status_code == 404 and r.json()["code"] == "UNKNOWN_ROBOT_ID", r.text
        r = cell.client.post(path, json={"robot_id": {"x": 1}})
        assert r.status_code == 422
    assert set(ladder.robots) == before
    trust_file = cell.root / ".robot-gate" / "trust_ladder.json"
    if trust_file.exists():
        assert "made-up-robot-123" not in trust_file.read_text()
    # This cell's own id is accepted.
    own = cell.runtime._active_robot_id()
    assert cell.client.post("/v1/trust/demote", json={"robot_id": own, "target_level": 0}).status_code == 200


@pytest.mark.parametrize(
    "body",
    ['{"target_xyz_m": [1e999, 0, 0]}', '{"target_xyz_m": [0.1, 0, 0.1], "force_n": NaN}', '{"target_xyz_m": [0.1, 0, 0.1], "velocity_mps": -Infinity}'],
)
def test_invoke_refuses_non_finite_numbers_with_422(cell: SimpleNamespace, body: str) -> None:
    r = cell.client.post("/v1/invoke", content=body, headers={"Content-Type": "application/json"})
    assert r.status_code == 422, r.text
