"""Routes, ports and modes: the 0.9.0 fixes from the stage 1 review (FIXLIST-gate section B).

Each test here failed on the code before its fix:

* RT2-1: allow and deny are decided on the routed path, never on a path rebuilt from Host.
* RT2-2: an empty bind host is never loopback; ``serve --host ""`` is refused.
* RT2-3, V2, RT2-11: text that cannot be encoded never breaks a HOLD or an audit row; one body
  walker answers non-finite numbers and lone surrogates with 422 before any handler.
* RT2-4: the memory export is console only and writes only under the cell's export folder.
* RT2-5: the only by-id device is chosen by itself only when it looks like a servo adapter.
* RT2-8, RT2-17: an approved promotion always reads servo health; a rehearsal says it read none.
* RT2-10, RT2-16: trust level text is ASCII digits; an explicit --port is kept; a bad
  ``serial_port`` in gate.yaml is refused.
* RT2-12, RT2-6: a linked or looped secret folder is reported and serve still starts;
  ``.robot-gate`` is created without group write.
* RT2-13, RT2-14, RT2-20: what an unauthenticated caller on the network learns.

In-process gates, temp folders and throwaway keys only. No device is opened, no socket is
bound. robot-gate is a software check (0 PL/SIL); a HOLD is not an ISO 13850 E-stop.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from fastapi.testclient import TestClient  # noqa: E402
from starlette.datastructures import URL  # noqa: E402
from starlette.requests import HTTPConnection  # noqa: E402

from robot_gate import cli  # noqa: E402
from robot_gate import server as server_mod  # noqa: E402
from robot_gate.gate import GateConfig  # noqa: E402
from robot_gate.secret_modes import linked_secret_folders, loose_secret_paths, make_private_dir  # noqa: E402
from robot_gate.serial_port import SOURCE_BY_ID, SOURCE_DEFAULT, check_config_port, choose_servo_port  # noqa: E402
from robot_gate.server import _is_loopback_host, body_problem, clean_hold_reason, create_app  # noqa: E402
from hitl_support import gate_clean_dry_run  # noqa: E402
from test_hitl_authorize import _healthy_servos, make_cell  # noqa: E402

LOOPBACK = ("127.0.0.1", 50001)
LAN = ("192.168.1.50", 50002)
TOKEN = "t" * 40
JSON = {"Content-Type": "application/json"}


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    return make_cell(tmp_path, monkeypatch)


@pytest.fixture()
def lan_gate(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    monkeypatch.setenv("GRAFT_API_TOKEN", TOKEN)
    app = create_app(cell.root, cell.cfg, bind_host="0.0.0.0")
    return SimpleNamespace(
        cell=cell,
        app=app,
        runtime=app.state.runtime,
        lan=TestClient(app, client=LAN, raise_server_exceptions=False),
        local=TestClient(app, client=LOOPBACK, raise_server_exceptions=False),
    )


def _rows(root: Path, cfg: GateConfig) -> list[dict[str, Any]]:
    path = root / cfg.audit_path
    out: list[dict[str, Any]] = []
    if path.exists():
        for ln in path.read_text(encoding="utf-8").splitlines():
            try:
                out.append(json.loads(ln))
            except ValueError:
                pass
    return out


def _fake_uvicorn(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """serve runs ``uvicorn.Server(config).run(sockets=[the socket it bound])``: record it and
    serve nothing."""
    import uvicorn

    started: list[dict[str, Any]] = []

    def fake_run(server: Any, sockets: Any = None) -> None:
        cfg = server.config
        started.append({"host": cfg.host, "port": cfg.port, "proxy_headers": cfg.proxy_headers, "sockets": sockets})
        cfg.app.state.runtime.shutdown()
        cfg.app.state.runtime.full_auto.stop_watchdog()

    monkeypatch.setattr(uvicorn.Server, "run", fake_run)
    return started


# --- RT2-1: the routed path ----------------------------------------------------------------------


def _url_from_host_header(self: Any) -> URL:
    """How older Starlette built ``request.url``: the Host header pasted in front of the path,
    unchecked. The fix must not depend on the installed Starlette checking it."""
    if not hasattr(self, "_url"):
        scope = self.scope
        host_header = next((v.decode("latin-1") for k, v in scope["headers"] if k == b"host"), None)
        url = f"{scope.get('scheme', 'http')}://{host_header}{scope['path']}"
        if scope.get("query_string"):
            url += "?" + scope["query_string"].decode()
        self._url = URL(url)
    return self._url


def test_decisions_use_the_routed_path_not_the_host_header(
    cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(HTTPConnection, "url", property(_url_from_host_header))
    monkeypatch.setenv("GRAFT_API_TOKEN", TOKEN)
    lan = TestClient(create_app(cell.root, cell.cfg, bind_host="0.0.0.0"), client=LAN)
    for path in ("/v1/console/state", "/v1/audit/tail"):
        assert lan.get(path, headers={"Host": "gate/v1/health?"}).status_code == 401, path
    r = lan.post("/api/memory/remember", json={"label": "x", "kind": "object"}, headers={"Host": "gate/v1/hold?"})
    assert r.status_code == 401
    assert lan.post("/v1/snapshot", json={}, headers={"Host": "gate/v1/hold?"}).status_code == 401
    # Loopback bind with a token: a local caller still needs it.
    local = TestClient(create_app(cell.root, cell.cfg), client=LOOPBACK)
    r = local.post("/v1/plan/dry-run", json={"kind": "bob.move", "args": {"pose": "home"}}, headers={"Host": "gate?"})
    assert r.status_code == 401


def test_the_server_extra_carries_a_starlette_floor() -> None:
    import tomllib

    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    extras = tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"]["optional-dependencies"]
    for name in ("server", "dev"):
        assert any(dep.replace(" ", "").startswith("starlette>=1.1") for dep in extras[name]), name


# --- RT2-2: an empty bind host ---------------------------------------------------------------------


def test_an_empty_bind_host_is_never_loopback() -> None:
    for host in ("", "   ", None):
        assert _is_loopback_host(host) is False, repr(host)
    for host in ("127.0.0.1", "localhost", "::1"):
        assert _is_loopback_host(host) is True


def test_serve_refuses_an_empty_host(
    cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    started = _fake_uvicorn(monkeypatch)
    for host in ("", " "):
        assert cli.main(["serve", "--dir", str(cell.root), "--host", host, "--port", "0"]) == 2
    assert started == []
    assert "--host is empty" in capsys.readouterr().err
    # The network rule applies to an app built with an empty host: a LAN read needs a token.
    lan = TestClient(create_app(cell.root, cell.cfg, bind_host=""), client=LAN)
    assert lan.get("/v1/console/state").status_code == 401


# --- RT2-3, V2, RT2-11: text and numbers in bodies -------------------------------------------------


@pytest.mark.parametrize("route", ["/v1/hold", "/v1/estop"])
def test_a_hold_with_a_lone_surrogate_reason_latches_answers_and_is_recorded(
    cell: SimpleNamespace, route: str
) -> None:
    before = len(_rows(cell.root, cell.cfg))
    body = json.dumps({"reason": "x\ud800y"}).encode()
    c = TestClient(cell.app, raise_server_exceptions=False)
    r = c.post(route, content=body, headers=JSON)
    assert r.status_code == 200, r.text
    assert r.json()["estop_latched"] is True
    assert cell.runtime.estop_latched is True
    assert cell.runtime.estop_reason == "x\ufffdy"
    events = [row["event"] for row in _rows(cell.root, cell.cfg)[before:]]
    assert "harness.estop" in events and "gate_decision.write" not in events
    assert c.get("/v1/console/state").status_code == 200
    assert c.get("/v1/status").status_code == 200
    assert cell.runtime.last_hold["audit_error"] is None


def test_a_stop_is_never_refused_by_the_body_walker(cell: SimpleNamespace) -> None:
    r = cell.client.post("/v1/hold", content=b'{"reason": "x", "n": NaN}', headers=JSON)
    assert r.status_code == 200 and r.json()["hold_latched"] is True


def test_clean_hold_reason_replaces_lone_surrogates() -> None:
    assert clean_hold_reason("a\ud800b\udfffc") == "a\ufffdb\ufffdc"
    assert clean_hold_reason("😀 ok") == "😀 ok".encode("utf-16", "surrogatepass").decode("utf-16")


def test_audit_rows_from_the_gate_can_always_be_encoded(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    rec = server_mod.append_audit_record(
        path, event="e\ud800", decision="DENY", details={"operator": "a\udc00", "k\ud800": ["\ud800"]}
    )
    assert rec["hash"]
    row = json.loads(path.read_text(encoding="utf-8").splitlines()[-1])
    assert row["details"] == {"operator": "a\ufffd", "k\ufffd": ["\ufffd"]}


BAD_BODIES = [
    ("/v1/interop/lease", b'{"action": "acquire", "zone_id": "z", "holder_robot_id": "so_arm101", "ttl_ms": 1e999}', "NON_FINITE_NUMBER"),
    ("/v1/sensors/register", b'{"sensor_id": "s1", "modality": "lidar", "freshness_ttl_ms": 1e999}', "NON_FINITE_NUMBER"),
    ("/api/memory/recall", b'{"top_k": 1e999}', "NON_FINITE_NUMBER"),
    ("/api/memory/recall", b'{"query_embedding": [NaN, 1.0]}', "NON_FINITE_NUMBER"),
    ("/v1/plan/dry-run", b'{"kind": "bob.move", "args": {"pose": "home"}, "confidence": NaN}', "NON_FINITE_NUMBER"),
    ("/v1/trust/promote", b'{"operator": "a\\ud800"}', "LONE_SURROGATE"),
    ("/v1/trust/demote", b'{"reason": "a\\ud800"}', "LONE_SURROGATE"),
    ("/v1/chat/command", b'{"message": "a\\ud800"}', "LONE_SURROGATE"),
    ("/v1/bob/move", b'{"pose": "a\\ud800"}', "LONE_SURROGATE"),
    ("/v1/bob/move", b'{"a\\udfff": 1}', "LONE_SURROGATE"),
]


@pytest.mark.parametrize("path,body,code", BAD_BODIES)
def test_the_body_walker_answers_422_before_any_handler(
    cell: SimpleNamespace, path: str, body: bytes, code: str
) -> None:
    c = TestClient(cell.app, client=LOOPBACK, raise_server_exceptions=False)
    before = len(_rows(cell.root, cell.cfg))
    r = c.post(path, content=body, headers=JSON)
    assert r.status_code == 422, (path, r.status_code, r.text)
    assert r.json()["decision"] == "DENY" and r.json()["code"] == code
    # No handler ran: nothing but (at most) a coalesced refusal row was written.
    assert {row["event"] for row in _rows(cell.root, cell.cfg)[before:]} <= {"request.body.refused"}


def test_pairing_completion_from_the_network_with_a_lone_surrogate_is_422(lan_gate: SimpleNamespace) -> None:
    r = lan_gate.lan.post("/v1/pair/complete", content=b'{"one_time_code": "a\\ud800", "kind": "phone"}', headers=JSON)
    assert r.status_code == 422 and r.json()["code"] == "LONE_SURROGATE"
    plain = lan_gate.lan.post("/v1/pair/complete", content=b'{"one_time_code": "AAAA", "kind": "phone"}', headers=JSON)
    assert plain.status_code == 401


def test_the_body_walker_runs_after_the_credential_check(lan_gate: SimpleNamespace) -> None:
    r = lan_gate.lan.post("/api/memory/recall", content=b'{"top_k": NaN}', headers=JSON)
    assert r.status_code == 401


def test_body_problem_leaves_other_bodies_to_the_route() -> None:
    for ok in (b"", b"not json", b'{"a": [1, 2.5, "\\ud83d\\ude00"]}', b"[" * 5000, b'{"n": 1' + b"0" * 5000 + b"}"):
        assert body_problem(ok) is None, ok[:20]
    assert body_problem(b'{"a": {"b": [Infinity]}}')[0] == "NON_FINITE_NUMBER"
    assert body_problem(b'{"a": -1e999}')[0] == "NON_FINITE_NUMBER"
    # Invalid UTF-8 that encodes a surrogate is a lone surrogate too.
    assert body_problem(b'{"a": "\xed\xa0\x80"}')[0] == "LONE_SURROGATE"


# --- RT2-4: the memory export --------------------------------------------------------------------


def test_the_memory_export_writes_only_under_the_cell_export_folder(
    cell: SimpleNamespace, tmp_path_factory: pytest.TempPathFactory
) -> None:
    c = TestClient(cell.app, client=LOOPBACK, raise_server_exceptions=False)
    outside = tmp_path_factory.mktemp("elsewhere") / "victim.conf"
    outside.write_text("original contents\n")
    assert c.post("/api/memory/remember", json={"label": "cup", "kind": "object"}).status_code == 200
    audit = cell.root / cell.cfg.audit_path
    audit_before = audit.read_bytes()
    for target in (str(outside), str(audit), "../../x.jsonl"):
        r = c.post("/api/memory/export", json={"out_path": target})
        assert r.status_code == 422 and r.json()["code"] == "EXPORT_PATH_NOT_ACCEPTED", r.text
    assert outside.read_text() == "original contents\n"
    assert audit.read_bytes().startswith(audit_before)
    assert c.get("/v1/audit/verify").json()["valid"] is True
    r = c.post("/api/memory/export", json={})
    assert r.status_code == 200, r.text
    out = Path(r.json()["output_path"])
    assert out.parent == cell.root.resolve() / ".robot-gate" / "memory" / "exports"
    assert out.name.startswith("export-") and out.suffix == ".jsonl"
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert stat.S_IMODE(out.parent.stat().st_mode) == 0o700
    # A second export never overwrites the first.
    second = Path(c.post("/api/memory/export", json={}).json()["output_path"])
    assert second != out and out.is_file()


def test_the_memory_export_is_console_only(lan_gate: SimpleNamespace) -> None:
    auth = {"Authorization": f"Bearer {TOKEN}"}
    r = lan_gate.lan.post("/api/memory/export", json={}, headers=auth)
    assert r.status_code == 403 and "CONSOLE_LOOPBACK_ONLY" in r.text


def test_the_memory_export_refuses_a_linked_export_folder(
    cell: SimpleNamespace, tmp_path_factory: pytest.TempPathFactory
) -> None:
    c = TestClient(cell.app, client=LOOPBACK, raise_server_exceptions=False)
    elsewhere = tmp_path_factory.mktemp("shared")
    mem = cell.root / ".robot-gate" / "memory"
    make_private_dir(mem)
    (mem / "exports").symlink_to(elsewhere)
    r = c.post("/api/memory/export", json={})
    assert r.status_code == 422 and "EXPORT_FOLDER_NOT_PRIVATE" in r.text
    assert list(elsewhere.iterdir()) == []


# --- RT2-5: the only by-id device ----------------------------------------------------------------


def _dev(tmp_path: Path, links: dict[str, str], ttys: tuple[str, ...] = ()) -> tuple[Path, Path]:
    """A temp /dev with serial/by-id links (name -> tty name) and extra tty names."""
    dev = tmp_path / "dev"
    by_id = dev / "serial" / "by-id"
    by_id.mkdir(parents=True)
    for tty in {*links.values(), *ttys}:
        (dev / tty).write_text("")
    for name, tty in links.items():
        (by_id / name).symlink_to(dev / tty)
    return dev, by_id


ARM = "usb-1a86_USB_Single_Serial_5AAF219301-if00"


def test_the_arm_adapter_alone_is_still_chosen(tmp_path: Path) -> None:
    dev, by_id = _dev(tmp_path, {ARM: "ttyACM0"})
    c = choose_servo_port(None, environ={}, by_id_dir=by_id, dev_dir=dev)
    assert (c.port, c.source, c.candidates, c.not_chosen_reason) == (str(by_id / ARM), SOURCE_BY_ID, 1, None)
    assert c.by_id == ({"path": str(by_id / ARM), "device": str(dev / "ttyACM0"), "servo_adapter": True},)


@pytest.mark.parametrize(
    "name,tty",
    [
        ("usb-u-blox_AG_-_www.u-blox.com_u-blox_GNSS_receiver-if00", "ttyACM0"),
        ("usb-Espressif_USB_JTAG_serial_debug_unit_AA:BB-if00", "ttyACM0"),
        (ARM, "ttyS0"),
    ],
)
def test_a_lone_device_that_is_not_a_servo_adapter_is_not_chosen(tmp_path: Path, name: str, tty: str) -> None:
    dev, by_id = _dev(tmp_path, {name: tty})
    c = choose_servo_port(None, environ={}, by_id_dir=by_id, dev_dir=dev)
    assert c.source == SOURCE_DEFAULT and c.port == "/dev/ttyACM0"
    assert c.candidates == 1 and c.by_id[0]["servo_adapter"] is False
    assert "does not look like a servo adapter" in (c.not_chosen_reason or "")


def test_two_links_to_one_device_count_as_one(tmp_path: Path) -> None:
    dev, by_id = _dev(tmp_path, {ARM: "ttyACM0", "usb-1a86_USB_Single_Serial_5AAF219301-if00-port0": "ttyACM0"})
    c = choose_servo_port(None, environ={}, by_id_dir=by_id, dev_dir=dev)
    assert c.candidates == 1 and c.source == SOURCE_BY_ID and c.port == str(by_id / ARM)


def test_a_second_device_without_its_own_by_id_name_stops_the_choice(tmp_path: Path) -> None:
    # Two adapters with no USB serial number share one by-id name; udev keeps one link.
    dev, by_id = _dev(tmp_path, {"usb-1a86_USB_Serial-if00-port0": "ttyUSB1"}, ttys=("ttyUSB0",))
    c = choose_servo_port(None, environ={}, by_id_dir=by_id, dev_dir=dev)
    assert c.source == SOURCE_DEFAULT and "ttyUSB0" in (c.not_chosen_reason or "")


def test_ready_reports_every_by_id_device_and_why_none_was_chosen(cell: SimpleNamespace, tmp_path: Path) -> None:
    dev, by_id = _dev(tmp_path, {"usb-u-blox_GNSS-if00": "ttyUSB0"})
    cell.runtime.servo_port_choice = choose_servo_port(None, environ={}, by_id_dir=by_id, dev_dir=dev)
    lc = cell.client.get("/v1/ready").json()["live_check"]
    # The members go-live reads keep their names and types.
    assert lc["serial_port"] == "/dev/ttyACM0" and lc["serial_port_source"] == "fallback"
    assert lc["serial_candidates"] == 1
    assert lc["serial_by_id"] == [
        {"path": str(by_id / "usb-u-blox_GNSS-if00"), "device": str(dev / "ttyUSB0"), "servo_adapter": False}
    ]
    assert "does not look like a servo adapter" in lc["serial_not_chosen_reason"]


# --- RT2-8, RT2-17: the servo read on a promotion ------------------------------------------------


def _hot(**_kw: Any) -> dict[str, Any]:
    h = _healthy_servos()
    h["servos"][0]["temp_c"] = 80.0
    h["max_temp_c"] = 80.0
    h["all_healthy"] = False
    return h


@pytest.mark.parametrize("flag", [False, 0, None])
def test_an_approved_promotion_always_reads_servo_health(
    cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, flag: Any
) -> None:
    gate_clean_dry_run(cell.client)
    reads: list[int] = []
    monkeypatch.setattr(type(cell.runtime.servo_bus), "read_all_servos", lambda self, **kw: (reads.append(1), _hot())[1])
    view = cell.cockpit.request(arm=False)
    body: dict[str, Any] = {"authorization": cell.phone.sign(view)}
    if flag is not None:
        body["check_servo_health"] = flag
    r = cell.client.post("/v1/trust/promote", json=body)
    assert r.status_code == 412, r.text
    assert "SERVO_HEALTH_PREFLIGHT_FAILED" in r.json()["error"]
    assert reads == [1]
    assert cell.runtime.trust_ladder.get(cell.runtime._active_robot_id()).level.name == "L0_OBSERVE"


def test_a_sim_only_rehearsal_says_it_read_no_servo(cell: SimpleNamespace) -> None:
    gate_clean_dry_run(cell.client)
    r = cell.client.post("/v1/trust/promote", json={"sim_only": True, "confirm_hardware_estop": True})
    assert r.status_code == 200 and r.json()["tier_changed"] is False, r.text
    assert r.json()["servo_health"] == "not_read" and r.json()["servo_preflight"] is None
    assert "read no servo" in r.json()["message"]
    row = [x for x in _rows(cell.root, cell.cfg) if x["event"] == "trust.promote.rehearsal"][-1]
    assert row["details"]["servo_health"] == "not_read"


# --- RT2-10, RT2-16: trust level text and port settings ---------------------------------------------


@pytest.mark.parametrize("raw", ["²", "L²", "١", "L١", "0" * 5000 + "1", "L1X", "0003"])
@pytest.mark.parametrize(
    "path,field",
    [("/v1/trust/promote", "target_level"), ("/v1/trust/demote", "target_level"), ("/v1/trust/request-promotion", "to_level")],
)
def test_trust_level_text_is_ascii_digits_only(cell: SimpleNamespace, path: str, field: str, raw: str) -> None:
    c = TestClient(cell.app, raise_server_exceptions=False)
    r = c.post(path, json={field: raw})
    assert r.status_code == 422, (path, raw[:10], r.status_code, r.text[:200])
    assert r.json()["decision"] == "DENY"


def test_trust_level_names_still_parse(cell: SimpleNamespace) -> None:
    for raw in ("0", "L0", "L0_OBSERVE", " l0_observe "):
        assert cell.client.post("/v1/trust/demote", json={"target_level": raw}).status_code == 200, raw


def test_an_explicit_port_is_kept_even_when_it_is_the_old_default(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dev, by_id = _dev(tmp_path, {ARM: "ttyACM3"})
    monkeypatch.delenv("BOB_SERIAL_PORT", raising=False)
    args = SimpleNamespace(port="/dev/ttyACM0", dir=str(tmp_path))
    assert cli._choose_live_probe_port(args, by_id_dir=by_id) == "/dev/ttyACM0"
    parser = cli.build_parser()
    for cmd in (["snapshot"], ["check"]):
        assert parser.parse_args(cmd).port is None


@pytest.mark.parametrize("value", [5, True, ["a"], "relative/tty", "ttyACM0"])
def test_a_bad_serial_port_in_gate_yaml_is_refused(
    cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, capsys: Any, value: Any
) -> None:
    import yaml

    gate_yaml = cell.root / "gate.yaml"
    data = yaml.safe_load(gate_yaml.read_text())
    data["serial_port"] = value
    gate_yaml.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(ValueError, match="serial_port"):
        GateConfig.load(gate_yaml)
    with pytest.raises(ValueError):
        choose_servo_port(value, environ={})
    started = _fake_uvicorn(monkeypatch)
    assert cli.main(["serve", "--dir", str(cell.root), "--port", "0"]) == 2
    assert started == [] and "serial_port" in capsys.readouterr().err


def test_good_serial_port_values_still_load() -> None:
    assert check_config_port(None) is None
    assert check_config_port("  ") is None
    assert check_config_port(" /dev/serial/by-id/usb-x ") == "/dev/serial/by-id/usb-x"


# --- RT2-12, RT2-6: secret folders -----------------------------------------------------------------


def test_a_symlink_loop_at_a_secret_folder_is_reported_and_serve_starts(
    cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    keys = cell.root / ".robot-gate" / "keys"
    moved = cell.root / ".robot-gate" / "keys.real"
    keys.rename(moved)
    keys.symlink_to(keys)
    monkeypatch.setenv("GRAFT_SIGNING_KEY_PATH", str(moved / "robot_gate.key.json"))
    started = _fake_uvicorn(monkeypatch)
    rc = cli.main(["serve", "--dir", str(cell.root), "--port", "0"])
    err = capsys.readouterr().err
    assert rc == 0 and len(started) == 1, err
    assert any("points back to itself" in ln for ln in err.splitlines() if ln.startswith("WARNING:")), err
    found = linked_secret_folders(cell.root, cell.cfg)
    assert [f.path for f in found] == [keys] and found[0].loop is True


def test_a_linked_secret_folder_is_reported(
    cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, capsys: Any, tmp_path_factory: pytest.TempPathFactory
) -> None:
    shared = tmp_path_factory.mktemp("shared")
    os.chmod(shared, 0o777)
    tls = cell.root / ".robot-gate" / "tls"
    assert not tls.exists()
    tls.symlink_to(shared)
    found = linked_secret_folders(cell.root, cell.cfg)
    assert [(f.path, f.loop) for f in found] == [(tls, False)]
    assert str(shared) in found[0].message()
    # The link is kept as it is, not silently replaced or followed into a chmod.
    assert make_private_dir(tls).is_symlink()
    assert stat.S_IMODE(shared.stat().st_mode) == 0o777
    started = _fake_uvicorn(monkeypatch)
    assert cli.main(["serve", "--dir", str(cell.root), "--port", "0"]) == 0 and started
    err = capsys.readouterr().err
    assert any(str(tls) in ln and "symbolic link" in ln for ln in err.splitlines() if ln.startswith("WARNING:")), err


def test_the_state_folder_is_created_without_group_write_whatever_the_umask(tmp_path: Path) -> None:
    old = os.umask(0o002)
    try:
        make_private_dir(tmp_path / "a" / ".robot-gate" / "keys")
        (tmp_path / "b").mkdir()
        server_mod.RobotGateRuntime(tmp_path / "b", GateConfig())
    finally:
        os.umask(old)
    for state in (tmp_path / "a" / ".robot-gate", tmp_path / "b" / ".robot-gate"):
        assert stat.S_IMODE(state.stat().st_mode) & 0o022 == 0, oct(state.stat().st_mode)
    assert stat.S_IMODE((tmp_path / "a" / ".robot-gate" / "keys").stat().st_mode) == 0o700
    assert [p for p in loose_secret_paths(tmp_path / "a") if p.path.name == ".robot-gate"] == []


# --- RT2-13, RT2-14, RT2-20: what the network learns ---------------------------------------------


def test_health_tells_an_unauthenticated_network_caller_only_ok_version_and_the_latch(
    lan_gate: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    probes: list[int] = []
    real = lan_gate.runtime._watchdog_status
    monkeypatch.setattr(lan_gate.runtime, "_watchdog_status", lambda: (probes.append(1), real())[1])
    short = lan_gate.lan.get("/v1/health")
    assert short.status_code == 200
    assert short.json() == {"ok": True, "version": server_mod.__version__, "estop_latched": False}
    assert probes == []
    for creds in ({"Authorization": "Bearer wrong"}, {"Authorization": "Bearer rgd_unknown"}):
        assert set(lan_gate.lan.get("/v1/health", headers=creds).json()) == {"ok", "version", "estop_latched"}
    full = lan_gate.lan.get("/v1/health", headers={"Authorization": f"Bearer {TOKEN}"}).json()
    assert {"workspace", "mode", "watchdog"} <= set(full)
    _rec, watch = lan_gate.runtime.device_bearers.issue(label="watch", kind="watch")
    assert "workspace" in lan_gate.lan.get("/v1/health", headers={"Authorization": f"Bearer {watch}"}).json()
    # A caller on this machine (the phone link, the commands) keeps the full answer.
    assert lan_gate.local.get("/v1/health").json()["workspace"] == str(lan_gate.runtime.root)
    lan_gate.local.post("/v1/hold", json={"reason": "test"})
    assert lan_gate.lan.get("/v1/health").json()["estop_latched"] is True


def test_a_preflight_without_an_origin_needs_a_credential(lan_gate: SimpleNamespace) -> None:
    acrm = {"Access-Control-Request-Method": "GET"}
    for path in ("/v1/console/state", "/v1/no/such/route"):
        assert lan_gate.lan.options(path, headers=acrm).status_code == 401, path
    pre = lan_gate.lan.options("/v1/status", headers={**acrm, "Origin": "https://hearaura.app"})
    assert pre.status_code == 200


def test_the_api_docs_pages_are_off(cell: SimpleNamespace) -> None:
    c = TestClient(cell.app, client=LOOPBACK)
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert c.get(path).status_code == 404, path
