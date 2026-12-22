"""Tests for `robot-gate phone on|off|status|list|remove` (robot_gate.phone_cli) and its helpers.

systemctl and loginctl are always faked (tests/conftest.py refuses the real ones); the home and
config folders are temporary; the gate is a mock on a random loopback port.
"""

from __future__ import annotations

import io
import ipaddress
import json
import os
import re
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from phone_link_support import CLEAR, MockGate

from robot_gate import phone_cli
from robot_gate import phone_link as pl

#: A made-up fingerprint of a confirmed approver key (what a record made by 0.9.0 carries).
KEY_FP = "ab12" * 16

UNIT = phone_cli.UNIT_NAME


@pytest.fixture(autouse=True)
def _never_undumpable(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """prctl(PR_SET_DUMPABLE, 0) must never run inside the test process (it makes /proc/self
    root-owned). The person-only helper calls this stand-in, which only counts."""
    calls: list[int] = []
    monkeypatch.setattr(phone_cli, "make_undumpable", lambda: calls.append(1) or True)
    monkeypatch.setattr(phone_cli, "limit_core_dumps", lambda: None)
    return calls


@pytest.fixture(autouse=True)
def _private_temp_folder(monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory) -> None:
    """The clear token locator's last place is the temp folder: point it into the test's own."""
    import tempfile

    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path_factory.mktemp("tmpdir")))


class FakeSystemd:
    """Records every service-tool call. ``restart`` of the phone unit starts a real phone link on
    a random loopback port in front of the mock gate (it publishes listen.json, as the real unit
    does once it listens); ``disable --now`` stops it."""

    def __init__(self, cell: Path, *, gate_port: int = 0, manager: str = "running", active: str = "inactive",
                 linger: str = "no", fail: str | None = None) -> None:
        self.cell = cell
        self.gate_port = gate_port
        self.manager = manager
        self.active = active
        self.linger = linger
        self.fail = fail
        self.calls: list[list[str]] = []
        self.link: pl.PhoneLink | None = None
        self.link_port: int | None = None

    def stop_link(self) -> None:
        if self.link is not None:
            self.link.stop()
            self.link = None

    def __call__(self, argv: list[str], **kw: Any) -> phone_cli.ToolResult:
        # The same guard the real function applies.
        phone_cli.check_service_argv(argv, allow_gate_start=bool(kw.get("allow_gate_start")))
        self.calls.append(list(argv))
        if argv[0] == "loginctl":
            return phone_cli.ToolResult(0, self.linger + "\n")
        verb = argv[2]
        if self.fail == verb:
            return phone_cli.ToolResult(1, "", f"Failed to {verb} unit: test\n")
        if verb == "is-system-running":
            return phone_cli.ToolResult(0 if self.manager == "running" else 1, self.manager + "\n")
        if verb == "is-active":
            return phone_cli.ToolResult(0 if self.active == "active" else 3, self.active + "\n")
        if verb == "restart":
            self.stop_link()
            self.link = pl.PhoneLink(pl.Config(cell_dir=self.cell, bind="127.0.0.1", port=0,
                                               upstream_port=self.gate_port, advertise="cell.local",
                                               detect_lan=False, detect_mdns=False, log_stream=io.StringIO()))
            self.link_port = self.link.start()
            self.active = "active"
        if verb == "disable":
            self.stop_link()
            self.active = "inactive"
        return phone_cli.ToolResult(0, "")

    def verbs(self) -> list[tuple[str, ...]]:
        return [tuple(c[2:]) if c[0] == "systemctl" else tuple(c) for c in self.calls]


def declare_stop(cell: Path, safety: str) -> None:
    """A ROBOT.md whose ``safety`` section says how this cell stops (unsigned; only read here)."""
    (cell / "ROBOT.md").write_text(f"---\nrcan_version: '3.4'\nsafety:\n  {safety}\n---\n# test\n", encoding="utf-8")


@pytest.fixture()
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.delenv("GRAFT_CELL_URL", raising=False)
    cell = tmp_path / "cell"
    cell.mkdir()
    (cell / "gate.yaml").write_text("robot_id: test\n")
    declare_stop(cell, 'estop: {devices: [{id: estop-1, type: mushroom_button, label: "Red E-stop", location: "bench"}]}')
    gate = MockGate(cell, workspace=str(cell))
    # The gate keeps its state folder closed (0.9.0 makes it so); the mock's folder follows the umask.
    if (cell / ".robot-gate").is_dir():
        os.chmod(cell / ".robot-gate", 0o700)
    fake = FakeSystemd(cell, gate_port=gate.port)
    monkeypatch.setattr(phone_cli, "run_service_tool", fake)
    monkeypatch.setattr(phone_cli, "find_gate_unit", lambda port: "robot-gate.service")
    monkeypatch.setattr(phone_cli, "robot_gate_executable", lambda: "/opt/rg/bin/robot-gate")
    # This machine may run its own phone link on 8795: the tests never look at real listeners.
    monkeypatch.setattr(phone_cli, "port_holders", lambda port, addresses=None: [])
    monkeypatch.setattr(pl, "detect_lan_address", lambda: "192.168.1.20")
    monkeypatch.setattr(pl, "mdns_name", lambda: "cell.local")
    # The test network: cell.local leads to the loopback address the test links listen on.
    names = {"cell.local": ["127.0.0.1"]}

    def resolve(name: str) -> list[str]:
        text = str(name or "").strip().lower().rstrip(".")
        try:
            return [str(ipaddress.ip_address(text))]
        except ValueError:
            return list(names.get(text, []))

    monkeypatch.setattr(phone_cli, "resolve_link_name", resolve, raising=False)
    try:
        yield SimpleNamespace(home=home, cell=cell, gate=gate, fake=fake, tmp=tmp_path, names=names)
    finally:
        fake.stop_link()
        gate.close()


def args(e, **kw: Any) -> SimpleNamespace:
    base = dict(gate_port=e.gate.port, dir=None, json=False, port=None, bind=None, host=None, ip=None,
                surface=None, model_surface=None, state_dir=None, bearers_file=None, new_certificate=False)
    base.update(kw)
    return SimpleNamespace(**base)


def run(fn, a, **kw) -> tuple[int, str]:
    out = io.StringIO()
    rc = fn(a, out, **kw)
    return rc, out.getvalue()


# --- The service tool guard ----------------------------------------------------------------


def test_real_service_tools_are_refused_in_tests() -> None:
    with pytest.raises(AssertionError):
        phone_cli.run_service_tool(["systemctl", "--user", "is-system-running"])


@pytest.mark.parametrize("argv", [
    ["systemctl", "--user", "is-system-running"],
    ["systemctl", "--user", "is-active", UNIT],
    ["systemctl", "--user", "show", "robot-gate.service", "--property=ActiveState"],
    ["systemctl", "--user", "daemon-reload"],
    ["systemctl", "--user", "enable", UNIT],
    ["systemctl", "--user", "restart", UNIT],
    ["systemctl", "--user", "disable", "--now", UNIT],
    ["loginctl", "show-user", "someone", "--property=Linger", "--value"],
])
def test_service_calls_allowed(argv: list[str]) -> None:
    phone_cli.check_service_argv(argv)


def test_gate_unit_start_only_for_install_systemd() -> None:
    for verb in ("enable", "start"):
        argv = ["systemctl", "--user", verb, "robot-gate.service"]
        with pytest.raises(ValueError):
            phone_cli.check_service_argv(argv)
        phone_cli.check_service_argv(argv, allow_gate_start=True)
    for argv in (["systemctl", "--user", "restart", "robot-gate.service"],
                 ["systemctl", "--user", "stop", "robot-gate.service"],
                 ["systemctl", "--user", "disable", "robot-gate.service"],
                 ["systemctl", "--user", "enable", "--now", "robot-gate.service"],
                 ["systemctl", "--user", "start", "other.service"]):
        with pytest.raises(ValueError):
            phone_cli.check_service_argv(argv, allow_gate_start=True)


@pytest.mark.parametrize("argv", [
    ["systemctl", "--user", "restart", "robot-gate.service"],
    ["systemctl", "--user", "stop", "robot-gate.service"],
    ["systemctl", "--user", "start", UNIT, "robot-gate.service"],
    ["systemctl", "--user", "enable", "--now", "robot-gate.service"],
    ["systemctl", "start", UNIT],
    ["systemctl", "--system", "restart", UNIT],
    ["systemctl", "--user", "daemon-reload", "robot-gate.service"],
    ["systemctl", "--user", "kill", UNIT],
    ["systemctl", "--user", "mask", UNIT],
    ["loginctl", "enable-linger", "someone"],
    ["loginctl", "terminate-user", "someone"],
    ["sudo", "systemctl", "--user", "restart", UNIT],
    [],
])
def test_service_calls_refused(argv: list[str]) -> None:
    with pytest.raises(ValueError):
        phone_cli.check_service_argv(argv)


# --- The unit ----------------------------------------------------------------------------


EXE = "/home/u/.local/bin/robot-gate"


def _unit(gate_unit: str | None = "robot-gate.service", exe: str = EXE) -> str:
    argv = phone_cli.serve_argv(exe=exe, cell=Path("/home/u/cell"), gate_port=8785, port=8795, bind="lan",
                                host=None, ip=None)
    return phone_cli.render_unit(exec_argv=argv, gate_unit=gate_unit, gate_port=8785, port=8795)


def test_unit_text() -> None:
    text = _unit()
    lines = text.splitlines()
    exec_line = next(ln for ln in lines if ln.startswith("ExecStart="))
    assert exec_line == ("ExecStart=/home/u/.local/bin/robot-gate phone serve --dir /home/u/cell --gate-port 8785 "
                         "--port 8795 --bind lan")
    for want in ("After=robot-gate.service", "PartOf=robot-gate.service", "Restart=on-failure",
                 "WantedBy=default.target robot-gate.service", "NoNewPrivileges=yes", "UMask=0077",
                 "MemoryDenyWriteExecute=yes", "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK",
                 "SystemCallFilter=@system-service", "LockPersonality=yes", "RestrictNamespaces=yes"):
        assert want in lines, want
    assert "0 PL/SIL" in text
    # A user unit: no User=, no system targets, nothing that starts or restarts the gate.
    for never in ("User=", "multi-user.target", "ExecStartPre", "ExecStartPost", "ExecStop", "systemctl",
                  "Requires=", "BindsTo=", "0.0.0.0", "PrivateUsers", "ProtectHome", "emergency", "--gate ",
                  "http://", " -m robot_gate"):
        assert never not in text, never


def test_unit_without_a_gate_unit() -> None:
    text = _unit(gate_unit=None)
    assert "After=" not in text and "PartOf=" not in text
    assert "WantedBy=default.target\n" in text


def test_unit_needs_an_absolute_exec_and_quotes_paths() -> None:
    with pytest.raises(ValueError):
        _unit(exe="robot-gate")
    argv = phone_cli.serve_argv(exe="/opt/rg/bin/robot-gate", cell=Path("/home/u/my cell %x"), gate_port=8785,
                                port=8795, bind="lan", host="cell.local", ip=None,
                                surfaces=("hearaura-cockpit",), model_surfaces=("hearaura-bob",),
                                state_dir=Path("/srv/phone"), bearers_file=Path("/srv/bearers.json"))
    text = phone_cli.render_unit(exec_argv=argv, gate_unit=None, gate_port=8785, port=8795)
    assert '--dir "/home/u/my cell %%x"' in text
    assert ("--state-dir /srv/phone --bearers-file /srv/bearers.json --host cell.local "
            "--surface hearaura-cockpit --model-surface hearaura-bob") in text
    with pytest.raises(ValueError):
        phone_cli.render_unit(exec_argv=["/p", "/a\nb"], gate_unit=None, gate_port=1, port=1)


def test_exec_start_is_the_installed_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("UV_CACHE_DIR", raising=False)
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    tool = home / ".local" / "bin" / "robot-gate"
    monkeypatch.setattr(phone_cli, "_running_commands", lambda: [])  # not started as robot-gate
    monkeypatch.setattr(phone_cli, "_command_version", lambda path: phone_cli.__version__)
    monkeypatch.setattr(phone_cli.shutil, "which", lambda name: str(tool) if name == "robot-gate" else None)
    assert phone_cli.robot_gate_executable() == str(tool)
    monkeypatch.setattr(phone_cli.shutil, "which", lambda name: None)
    with pytest.raises(pl.LinkSetupError, match="uv tool install"):
        phone_cli.robot_gate_executable()


@pytest.mark.parametrize("where", ["default", "env", "xdg", "archive"])
def test_exec_start_refused_inside_a_uv_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str) -> None:
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("UV_CACHE_DIR", raising=False)
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    if where == "default":
        path = home / ".cache" / "uv" / "archive-v0" / "abc" / "bin" / "robot-gate"
    elif where == "env":
        monkeypatch.setenv("UV_CACHE_DIR", str(tmp_path / "c"))
        path = tmp_path / "c" / "builds-v0" / "x" / "bin" / "robot-gate"
    elif where == "xdg":
        monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xc"))
        path = tmp_path / "xc" / "uv" / "environments-v2" / "y" / "bin" / "robot-gate"
    else:
        path = tmp_path / "elsewhere" / "uv" / "archive-v0" / "z" / "bin" / "robot-gate"
    monkeypatch.setattr(phone_cli, "_running_commands", lambda: [])
    monkeypatch.setattr(phone_cli.shutil, "which", lambda name: str(path))
    with pytest.raises(pl.LinkSetupError) as exc:
        phone_cli.robot_gate_executable()
    assert str(exc.value) == phone_cli.UV_CACHE_SENTENCE
    # The same when this process itself runs from the cache (uvx).
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n")
    path.chmod(0o755)
    monkeypatch.setattr(phone_cli, "_running_commands", lambda: [path])
    with pytest.raises(pl.LinkSetupError) as exc:
        phone_cli.robot_gate_executable()
    assert str(exc.value) == phone_cli.UV_CACHE_SENTENCE


@pytest.mark.parametrize("text,want", [
    ("0::/user.slice/user-1000.slice/user@1000.service/app.slice/robot-gate.service\n", "robot-gate.service"),
    ("0::/user.slice/user-1000.slice/user@1000.service/robot-gate-bob.service\n", "robot-gate-bob.service"),
    ("0::/user.slice/user-1000.slice/user@1000.service/app.slice/robot-gate-phone.service\n", None),
    ("0::/user.slice/user-1001.slice/user@1001.service/app.slice/robot-gate.service\n", None),
    ("0::/system.slice/robot-gate.service\n", None),
    ("0::/user.slice/user-1000.slice/session-3.scope\n", None),
])
def test_unit_from_cgroup(text: str, want: str | None) -> None:
    """After=/PartOf= only for a user unit of this user's own manager (uid 1000 here)."""
    assert phone_cli.unit_from_cgroup(text, uid=1000) == want


# --- phone on ------------------------------------------------------------------------------


def test_on_writes_the_unit_and_starts_only_the_link(env) -> None:
    rc, out = run(phone_cli.cmd_on, args(env), wait_s=2.0)
    assert rc == 0, out
    unit = env.home / ".config" / "systemd" / "user" / UNIT
    text = unit.read_text()
    assert f"--dir {env.cell}" in text and f"--gate-port {env.gate.port}" in text
    assert "ExecStart=/opt/rg/bin/robot-gate phone serve" in text
    assert "After=robot-gate.service" in text and "PartOf=robot-gate.service" in text
    exec_path = re.search(r"^ExecStart=(\S+)", text, re.M).group(1)
    assert Path(exec_path).is_absolute()
    verbs = env.fake.verbs()
    assert ("daemon-reload",) in verbs and ("enable", UNIT) in verbs and ("restart", UNIT) in verbs
    for c in env.fake.calls:
        if c[0] == "systemctl" and c[2] in phone_cli._UNIT_VERBS:
            assert c[3:] == [UNIT] or c[3:] == ["--now", UNIT], c
    # The gate itself was asked GET only.
    assert all(r["method"] == "GET" for r in env.gate.requests)
    pdir = pl.phone_dir(env.cell)
    pin = pl.cert_pin(pdir / pl.CERT_NAME)
    assert pin == env.fake.link.pin  # the pin shown is the one the running link presents
    assert out.splitlines() == [
        "Phone link on.",
        f"  Address:     https://cell.local:{env.fake.link_port}",
        "  Interface:   lo (127.0.0.1)",
        f"  Certificate: {pl.grouped(pin)}  (new)",
        f"  Service:     {UNIT} (systemd user unit, starts and stops with robot-gate.service)",
        "  Linger is off: the phone link stops when you log out and does not start at boot.",
        f"  To keep it running, type: loginctl enable-linger {__import__('getpass').getuser()}",
        "Software HOLD (0 PL/SIL). Use the red E-stop for emergencies.",
        "Next: robot-gate phone pair",
    ]


def test_on_twice_changes_nothing_when_running(env) -> None:
    assert run(phone_cli.cmd_on, args(env), wait_s=2.0)[0] == 0
    env.fake.calls.clear()
    env.fake.linger = "yes"
    rc, out = run(phone_cli.cmd_on, args(env, json=True), wait_s=2.0)
    assert rc == 0, out
    doc = json.loads(out)
    assert doc["unit_changed"] is False and doc["certificate_created"] is False and doc["linger"] is True
    assert doc["next"] == "robot-gate phone pair"
    assert ("restart", UNIT) not in env.fake.verbs() and ("daemon-reload",) not in env.fake.verbs()


def test_on_refuses_when_no_gate_answers(env) -> None:
    env.gate.close()
    rc, out = run(phone_cli.cmd_on, args(env))
    assert rc == 1
    assert "no gate answers" in out and "does not start one" in out
    assert out.rstrip().splitlines()[-1].startswith("Next: start the gate")
    assert env.fake.calls == []
    assert not (env.home / ".config" / "systemd").exists()


def test_on_refuses_another_cell(env) -> None:
    other = env.tmp / "other"
    other.mkdir()
    rc, out = run(phone_cli.cmd_on, args(env, dir=str(other)))
    assert rc == 2
    assert f"serves {env.cell}" in out
    assert env.fake.calls == []


def test_on_refuses_a_bad_gate_port(env) -> None:
    rc, out = run(phone_cli.cmd_on, args(env, gate_port=70000))
    assert rc == 2 and "--gate-port must be a number from 1 to 65535" in out
    assert env.fake.calls == []


def test_on_reuses_the_certificate_and_replaces_it_on_request(env) -> None:
    assert run(phone_cli.cmd_on, args(env), wait_s=2.0)[0] == 0
    pdir = pl.phone_dir(env.cell)
    pin = pl.cert_pin(pdir / pl.CERT_NAME)
    env.fake.active = "inactive"
    rc, out = run(phone_cli.cmd_on, args(env), wait_s=2.0)
    assert rc == 0, out
    assert pl.cert_pin(pdir / pl.CERT_NAME) == pin
    assert "(new)" not in out and "pair again" not in out
    rc, out = run(phone_cli.cmd_on, args(env, new_certificate=True), wait_s=2.0)
    assert rc == 0, out
    assert pl.cert_pin(pdir / pl.CERT_NAME) != pin
    assert "  This is a new certificate: every phone must pair again (robot-gate phone pair)." in out.splitlines()
    assert ("restart", UNIT) in env.fake.verbs()[-3:]


def test_on_never_binds_every_interface(env, monkeypatch: pytest.MonkeyPatch) -> None:
    rc, out = run(phone_cli.cmd_on, args(env, bind="0.0.0.0"))
    assert rc == 2 and "0.0.0.0" in out
    monkeypatch.setattr(pl, "detect_lan_address", lambda: None)
    monkeypatch.setattr(pl, "find_lan_address", lambda: (None, "the default route goes through tailscale0, a VPN"))
    rc, out = run(phone_cli.cmd_on, args(env))
    assert rc == 2 and "tailscale0" in out
    assert not any(c[2] in ("enable", "restart") for c in env.fake.calls if c[0] == "systemctl")


def test_on_names_the_process_holding_the_port(env, monkeypatch: pytest.MonkeyPatch) -> None:
    holder = {"pid": 4242, "uid": os.getuid(), "address": "0.0.0.0", "command": "python3 phone_front.py",
              "unit": "bob-phone-front.service"}
    seen = {}

    def holders(port, addresses=None):
        seen["args"] = (port, addresses)
        return [holder]

    monkeypatch.setattr(phone_cli, "port_holders", holders)
    rc, out = run(phone_cli.cmd_on, args(env))
    assert rc == 1
    assert ("port 8795 is taken by process 4242 (python3 phone_front.py), unit bob-phone-front.service" in out)
    assert out.rstrip().splitlines()[-1] == (
        "Next: systemctl --user disable --now bob-phone-front.service, then robot-gate phone on")
    assert seen["args"] == (8795, {"192.168.1.20"})
    assert ("restart", UNIT) not in env.fake.verbs()


def test_port_holders_reads_proc() -> None:
    import socket as _s

    srv = _s.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    try:
        port = srv.getsockname()[1]
        found = phone_cli.port_holders(port)
        assert found and found[0]["pid"] == os.getpid() and found[0]["address"] == "127.0.0.1"
        assert "process" in phone_cli.describe_holder(found[0])
        assert phone_cli.port_holders(port, addresses={"192.168.1.20"}) == []
    finally:
        srv.close()


def test_on_without_a_user_manager_prints_the_serve_line(env) -> None:
    env.fake.manager = "offline"
    rc, out = run(phone_cli.cmd_on, args(env))
    assert rc == 1
    assert "no systemd user manager" in out
    assert re.search(r"^  robot-gate phone serve --dir \S+ --gate-port \d+ --port 8795 --bind lan$",
                     out, re.M), out
    assert out.rstrip().splitlines()[-1].startswith("Next: robot-gate phone serve")
    assert all(c[2] == "is-system-running" for c in env.fake.calls)
    assert (pl.phone_dir(env.cell) / pl.CERT_NAME).exists()


def test_on_reports_a_failed_start(env) -> None:
    env.fake.fail = "restart"
    rc, out = run(phone_cli.cmd_on, args(env))
    assert rc == 1
    assert f"systemctl --user restart {UNIT} failed" in out
    assert out.rstrip().splitlines()[-1] == f"Next: journalctl --user -u {UNIT} -n 50"


# --- phone off -----------------------------------------------------------------------------


def test_off_stops_and_disables_only_the_link(env) -> None:
    assert run(phone_cli.cmd_on, args(env), wait_s=2.0)[0] == 0
    env.fake.calls.clear()
    pl.write_pairing_window(pl.phone_dir(env.cell), pairing_id="p", expires_at_ms=2**41, code_sha256="0" * 64)
    rc, out = run(phone_cli.cmd_off, args(env))
    assert rc == 0
    assert env.fake.verbs() == [("is-system-running",), ("disable", "--now", UNIT)]
    assert out.splitlines() == [
        "Phone link off. Phones can no longer reach this robot, including their HOLD button.",
        "Use the red E-stop for emergencies. The gate itself was not touched and keeps running for this computer.",
        "The certificate is kept, so paired phones work again after robot-gate phone on.",
        "Next: robot-gate phone on (when phones should reach this robot again)",
    ]
    assert not (pl.phone_dir(env.cell) / pl.PAIR_WINDOW_NAME).exists()


@pytest.mark.parametrize("state", ["armed", "full_auto", "ready_armed"])
def test_off_refused_while_armed_or_full_auto(env, state: str) -> None:
    if state == "armed":
        env.gate.mode = "armed"
    elif state == "full_auto":
        env.gate.full_auto = True
    else:
        env.gate.ready_status = 200
        env.gate.ready_doc = {"mode": "armed", "full_auto": False}
    env.fake.active = "active"
    rc, out = run(phone_cli.cmd_off, args(env))
    assert rc == 1
    assert out.splitlines() == ["The robot is armed. Disarm it or press HOLD first.",
                                "Next: robot-gate phone off (once the robot is disarmed)"]
    assert env.fake.calls == []
    assert all(r["method"] == "GET" for r in env.gate.requests)


# --- phone status / list -------------------------------------------------------------------


def _running_link(env):
    link = pl.PhoneLink(pl.Config(cell_dir=env.cell, bind="127.0.0.1", port=0, upstream_port=env.gate.port,
                                  detect_lan=False, detect_mdns=False, advertise="cell.local",
                                  log_stream=io.StringIO()))
    link.start()
    return link


def test_status_when_on(env) -> None:
    rec, _tok = env.gate.store.issue(label="Test iPhone", kind="phone")
    env.gate.devices[rec.device_id] = {"revoked": False, "kind": "phone", "label": "Test iPhone",
                                       "issued_at_utc": "2026-12-11T00:00:00Z", "approver_fingerprint": KEY_FP}
    env.gate.approvers = 1
    env.fake.active = "active"
    link = _running_link(env)
    try:
        rc, out = run(phone_cli.cmd_status, args(env))
        rc_json, out_json = run(phone_cli.cmd_status, args(env, json=True))
    finally:
        link.stop()
    assert rc == 0, out
    assert out.splitlines() == [
        "Phone link: on",
        out.splitlines()[1],  # the port is random; checked below
        f"  Certificate: {pl.grouped(link.pin)}",
        f"  Service:     {UNIT} active",
        "  Pairing:     closed",
        "  Camera:      off",
        f"Gate: {env.gate.url} (robot-gate 0.0.0-test), cell {env.cell}",
        "Phones paired: 1",
        f'  {rec.device_id}  phone   paired   2026-12-11T00:00:00Z  "Test iPhone"',
        "Approvers pinned in ROBOT.md: 1",
        "Next: robot-gate go-live",
    ]
    assert re.fullmatch(r"  Address:     https://cell\.local:\d+", out.splitlines()[1])
    doc = json.loads(out_json)
    assert rc_json == 0 and doc["link"]["on"] is True and doc["phones_paired"] == 1
    assert doc["link"]["tls_sha256"] == link.pin
    assert all(r["method"] == "GET" for r in env.gate.requests)


def test_status_when_off(env) -> None:
    rc, out = run(phone_cli.cmd_status, args(env))
    assert rc == 1
    lines = out.splitlines()
    assert lines[0] == "Phone link: off"
    assert f"  Service:     {UNIT} not active" in lines
    assert "Phones paired: 0" in lines
    assert lines[-1] == "Next: robot-gate phone on"
    assert all(c[0] == "systemctl" and c[2] in ("is-system-running", "is-active") for c in env.fake.calls)


def test_status_with_a_stale_listen_file_is_off(env) -> None:
    link = _running_link(env)
    link.stop()
    pdir = pl.phone_dir(env.cell)
    (pdir / pl.LISTEN_NAME).write_text(json.dumps({"bind": "127.0.0.1", "port": 9, "tls_sha256": link.pin}))
    rc, out = run(phone_cli.cmd_status, args(env))
    assert rc == 1 and out.startswith("Phone link: off")


def test_a_phone_paired_by_an_older_gate_is_not_counted_as_paired(env) -> None:
    """A record made by 0.8.0 carries no confirmed key, and the gate's checklist does not count it
    as paired. status and list say the same thing as go-live: pair it again."""
    old, _tok = env.gate.store.issue(label="Old iPhone", kind="phone")
    env.gate.devices[old.device_id] = {"revoked": False, "kind": "phone", "label": "Old iPhone",
                                       "issued_at_utc": "2026-12-01T00:00:00Z", "principal_id": "approver-1"}
    env.gate.approvers = 1
    env.fake.active = "active"
    link = _running_link(env)
    try:
        rc, out = run(phone_cli.cmd_status, args(env))
        rc_json, out_json = run(phone_cli.cmd_status, args(env, json=True))
        rc_list, out_list = run(phone_cli.cmd_list, args(env))
    finally:
        link.stop()
    assert rc == 0, out
    assert out.splitlines()[-5:] == [
        "Phones paired: 0",
        f'  {old.device_id}  phone   0.8.0    2026-12-01T00:00:00Z  "Old iPhone"',
        f"  {phone_cli.OLD_PHONE_LINE}",
        "Approvers pinned in ROBOT.md: 1",
        "Next: robot-gate phone pair",
    ]
    doc = json.loads(out_json)
    assert rc_json == 0 and doc["phones_paired"] == 0 and doc["next"] == "robot-gate phone pair"
    assert set(doc["devices"][0]) == {"device_id", "label", "kind", "issued_at_utc", "revoked"}
    assert rc_list == 0 and out_list.splitlines()[-3:] == [
        f"  {phone_cli.OLD_PHONE_LINE}", "Approvers pinned in ROBOT.md: 1", "Next: robot-gate phone pair"]


def test_a_phone_record_made_by_0_8_0_has_a_way_out(env) -> None:
    """FIXLIST-gate-4 P3 (LV3-3): a 0.8.0 record with no principal is never retired by a new
    pairing, so the line under its row also says how to remove it, by the id in that row."""
    old, _tok = env.gate.store.issue(label="Old iPhone", kind="phone")
    env.gate.devices[old.device_id] = {"revoked": False, "kind": "phone", "label": "Old iPhone",
                                       "issued_at_utc": "2026-12-01T00:00:00Z", "principal_id": None}
    rc, out = run(phone_cli.cmd_list, args(env))
    assert rc == 0, out
    lines = out.splitlines()
    row = lines.index(f'  {old.device_id}  phone   0.8.0    2026-12-01T00:00:00Z  "Old iPhone"')
    line = lines[row + 1]
    assert line == f"  {phone_cli.OLD_PHONE_LINE}"
    assert "pair it again: robot-gate phone pair" in line
    assert "robot-gate phone remove" in line and "id" in line
    for text in (phone_cli.OLD_PHONE_LINE, phone_cli.OLD_PHONE_NOTE):
        assert "\n" not in text and "\u2014" not in text and "!" not in text


def test_a_phone_whose_code_was_not_typed_yet_is_shown_as_waiting(env) -> None:
    new, _tok = env.gate.store.issue(label="New iPhone", kind="phone", provisional=True)
    env.gate.devices[new.device_id] = {"revoked": False, "kind": "phone", "label": "New iPhone", "provisional": True,
                                       "issued_at_utc": "2026-12-12T00:00:00Z", "pairing_id": "pair-1"}
    rc, out = run(phone_cli.cmd_list, args(env))
    assert rc == 0
    assert out.splitlines() == [
        "Paired devices (1):",
        f'  {new.device_id}  phone   waiting  2026-12-12T00:00:00Z  "New iPhone"',
        "Approvers pinned in ROBOT.md: 0",
        "Next: robot-gate phone pair",
    ]


@pytest.mark.parametrize("doc,state", [
    ({"revoked": True, "approver_fingerprint": "ab" * 32}, "removed"),
    ({"revoked": True, "provisional": True}, "removed"),
    ({"provisional": True}, "waiting"),
    ({"provisional": True, "approver_fingerprint": "ab" * 32}, "waiting"),
    ({"approver_fingerprint": "ab" * 32}, "paired"),
    ({"approver_fingerprint": "ab" * 32, "provisional": "yes"}, "paired"),
    ({}, "0.8.0"),
    ({"principal_id": "approver-1"}, "0.8.0"),
    ({"approver_fingerprint": ""}, "0.8.0"),
    ({"approver_fingerprint": 7}, "0.8.0"),
])
def test_device_state_follows_the_gates_rule(doc, state) -> None:
    assert phone_cli.device_state(doc) == state


def test_list_public_facts_only(env) -> None:
    rec, tok = env.gate.store.issue(label="Test iPhone", kind="phone")
    env.gate.devices[rec.device_id] = {"revoked": False, "kind": "phone", "label": "Test iPhone",
                                       "issued_at_utc": "2026-12-11T00:00:00Z", "token_sha256": "f" * 64,
                                       "approver_fingerprint": KEY_FP}
    env.gate.devices["dev-old"] = {"revoked": True, "kind": "phone", "label": "Old\u202ephone\n",
                                   "issued_at_utc": "2026-11-01T00:00:00Z"}
    rc, out = run(phone_cli.cmd_list, args(env))
    assert rc == 0
    assert tok not in out and "f" * 64 not in out and "\u202e" not in out
    assert out.splitlines() == [
        "Paired devices (2):",
        f'  {rec.device_id}  phone   paired   2026-12-11T00:00:00Z  "Test iPhone"',
        '  dev-old  phone   removed  2026-11-01T00:00:00Z  "Oldphone"',
        "Approvers pinned in ROBOT.md: 0",
        "Next: robot-gate phone pair",
    ]
    rc, out = run(phone_cli.cmd_list, args(env, json=True))
    doc = json.loads(out)
    assert set(doc["devices"][0]) == {"device_id", "label", "kind", "issued_at_utc", "revoked"}
    assert KEY_FP not in out


def test_list_without_a_gate(env) -> None:
    env.gate.close()
    rc, out = run(phone_cli.cmd_list, args(env))
    assert rc == 1 and "no gate answers" in out


# --- phone remove --------------------------------------------------------------------------


class _Tty(io.StringIO):
    def isatty(self) -> bool:
        return True


def test_remove_refused_without_a_terminal(env) -> None:
    out = io.StringIO()
    rc = phone_cli.cmd_remove(SimpleNamespace(gate_port=env.gate.port, device_id="dev-1"), out,
                              stdin=io.StringIO(), stdout=io.StringIO(), env={},
                              read_token=lambda: pytest.fail("token asked"))
    assert rc == 2
    assert out.getvalue() == ("robot-gate phone remove is a step for a person at the robot and needs a terminal "
                              f"(standard input and output), so it was not run. {phone_cli.PERSON_CHECK_LIMIT}\n")
    assert env.gate.requests == []


def test_remove_refused_in_an_agent_session(env) -> None:
    for marker in ("CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "GEMINI_CLI", "ANTIGRAVITY_CONVERSATION_ID"):
        out = io.StringIO()
        rc = phone_cli.cmd_remove(SimpleNamespace(gate_port=env.gate.port, device_id="dev-1"), out,
                                  stdin=_Tty(), stdout=_Tty(), env={marker: "1"},
                                  read_token=lambda: pytest.fail("token asked"))
        assert rc == 2, marker
        assert "AI agent" in out.getvalue()
    assert env.gate.requests == []


def test_remove_at_a_terminal_revokes_at_the_gate(env) -> None:
    rec, _tok = env.gate.store.issue(label="Test iPhone", kind="phone")
    env.gate.devices[rec.device_id] = {"revoked": False, "kind": "phone", "label": "Test iPhone"}
    out = io.StringIO()
    rc = phone_cli.cmd_remove(SimpleNamespace(gate_port=env.gate.port, device_id=rec.device_id, ask_token=True), out,
                              stdin=_Tty(), stdout=_Tty(), env={}, read_token=lambda: CLEAR)
    assert rc == 0, out.getvalue()
    assert CLEAR not in out.getvalue()
    assert env.gate.devices[rec.device_id]["revoked"] is True
    assert out.getvalue().rstrip().splitlines()[-1] == "Next: robot-gate phone status"
    other, _tok = env.gate.store.issue(label="Other iPhone", kind="phone")
    env.gate.devices[other.device_id] = {"revoked": False, "kind": "phone", "label": "Other iPhone"}
    bad = io.StringIO()
    rc = phone_cli.cmd_remove(SimpleNamespace(gate_port=env.gate.port, device_id=other.device_id, ask_token=True), bad,
                              stdin=_Tty(), stdout=_Tty(), env={}, read_token=lambda: "wrong-token")
    assert rc == 1 and "did not accept the clear token" in bad.getvalue() and "wrong-token" not in bad.getvalue()


def test_revoke_device_checks_the_id_first(env) -> None:
    with pytest.raises(pl.ConsoleRequestFailed):
        phone_cli.revoke_device(env.gate.port, "dev 1; x", clear_token=CLEAR)
    assert env.gate.requests == []


# --- The command line --------------------------------------------------------------------------


def test_phone_group_in_the_cli(capsys: pytest.CaptureFixture[str]) -> None:
    from robot_gate import cli

    with pytest.raises(SystemExit) as exc:
        cli.main(["phone", "--help"])
    assert exc.value.code == 0
    text = capsys.readouterr().out
    for cmd in ("on", "off", "status", "list", "remove", "serve", "pair"):
        assert cmd in text
    for never in ("go-live", "estop"):
        assert never not in text.split("positional arguments:")[1].split("options:")[0]


def test_remove_from_the_cli_without_a_terminal(env, capsys: pytest.CaptureFixture[str],
                                                monkeypatch: pytest.MonkeyPatch) -> None:
    from robot_gate import cli

    monkeypatch.setattr(sys, "stdin", io.StringIO())
    monkeypatch.setattr(phone_cli, "make_undumpable", lambda: True)
    rc = cli.main(["phone", "remove", "dev-1", "--gate-port", str(env.gate.port)])
    assert rc == 2
    assert "needs a terminal" in capsys.readouterr().out
    assert env.gate.requests == []


def test_gate_port_default_and_no_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GRAFT_CELL_URL", "http://192.168.1.5:9100")
    assert phone_cli.resolve_gate_port(None) == ("http://127.0.0.1:8785", 8785)
    assert phone_cli.resolve_gate_port(9200) == ("http://127.0.0.1:9200", 9200)
    for bad in (0, 70000, "9200", "http://127.0.0.1:9200"):
        with pytest.raises(pl.LinkSetupError):
            phone_cli.resolve_gate_port(bad)


def test_dir_default(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    assert phone_cli.resolve_cell_dir(None, None) == tmp_path.resolve()
    assert phone_cli.resolve_cell_dir(None, {"workspace": str(tmp_path / "w")}) == (tmp_path / "w").resolve()
    assert phone_cli.resolve_cell_dir(str(tmp_path / "d"), {"workspace": "/x"}) == (tmp_path / "d").resolve()


def test_no_real_unit_or_home_touched(env) -> None:
    run(phone_cli.cmd_on, args(env), wait_s=2.0)
    real = Path(os.path.expanduser("~"))
    assert real == env.home


# --- The person-only helper ----------------------------------------------------------------------


@pytest.mark.parametrize("marker", ["CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_CODE_SSE_PORT", "AI_AGENT",
                                    "GEMINI_CLI", "_AGY_CMD", "ANTIGRAVITY_CONVERSATION_ID"])
def test_person_only_refuses_each_agent_marker(marker: str, _never_undumpable: list[int]) -> None:
    got = phone_cli.person_only("robot-gate phone pair", stdin=_Tty(), stdout=_Tty(), env={marker: "1", "HOME": "/h"})
    assert got == ("robot-gate phone pair is a step for a person at the robot and this looks like an AI agent "
                   f"session ({marker} is set), so it was not run." + " " + phone_cli.PERSON_CHECK_LIMIT)
    assert "\n" not in got
    assert _never_undumpable == [1]


@pytest.mark.parametrize("tty_in,tty_out", [(False, True), (True, False), (False, False)])
def test_person_only_needs_a_terminal(tty_in: bool, tty_out: bool, _never_undumpable: list[int]) -> None:
    got = phone_cli.person_only("robot-gate phone pair", stdin=_Tty() if tty_in else io.StringIO(),
                                stdout=_Tty() if tty_out else io.StringIO(), env={})
    assert got == ("robot-gate phone pair is a step for a person at the robot and needs a terminal (standard input "
                   "and output), so it was not run." + " " + phone_cli.PERSON_CHECK_LIMIT)
    assert _never_undumpable == [1]


def test_person_only_passes_a_person_and_ignores_lookalikes(_never_undumpable: list[int]) -> None:
    env = {"CLAUDE": "1", "MY_CLAUDECODE": "1", "CLAUDE_CODEX": "1", "GEMINI": "1", "HOME": "/h"}
    assert phone_cli.person_only("robot-gate phone remove", stdin=_Tty(), stdout=_Tty(), env=env) is None
    assert _never_undumpable == [1]


def test_make_undumpable_in_a_child_process() -> None:
    """The real prctl call, in a child process only (never in this one)."""
    import subprocess

    if not sys.platform.startswith("linux"):
        pytest.skip("prctl is Linux only")
    code = ("from robot_gate import phone_cli; import sys; ok = phone_cli.make_undumpable(); "
            "import ctypes; libc = ctypes.CDLL(None); print(ok, libc.prctl(3, 0, 0, 0, 0))")
    out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=60, check=True)
    assert out.stdout.split() == ["True", "0"]  # PR_GET_DUMPABLE = 3 now answers 0


# --- The folder and file check -------------------------------------------------------------------


def _loose_cell(tmp_path: Path) -> Path:
    cell = tmp_path / "cell"
    keys = cell / ".robot-gate" / "keys"
    keys.mkdir(parents=True)
    (cell / "gate.yaml").write_text("robot_id: test\n")
    os.chmod(cell / ".robot-gate", 0o775)
    os.chmod(keys, 0o755)
    phone = cell / ".robot-gate" / "phone"
    phone.mkdir()
    os.chmod(phone, 0o750)
    (phone / pl.KEY_NAME).write_text("made-up key for a test\n")
    os.chmod(phone / pl.KEY_NAME, 0o640)
    return cell


def test_folder_check_without_a_terminal_prints_the_chmod_lines(tmp_path: Path) -> None:
    cell = _loose_cell(tmp_path)
    out = io.StringIO()
    ok = phone_cli.close_loose_secrets(cell, "robot-gate phone on", out, stdin=io.StringIO(), stdout=io.StringIO(),
                                       ask=lambda _q: pytest.fail("asked without a terminal"))
    assert ok is False
    text = out.getvalue()
    rg = cell / ".robot-gate"
    for line in (f"  chmod go-w {rg}", f"  chmod 700 {rg / 'keys'}", f"  chmod 700 {rg / 'phone'}",
                 f"  chmod 600 {rg / 'phone' / pl.KEY_NAME}"):
        assert line in text.splitlines(), (line, text)
    assert "is open to group or others (mode 0775)" in text
    # Nothing was changed.
    assert oct(os.stat(rg / "keys").st_mode & 0o777) == "0o755"


def test_folder_check_offer_only_tightens(tmp_path: Path) -> None:
    cell = _loose_cell(tmp_path)
    asked: list[str] = []
    out = io.StringIO()
    ok = phone_cli.close_loose_secrets(cell, "robot-gate phone on", out, stdin=_Tty(), stdout=_Tty(),
                                       ask=lambda q: asked.append(q) or "")
    assert ok is True, out.getvalue()
    assert asked and set(asked) == {"Close it now? [Y/n] "}
    rg = cell / ".robot-gate"
    assert os.stat(rg).st_mode & 0o777 == 0o755  # only group and other write taken away
    assert os.stat(rg / "keys").st_mode & 0o777 == 0o700
    assert os.stat(rg / "phone").st_mode & 0o777 == 0o700
    assert os.stat(rg / "phone" / pl.KEY_NAME).st_mode & 0o777 == 0o600
    assert phone_cli.loose_secrets(cell) == []


def test_folder_check_answer_no_keeps_it_and_refuses(tmp_path: Path) -> None:
    cell = _loose_cell(tmp_path)
    out = io.StringIO()
    ok = phone_cli.close_loose_secrets(cell, "robot-gate phone on", out, stdin=_Tty(), stdout=_Tty(),
                                       ask=lambda _q: "n")
    assert ok is False
    assert os.stat(cell / ".robot-gate" / "keys").st_mode & 0o777 == 0o755
    assert "Close them first, then run this again:" in out.getvalue()


def test_target_mode_never_adds_bits() -> None:
    for mode in range(0o1000):
        for forbidden in (0o077, 0o022):
            item = phone_cli.LooseSecret(Path("/x"), "folder", mode, forbidden)
            assert item.target_mode & ~mode == 0
            assert item.target_mode & forbidden == 0


def test_on_refuses_a_loose_cell_without_a_terminal(env) -> None:
    keys = env.cell / ".robot-gate" / "keys"
    keys.mkdir(parents=True, exist_ok=True)
    os.chmod(keys, 0o755)
    rc, out = run(phone_cli.cmd_on, args(env), stdin=io.StringIO(), stdout=io.StringIO())
    assert rc == 2
    assert f"  chmod 700 {keys}" in out.splitlines()
    assert env.fake.calls == []
    rc, out = run(phone_cli.cmd_on, args(env, json=True))
    assert rc == 2 and json.loads(out)["fix"] == [f"chmod 700 {keys}"]


# --- The version check ---------------------------------------------------------------------------


def test_version_problem() -> None:
    from robot_gate import __version__

    assert phone_cli.version_problem({"version": __version__}) is None
    assert phone_cli.version_problem({"version": "0.7.9"}) == (
        f"The running gate is 0.7.9 and this command is {__version__}. Restart the gate.")
    assert phone_cli.version_problem({}) == (
        f"The running gate did not say its version and this command is {__version__}. Restart the gate.")
    assert phone_cli.version_problem({"version": "0.7.9\n\u202erm"}).startswith("The running gate is 0.7.9rm and")


# --- The running link: QR address and certificate pin -------------------------------------------


def test_running_link_pin_comes_from_the_live_certificate(env) -> None:
    """RS3-01: the link is "on" only when the certificate it presents, listen.json's pin and the
    certificate file in its folder are the same certificate."""
    link = _running_link(env)
    try:
        pdir = pl.phone_dir(env.cell)
        got = phone_cli.running_link(pdir)
        assert got is not None
        assert got["tls_sha256"] == link.pin == got["listen_tls_sha256"] and got["pairing_open"] is False
        assert phone_cli.check_link(pdir).state == "on"
        # listen.json says another pin: not the link's own certificate, so no QR address at all.
        good = (pdir / pl.LISTEN_NAME).read_text()
        info = json.loads(good)
        info["tls_sha256"] = "0" * 64
        (pdir / pl.LISTEN_NAME).write_text(json.dumps(info))
        assert phone_cli.running_link(pdir) is None
        chk = phone_cli.check_link(pdir)
        assert chk.state == "not_itself" and "another certificate" in chk.problem
        (pdir / pl.LISTEN_NAME).write_text(good)
        got = phone_cli.running_link(pdir)
        assert phone_cli.qr_address(got) == "cell.local"
        assert phone_cli.qr_address(got, ip="192.168.1.20") == "192.168.1.20"
        assert phone_cli.qr_address(got, host="Bob-Arm.local") == "bob-arm.local"
        # A name outside the link's alphabet falls back to the IPv4 address it listens on.
        assert phone_cli.qr_address({"address": "bob_arm.local", "bind": "192.168.1.20"}) == "192.168.1.20"
        # Never to another address, and never to a loopback or unspecified one.
        with pytest.raises(pl.LinkSetupError):
            phone_cli.qr_address({"address": "x" * 70 + ".local", "bind": "127.0.0.1"})
    finally:
        link.stop()
    assert phone_cli.running_link(pl.phone_dir(env.cell)) is None


# --- phone serve -----------------------------------------------------------------------------------


def test_serve_as_a_walled_off_user_needs_no_cell(env, monkeypatch: pytest.MonkeyPatch) -> None:
    """With --state-dir and --bearers-file, serve reads nothing else from the cell; --gate-uid names
    the gate's user for the listener check."""
    seen: dict[str, Any] = {}
    monkeypatch.setattr(pl, "run_link", lambda cfg, out=None: seen.setdefault("cfg", cfg) and 0)
    empty = env.tmp / "unreadable-cell"
    empty.mkdir()
    a = args(env, dir=str(empty), state_dir=str(env.tmp / "state"), bearers_file=str(env.tmp / "b.json"),
             gate_uid=os.getuid(), pose=None)
    out = io.StringIO()
    env.gate.workspace = str(empty)
    assert phone_cli.cmd_serve(a, out) == 0, out.getvalue()
    cfg = seen["cfg"]
    assert cfg.gate_uid == os.getuid() and cfg.upstream_port == env.gate.port
    assert cfg.state_dir == (env.tmp / "state").resolve() and cfg.bearers_file == (env.tmp / "b.json").resolve()
    # Without them the cell must be one.
    out = io.StringIO()
    assert phone_cli.cmd_serve(args(env, dir=str(empty), pose=None), out) == 2
    assert "no gate.yaml" in out.getvalue()
    out = io.StringIO()
    assert phone_cli.cmd_serve(args(env, gate_uid=-1, pose=None), out) == 2


def test_serve_warns_about_loose_secrets(env, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pl, "run_link", lambda cfg, out=None: 0)
    keys = env.cell / ".robot-gate" / "keys"
    keys.mkdir(parents=True, exist_ok=True)
    os.chmod(keys, 0o755)
    out = io.StringIO()
    assert phone_cli.cmd_serve(args(env, pose=None), out) == 0
    assert f"Close it: chmod 700 {keys}" in out.getvalue()


# --- Section C of the 0.9.0 fix list: the commands -------------------------------------------------


def test_commands_never_use_a_proxy_from_the_environment(env, monkeypatch: pytest.MonkeyPatch) -> None:
    """RT3-04: the GETs to 127.0.0.1 go straight to the gate, whatever http_proxy says."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import threading

    seen: list[str] = []

    class Proxy(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            seen.append(self.path)
            data = json.dumps({"ok": True, "version": "proxy", "workspace": "/elsewhere"}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    import urllib.request

    proxy = ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    # urlopen keeps one opener made on first use: start from none, as a fresh command does.
    monkeypatch.setattr(urllib.request, "_opener", None)
    try:
        for name in ("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"):
            monkeypatch.setenv(name, f"http://127.0.0.1:{proxy.server_address[1]}")
        for name in ("no_proxy", "NO_PROXY"):
            monkeypatch.delenv(name, raising=False)
        doc, err = phone_cli.fetch_json(f"{env.gate.url}/v1/health")
        assert err is None and doc["version"] == "0.0.0-test"
        rc, out = run(phone_cli.cmd_status, args(env))
        assert "proxy" not in out and "/elsewhere" not in out
    finally:
        proxy.shutdown()
        proxy.server_close()
    assert seen == []


def test_on_never_trusts_the_workspace_of_an_unchecked_listener(env, monkeypatch: pytest.MonkeyPatch) -> None:
    """RT3-04: what answers on the gate port names a folder only after the listener check."""
    env.gate.workspace = str(env.tmp / "elsewhere")
    monkeypatch.setattr(pl, "gate_listener_state", lambda port, uid: "unknown")
    rc, out = run(phone_cli.cmd_on, args(env, dir=str(env.cell)), wait_s=2.0)
    assert "elsewhere" not in out
    assert rc == 1
    assert out.splitlines()[0] == "Phone link not working: HOLD from a phone cannot reach the gate."
    assert "does not show who listens on 127.0.0.1" in out


def test_on_says_on_only_after_a_hello_through_the_running_link(env) -> None:
    """RT3-05 with V-03: a stale listen.json and an active unit are not "on"."""
    assert run(phone_cli.cmd_on, args(env), wait_s=2.0)[0] == 0
    env.fake.stop_link()  # the process is gone; the unit still says active
    pdir = pl.phone_dir(env.cell)
    (pdir / pl.LISTEN_NAME).write_text(json.dumps({
        "schema": pl.LISTEN_SCHEMA, "address": "cell.local", "bind": "127.0.0.1", "port": 9,
        "tls_sha256": pl.cert_pin(pdir / pl.CERT_NAME), "pid": 999999}))
    env.fake.calls.clear()
    rc, out = run(phone_cli.cmd_on, args(env), wait_s=1.0)
    assert rc == 1
    assert out.splitlines()[:2] == ["Phone link not working: HOLD from a phone cannot reach the gate.",
                                    "  Why: the phone link does not answer at https://127.0.0.1:9."]
    rc, out = run(phone_cli.cmd_on, args(env, json=True), wait_s=1.0)
    doc = json.loads(out)
    assert rc == 1 and doc["ok"] is False and doc["hold_reaches_gate"] is False


@pytest.mark.parametrize("state", ["other", "none", "unknown"])
def test_status_and_on_say_why_hold_cannot_reach_the_gate(env, monkeypatch: pytest.MonkeyPatch, state: str) -> None:
    """RT3-05 with V-03: the link answers hello, but the gate listener check fails."""
    assert run(phone_cli.cmd_on, args(env), wait_s=2.0)[0] == 0
    monkeypatch.setattr(pl, "gate_listener_state", lambda port, uid: state)
    rc, out = run(phone_cli.cmd_status, args(env, dir=str(env.cell)))
    assert rc == 1
    lines = out.splitlines()
    assert lines[0] == "Phone link: running, but HOLD from a phone cannot reach the gate"
    assert lines[1].startswith("  HOLD from a phone cannot reach the gate: ")
    rc, out = run(phone_cli.cmd_status, args(env, dir=str(env.cell), json=True))
    doc = json.loads(out)
    assert doc["link"]["on"] is False and doc["link"]["hold_reaches_gate"] is False and doc["link"]["problem"]
    rc, out = run(phone_cli.cmd_on, args(env, dir=str(env.cell)), wait_s=2.0)
    assert rc == 1
    if state == "other":
        assert "is held by another user" in out  # refused before anything is changed
    else:
        assert out.startswith("Phone link not working: HOLD from a phone cannot reach the gate.")


def test_status_shows_no_facts_from_another_users_listener(env, monkeypatch: pytest.MonkeyPatch) -> None:
    """e06: what another user's process says is not shown as the gate's facts."""
    rec, _tok = env.gate.store.issue(label="Test iPhone", kind="phone")
    env.gate.devices[rec.device_id] = {"revoked": False, "kind": "phone", "label": "Test iPhone"}
    monkeypatch.setattr(pl, "gate_listener_state", lambda port, uid: "other")
    rc, out = run(phone_cli.cmd_status, args(env, dir=str(env.cell)))
    assert rc == 1
    assert rec.device_id not in out and "Phones paired: 0" in out.splitlines()
    assert f"Gate: something answers at {env.gate.url}, but 127.0.0.1:{env.gate.port} is held by another user" in out
    rc, out = run(phone_cli.cmd_list, args(env))
    assert rc == 1 and rec.device_id not in out


def test_a_new_certificate_always_restarts_the_link(env) -> None:
    """RT3-06 with V-02: certificate files deleted while the unit runs: phone on makes a new one,
    restarts the link, and prints the pin the running link presents."""
    assert run(phone_cli.cmd_on, args(env), wait_s=2.0)[0] == 0
    old_pin = env.fake.link.pin
    pdir = pl.phone_dir(env.cell)
    for name in (pl.CERT_NAME, pl.KEY_NAME):
        (pdir / name).unlink()
    env.fake.calls.clear()
    rc, out = run(phone_cli.cmd_on, args(env), wait_s=2.0)
    assert rc == 0, out
    assert ("restart", UNIT) in env.fake.verbs()
    new_pin = pl.cert_pin(pdir / pl.CERT_NAME)
    assert new_pin != old_pin and env.fake.link.pin == new_pin
    assert f"  Certificate: {pl.grouped(new_pin)}" in out
    assert pl.grouped(old_pin) not in out
    assert "  This is a new certificate: every phone must pair again (robot-gate phone pair)." in out.splitlines()


def test_ensure_link_cert_docstring_says_a_made_certificate_needs_a_restart() -> None:
    doc = pl.ensure_link_cert.__doc__ or ""
    assert "Only ``new=True``" not in doc
    assert "restarted" in doc and "neither file" in doc


@pytest.mark.parametrize("flag,value", [
    ("host", "not a host/../x?y#z"), ("host", "-rf"), ("host", "a" * 254), ("host", "robot local"),
    ("ip", "nope"), ("ip", "0.0.0.0"), ("ip", "192.168.1.300"), ("bind", "no such address"), ("bind", "::"),
])
def test_host_bind_and_ip_checked_on_every_run(env, flag: str, value: str) -> None:
    """RT3-10: the certificate exists already, and a bad --host, --bind or --ip is still refused."""
    assert run(phone_cli.cmd_on, args(env), wait_s=2.0)[0] == 0
    unit = env.home / ".config" / "systemd" / "user" / UNIT
    before = unit.read_text()
    env.fake.calls.clear()
    rc, out = run(phone_cli.cmd_on, args(env, **{flag: value}), wait_s=2.0)
    assert rc == 2, out
    assert f"--{flag}" in out or "every interface" in out
    assert unit.read_text() == before
    assert env.fake.calls == []


def test_link_refuses_a_bad_host_or_ip(tmp_path: Path) -> None:
    for kw in ({"host_name": "not a host/../x"}, {"ip": "nope"}):
        with pytest.raises(pl.LinkSetupError):
            pl.PhoneLink(pl.Config(cell_dir=tmp_path, bind="127.0.0.1", port=0, upstream_port=9,
                                   detect_lan=False, detect_mdns=False, log_stream=io.StringIO(), **kw))
    assert pl.check_host_arg("Robot.Local") == "robot.local"
    assert pl.check_host_arg("10.0.0.7") == "10.0.0.7"
    assert pl.check_ip_arg(" 192.168.1.20 ") == "192.168.1.20"


@pytest.mark.parametrize("exc", [EOFError, KeyboardInterrupt])
def test_remove_eof_or_ctrl_c_at_the_prompt(env, exc) -> None:
    """RT3-13: no traceback; it says nothing was removed."""
    rec, _tok = env.gate.store.issue(label="Test iPhone", kind="phone")
    env.gate.devices[rec.device_id] = {"revoked": False, "kind": "phone", "label": "Test iPhone"}

    def ask():
        raise exc()

    out = io.StringIO()
    rc = phone_cli.cmd_remove(SimpleNamespace(gate_port=env.gate.port, device_id=rec.device_id, ask_token=True), out,
                              stdin=_Tty(), stdout=_Tty(), env={}, read_token=ask)
    assert rc == 1
    assert out.getvalue().rstrip().splitlines()[-1] == "Nothing was removed."
    assert env.gate.devices[rec.device_id]["revoked"] is False
    assert all(r["path"] != "/v1/pair/revoke" for r in env.gate.requests)


@pytest.mark.parametrize("exc", [EOFError, KeyboardInterrupt])
def test_loose_secret_prompt_eof_or_ctrl_c(tmp_path: Path, exc) -> None:
    """RT3-13: EOF or Ctrl-C at "Close it now?" changes nothing more and prints the chmod lines."""
    cell = _loose_cell(tmp_path)

    def ask(_q):
        raise exc()

    out = io.StringIO()
    ok = phone_cli.close_loose_secrets(cell, "robot-gate phone on", out, stdin=_Tty(), stdout=_Tty(), ask=ask)
    assert ok is False
    text = out.getvalue()
    assert "Stopped at the prompt. Nothing more was changed." in text
    assert f"  chmod 700 {cell / '.robot-gate' / 'keys'}" in text.splitlines()
    assert oct(os.stat(cell / ".robot-gate" / "keys").st_mode & 0o777) == "0o755"


def test_off_never_uses_the_current_folder(env, monkeypatch: pytest.MonkeyPatch) -> None:
    """RT3-18: with the gate down, no --dir and no unit, phone off clears nothing in the current
    folder's cell; with the unit, it clears the unit's cell."""
    here = env.tmp / "here"
    here_pdir = pl.phone_dir(here)
    here_pdir.mkdir(parents=True)
    (here / "gate.yaml").write_text("robot_id: here\n")
    (here_pdir / pl.LISTEN_NAME).write_text("{}")
    pl.write_pairing_window(here_pdir, pairing_id="pair-here", expires_at_ms=2**41, code_sha256="0" * 64)
    monkeypatch.chdir(here)
    env.gate.close()
    rc, _out = run(phone_cli.cmd_off, args(env))
    assert rc == 0
    assert (here_pdir / pl.LISTEN_NAME).exists() and (here_pdir / pl.PAIR_WINDOW_NAME).exists()


def test_off_finds_the_cell_from_the_unit(env, monkeypatch: pytest.MonkeyPatch) -> None:
    sdir = env.tmp / "state dir $x"
    assert run(phone_cli.cmd_on, args(env, state_dir=str(sdir)), wait_s=2.0)[0] in (0, 1)
    unit = env.home / ".config" / "systemd" / "user" / UNIT
    assert phone_cli.unit_exec_argv(unit.read_text())[3:9] == [
        "--dir", str(env.cell), "--gate-port", str(env.gate.port), "--port", "8795"]
    sdir.mkdir(parents=True, exist_ok=True)
    pl.write_pairing_window(sdir, pairing_id="pair-x", expires_at_ms=2**41, code_sha256="0" * 64)
    monkeypatch.chdir(env.tmp)
    env.gate.close()
    assert run(phone_cli.cmd_off, args(env))[0] == 0
    assert not (sdir / pl.PAIR_WINDOW_NAME).exists()


def test_pair_gives_the_ipv4_address_when_a_name_makes_the_link_too_long(monkeypatch: pytest.MonkeyPatch) -> None:
    """From the app build: a pairing link over 160 characters cannot be read by the app, so the
    QR carries the IPv4 address instead of a long host name."""
    from robot_gate import pairing

    long_name = "robot-" + "x" * 45 + ".local"
    assert pl.link_host_ok(long_name)
    assert len(phone_cli._sample_link(long_name, 8795)) > pairing.PAIRING_LINK_MAX_LEN
    assert len(phone_cli._sample_link("192.168.100.200", 65535)) <= pairing.PAIRING_LINK_MAX_LEN
    monkeypatch.setattr(pl, "detect_lan_address", lambda: "192.168.1.20")
    out = io.StringIO()
    run = phone_cli._PairRun(SimpleNamespace(host=None, ip=None), phone_cli.PairTerminal(io.StringIO(), out, {}))
    assert run.qr_host({"address": long_name, "bind": "10.0.0.7", "port": 8795}) == "10.0.0.7"
    assert "makes the pairing link too long" in out.getvalue()
    run = phone_cli._PairRun(SimpleNamespace(host=long_name.upper(), ip=None),
                             phone_cli.PairTerminal(io.StringIO(), io.StringIO(), {}))
    assert run.qr_host({"address": "cell.local", "bind": "10.0.0.7", "port": 8795}) == "10.0.0.7"
    # A name that fits is kept.
    run = phone_cli._PairRun(SimpleNamespace(host=None, ip=None), phone_cli.PairTerminal(io.StringIO(), io.StringIO(), {}))
    assert run.qr_host({"address": "cell.local", "bind": "10.0.0.7", "port": 8795}) == "cell.local"
    # The link listens on no IPv4 address of the network (RS4-08: never the LAN address of a
    # link that listens elsewhere): refused, with --ip as the way out.
    out = io.StringIO()
    run = phone_cli._PairRun(SimpleNamespace(host=None, ip=None), phone_cli.PairTerminal(io.StringIO(), out, {}))
    with pytest.raises(phone_cli.PairFailed):
        run.qr_host({"address": long_name, "bind": "127.0.0.1", "port": 8795})
    assert "Pass --ip ADDRESS" in out.getvalue()


def test_pair_refuses_a_bad_host_or_ip_before_anything(monkeypatch: pytest.MonkeyPatch) -> None:
    """RT3-10: phone pair checks --host and --ip on every run too."""
    for kw in ({"host": "not a host/x", "ip": None}, {"host": None, "ip": "nope"}):
        out = io.StringIO()
        run = phone_cli._PairRun(SimpleNamespace(gate_port=1, dir=None, **kw),
                                 phone_cli.PairTerminal(io.StringIO(), out, {}))
        with pytest.raises(phone_cli.PairFailed) as cm:
            run.main()
        assert cm.value.code == 2
        assert ("--host" if kw["host"] else "--ip") in out.getvalue()


# --- RS4-08: the address phones are given is one the link listens on ---------------------------------


def test_rs4_08_on_refuses_a_loopback_bind_with_another_address_for_phones(env) -> None:
    rc, out = run(phone_cli.cmd_on, args(env, bind="127.0.0.1"))
    assert rc == 2, out
    assert ("the phone link would listen on 127.0.0.1, which only this computer reaches, while phones would be given "
            "another address") in out
    rc, out = run(phone_cli.cmd_on, args(env, bind="192.168.1.20", ip="192.168.1.21"))
    assert rc == 2 and "--ip 192.168.1.21 is not the address the phone link listens on (192.168.1.20)" in out
    rc, out = run(phone_cli.cmd_on, args(env, bind="192.168.1.20", host="cell.local"))
    assert rc == 2 and "--host cell.local does not lead to 192.168.1.20" in out
    assert not any(c[2] in ("enable", "restart", "start") for c in env.fake.calls if c[0] == "systemctl")
    assert not (env.home / ".config" / "systemd" / "user" / phone_cli.UNIT_NAME).exists()


def test_rs4_08_advertised_bind_problem() -> None:
    p = phone_cli.advertised_bind_problem
    assert p("127.0.0.1", host=None, ip="127.0.0.1") is None  # tests on this computer only
    assert p("127.0.0.1", host="localhost", ip=None) is None
    assert p("127.0.0.1", host=None, ip=None) is not None
    assert p("192.168.1.20", host=None, ip=None) is None
    assert p("192.168.1.20", host=None, ip="192.168.1.20") is None
    assert p("192.168.1.20", host=None, ip="10.0.0.7") is not None


def test_rs4_08_the_link_never_gives_phones_an_address_it_does_not_listen_on(env) -> None:
    with pytest.raises(pl.LinkSetupError, match="listens on 127.0.0.1 but would give phones 192.168.1.20"):
        pl.PhoneLink(pl.Config(cell_dir=env.cell, bind="127.0.0.1", port=0, upstream_port=env.gate.port,
                               detect_lan=False, detect_mdns=False, ip="192.168.1.20",
                               log_stream=io.StringIO())).start()
    assert pl.read_listen_info(pl.phone_dir(env.cell)) is None
    # The LAN address it found by itself is not where it listens: phones get the address it listens on.
    link = pl.PhoneLink(pl.Config(cell_dir=env.cell, bind="127.0.0.1", port=0, upstream_port=env.gate.port,
                                  detect_lan=False, lan_ip="192.168.1.20", detect_mdns=False,
                                  log_stream=io.StringIO()))
    link.start()
    try:
        assert pl.read_listen_info(pl.phone_dir(env.cell))["address"] == "127.0.0.1"
    finally:
        link.stop()


def test_rs4_08_status_says_on_only_after_a_hello_at_the_address_phones_use(env) -> None:
    env.fake.active = "active"
    link = _running_link(env)
    try:
        assert run(phone_cli.cmd_status, args(env))[1].startswith("Phone link: on")
        env.names["cell.local"] = ["192.168.1.99"]
        rc, out = run(phone_cli.cmd_status, args(env))
        assert rc == 1 and not out.startswith("Phone link: on"), out
        assert ("the phone link is not answering as itself: phones are given cell.local, which points to "
                "192.168.1.99, but the link listens on 127.0.0.1") in out
        doc = json.loads(run(phone_cli.cmd_status, args(env, json=True))[1])
        assert doc["link"]["on"] is False and doc["link"]["address"] is None
    finally:
        link.stop()


# --- RS4-04: phone off refuses when it cannot learn whether the robot is armed ------------------


@pytest.mark.parametrize("gap", ["no_full_auto", "no_mode", "no_answer"])
def test_rs4_04_off_refuses_when_the_gate_does_not_say(env, gap: str) -> None:
    """The reviewer's case: a gate that did not answer the motion reads was taken as disarmed,
    and the link (every phone's HOLD path) was turned off."""
    assert run(phone_cli.cmd_on, args(env), wait_s=2.0)[0] == 0
    env.fake.calls.clear()
    if gap == "no_full_auto":
        env.gate.answers["/v1/autonomy/full-auto"] = (500, {"detail": "busy"})
    elif gap == "no_mode":
        env.gate.answers["/v1/health"] = (200, {"ok": True, "version": env.gate.version})
    else:
        env.gate.answers["/v1/health"] = (500, {"detail": "busy"})
        env.gate.answers["/v1/autonomy/full-auto"] = (500, {"detail": "busy"})
    rc, out = run(phone_cli.cmd_off, args(env))
    assert rc == 1, out
    assert out.splitlines() == [
        "The gate did not say whether the robot is armed or in full auto, so the phone link stays on. "
        "Phones keep their HOLD button.",
        "Next: robot-gate phone status, then robot-gate phone off again",
    ]
    assert env.fake.calls == []
    assert all(r["method"] == "GET" for r in env.gate.requests)


def test_rs4_04_off_goes_ahead_when_no_gate_listens(env) -> None:
    assert run(phone_cli.cmd_on, args(env), wait_s=2.0)[0] == 0
    env.gate.close()
    rc, out = run(phone_cli.cmd_off, args(env))
    assert rc == 0, out
    assert out.splitlines()[0] == "Phone link off. Phones can no longer reach this robot, including their HOLD button."


# --- RS3-11: phone remove while armed, and a device already removed ------------------------------


def _approver_device(env) -> str:
    rec, _tok = env.gate.store.issue(label="Test iPhone", kind="phone")
    env.gate.devices[rec.device_id] = {"revoked": False, "kind": "phone", "label": "Test iPhone",
                                       "principal_id": "approver-test", "provisional": False}
    return rec.device_id


@pytest.mark.parametrize("state,first", [("armed", "The robot is armed."), ("full_auto", "Full auto is on."),
                                         ("unknown", "The gate did not say whether the robot is armed or in full auto.")])
@pytest.mark.parametrize("answer", ["", "n", "y"])
def test_rs3_11_remove_asks_before_taking_an_approver_phone_while_armed(env, state: str, first: str,
                                                                        answer: str) -> None:
    """The reviewer's case: removing an approver's phone while armed said nothing; that phone
    could then no longer disarm, drop to L0 or end full auto."""
    dev = _approver_device(env)
    if state == "armed":
        env.gate.mode = "armed"
    elif state == "full_auto":
        env.gate.full_auto = True
    else:
        env.gate.answers["/v1/autonomy/full-auto"] = (500, {"detail": "busy"})
    asked: list[str] = []

    def ask(q: str) -> str:
        asked.append(q)
        return answer

    out = io.StringIO()
    rc = phone_cli.cmd_remove(SimpleNamespace(gate_port=env.gate.port, device_id=dev, ask_token=True), out,
                              stdin=_Tty(), stdout=_Tty(), env={}, read_token=lambda: CLEAR, ask=ask)
    assert asked == [f"{first} This phone will only be able to send HOLD. Remove it anyway? [y/N] "]
    if answer == "y":
        assert rc == 0 and env.gate.devices[dev]["revoked"] is True
    else:
        assert rc == 1 and out.getvalue().splitlines() == ["Nothing was removed."]
        assert env.gate.devices[dev]["revoked"] is False
        assert all(r["path"] != "/v1/pair/revoke" for r in env.gate.requests)


def test_rs3_11_remove_does_not_ask_while_disarmed_or_for_a_phone_without_a_key(env) -> None:
    dev = _approver_device(env)
    out = io.StringIO()
    rc = phone_cli.cmd_remove(SimpleNamespace(gate_port=env.gate.port, device_id=dev, ask_token=True), out,
                              stdin=_Tty(), stdout=_Tty(), env={}, read_token=lambda: CLEAR,
                              ask=lambda q: pytest.fail("asked while disarmed"))
    assert rc == 0, out.getvalue()
    env.gate.mode = "armed"
    rec, _tok = env.gate.store.issue(label="Viewer", kind="phone")
    env.gate.devices[rec.device_id] = {"revoked": False, "kind": "phone", "label": "Viewer"}
    rc = phone_cli.cmd_remove(SimpleNamespace(gate_port=env.gate.port, device_id=rec.device_id, ask_token=True),
                              io.StringIO(), stdin=_Tty(), stdout=_Tty(), env={}, read_token=lambda: CLEAR,
                              ask=lambda q: pytest.fail("asked for a phone that is not an approver's"))
    assert rc == 0


def test_rs3_11_a_device_already_removed_is_said_so(env) -> None:
    dev = _approver_device(env)
    env.gate.devices[dev]["revoked"] = True
    out = io.StringIO()
    rc = phone_cli.cmd_remove(SimpleNamespace(gate_port=env.gate.port, device_id=dev), out,
                              stdin=_Tty(), stdout=_Tty(), env={}, read_token=lambda: pytest.fail("token asked"),
                              ask=lambda q: pytest.fail("asked"))
    assert rc == 0
    assert out.getvalue().splitlines() == [f"{dev} was already removed. It cannot reach the gate. Nothing was changed.",
                                           "Next: robot-gate phone status"]
    assert all(r["method"] == "GET" for r in env.gate.requests)


# --- RS4-07: the folder check looks through links and at owners -----------------------------------


def _tidy_cell(tmp_path: Path) -> Path:
    cell = tmp_path / "cell"
    keys = cell / ".robot-gate" / "keys"
    keys.mkdir(parents=True)
    (cell / "gate.yaml").write_text("robot_id: test\n")
    os.chmod(cell / ".robot-gate", 0o755)
    os.chmod(keys, 0o700)
    return cell


@pytest.mark.parametrize("which", ["keys", "state"])
def test_rs4_07_a_secret_folder_that_is_a_link_is_reported(tmp_path: Path, which: str) -> None:
    """The reviewer's case: `.robot-gate` (or `keys`) linked to a 0777 folder on another disk
    passed the check, and go-live said the secret folders were closed to other users."""
    cell = _tidy_cell(tmp_path)
    shared = tmp_path / "usb"
    shared.mkdir()
    os.chmod(shared, 0o777)
    if which == "keys":
        link = cell / ".robot-gate" / "keys"
        link.rmdir()
    else:
        link = cell / ".robot-gate"
        (shared / "keys").mkdir()
        os.chmod(shared / "keys", 0o700)
        (link / "keys").rmdir()
        link.rmdir()
    link.symlink_to(shared)
    loose = phone_cli.loose_secrets(cell)
    linked = [i for i in loose if i.path == link]
    assert linked and not linked[0].fixable
    assert linked[0].describe() == f"The secret folder {link} is a symbolic link to {shared}, so its mode protects nothing"
    assert linked[0].chmod_line() == f"replace the link {link} with a real folder (mode 700) that holds the same files"
    out = _Tty()
    assert phone_cli.close_loose_secrets(cell, "robot-gate phone on", out, stdin=_Tty(), stdout=out,
                                         ask=lambda q: pytest.fail("a link is never offered a chmod")) is False
    text = out.getvalue()
    assert f"robot-gate phone on: the secret folder {link} is a symbolic link to {shared}" in text
    assert "Fix it first, then run this again:" in text or "Fix them first, then run this again:" in text
    assert oct(os.stat(shared).st_mode & 0o777) == "0o777"


def test_rs4_07_a_secret_folder_of_another_user_is_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The reviewer's case: a secret folder owned by another user, mode 0755, passed."""
    cell = _tidy_cell(tmp_path)
    real_uid = os.getuid()
    monkeypatch.setattr(phone_cli.os, "getuid", lambda: real_uid + 4242)
    loose = phone_cli.loose_secrets(cell)
    keys = [i for i in loose if i.path == cell / ".robot-gate" / "keys"]
    assert keys and not keys[0].fixable
    assert keys[0].describe() == f"The secret folder {cell / '.robot-gate' / 'keys'} belongs to another user (uid {real_uid})"
    assert "sudo chown" in keys[0].chmod_line()


def test_rs4_07_closing_never_follows_a_link(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The folder is replaced by a link between the check and the chmod: the chmod refuses and
    the link's target keeps its mode."""
    cell = _tidy_cell(tmp_path)
    target = tmp_path / "elsewhere"
    target.mkdir()
    os.chmod(target, 0o777)
    keys = cell / ".robot-gate" / "keys"
    keys.rmdir()
    keys.symlink_to(target)
    item = phone_cli.LooseSecret(keys, "folder", 0o777, 0o077)
    monkeypatch.setattr(phone_cli, "loose_secrets", lambda c, state_dir=None: [item])
    out = _Tty()
    assert phone_cli.close_loose_secrets(cell, "robot-gate phone on", out, stdin=_Tty(), stdout=out,
                                         ask=lambda q: "y") is False
    assert "Could not change it (" in out.getvalue()
    assert oct(os.stat(target).st_mode & 0o777) == "0o777"



# --- RS4-11: the unit runs the robot-gate that wrote it ---------------------------------------------


def test_rs4_11_exec_start_is_the_running_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The reviewer's case: run from a venv, the unit named the robot-gate first on PATH, another
    installation."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.delenv("UV_CACHE_DIR", raising=False)
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    venv_cmd = tmp_path / "project" / ".venv" / "bin" / "robot-gate"
    venv_cmd.parent.mkdir(parents=True)
    venv_cmd.write_text("#!/bin/sh\n")
    venv_cmd.chmod(0o755)
    on_path = tmp_path / "home" / ".local" / "bin" / "robot-gate"
    monkeypatch.setattr(phone_cli.shutil, "which", lambda name: str(on_path))
    monkeypatch.setattr(phone_cli, "_command_version", lambda path: pytest.fail("the running command needs no check"))
    monkeypatch.setattr(phone_cli.sys, "argv", [str(venv_cmd), "install-systemd"])
    assert phone_cli.robot_gate_executable() == str(venv_cmd)
    # python -m robot_gate.cli: the robot-gate next to this Python.
    monkeypatch.setattr(phone_cli.sys, "argv", ["/x/robot_gate/cli.py"])
    monkeypatch.setattr(phone_cli.sys, "executable", str(venv_cmd.parent / "python3"))
    assert phone_cli.robot_gate_executable() == str(venv_cmd)


def test_rs4_11_another_version_on_path_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.delenv("UV_CACHE_DIR", raising=False)
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    on_path = tmp_path / "home" / ".local" / "bin" / "robot-gate"
    monkeypatch.setattr(phone_cli, "_running_commands", lambda: [])
    monkeypatch.setattr(phone_cli.shutil, "which", lambda name: str(on_path))
    monkeypatch.setattr(phone_cli, "_command_version", lambda path: "0.0.1")
    with pytest.raises(pl.LinkSetupError) as exc:
        phone_cli.robot_gate_executable()
    assert str(exc.value) == (f"the robot-gate on this computer's PATH ({on_path}) is 0.0.1 and this command is "
                              f"{phone_cli.__version__}, so a service started from it would not match. Run this "
                              "command as the robot-gate the service should use, by its full path")


def test_rs4_16_never_a_vpn_is_said_only_of_the_default_bind() -> None:
    """--bind ADDRESS listens where it is told. The default refuses the tailnet range and the
    interface names it knows; no text says "never a VPN" (FIXLIST-gate-3 N9: a name check cannot
    know every VPN)."""
    import argparse

    from robot_gate import cli

    parser = cli.build_parser()
    sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    phone = sub.choices["phone"]
    phone_sub = next(a for a in phone._actions if isinstance(a, argparse._SubParsersAction))
    bind = next(a for a in phone_sub.choices["on"]._actions if "--bind" in a.option_strings)
    assert ("default route, refused when it is in the tailnet range or on an interface whose name marks a VPN, "
            "tunnel or container;") in bind.help
    assert "never a VPN" not in bind.help
    assert "an address given here is used as given" in bind.help
    repo = Path(__file__).resolve().parents[2]
    for doc in (repo / "README.md", repo / "robot-gate" / "README.md", repo / "docs" / "GATE_HOST_HARDENING.md"):
        text = " ".join(doc.read_text().split())
        assert "never on a VPN or tailnet interface" not in text, doc
        assert "never a VPN or tailnet interface; `--bind ADDRESS` picks" not in text, doc
        assert "never picks a VPN" not in text, doc
        assert "It cannot recognise every VPN by name" in text or doc.parent == repo, doc


# --- the gate's own state in the phone commands (robot_gate.gate_state) -----------------------


def _recorded(name: str) -> dict[str, Any]:
    """One recorded ``GET /v1/ready`` reply (tests/fixtures/glance/vectors.json)."""
    doc = json.loads((Path(__file__).parent / "fixtures" / "glance" / "vectors.json").read_text(encoding="utf-8"))
    return next(v["ready"] for v in doc["vectors"] if v["name"] == name)


@pytest.mark.parametrize("link_on", [False, True])
def test_status_during_a_hold_starts_and_ends_with_it(env, link_on: bool) -> None:
    if link_on:
        assert run(phone_cli.cmd_on, args(env), wait_s=2.0)[0] == 0
    ready = _recorded("hold_console")
    env.gate.ready_status, env.gate.ready_doc = 200, ready
    rc, out = run(phone_cli.cmd_status, args(env))
    lines = out.splitlines()
    assert lines[0] == f"[X] ON HOLD  cell: {ready['glance']['reason']}"
    assert "Phone link: " + ("on" if link_on else "off") in lines
    assert lines[-1] == f"Next: robot-gate hold release --dir {env.cell}"
    assert "go-live" not in out
    doc = json.loads(run(phone_cli.cmd_status, args(env, json=True))[1])
    assert doc["hold_latched"] is True and doc["glance"]["code"] == "hold_latched"
    assert all(r["method"] == "GET" for r in env.gate.requests)


def test_status_of_a_gate_that_sends_no_hold_field_says_not_known(env) -> None:
    doc = json.loads(run(phone_cli.cmd_status, args(env, json=True))[1])
    assert doc["hold_latched"] is None and doc["glance"] is None


def test_a_stopped_gate_is_named_by_its_own_service(env, monkeypatch: pytest.MonkeyPatch) -> None:
    unit = env.home / ".config" / "systemd" / "user" / "bob-gate.service"
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text(f"[Service]\nExecStart=/usr/bin/robot-gate serve --dir {env.cell} --port {env.gate.port}\n")
    env.gate.close()
    for cmd in (phone_cli.cmd_on, phone_cli.cmd_list):
        rc, out = run(cmd, args(env, dir=str(env.cell)))
        assert rc == 1 and "Next: start the gate (systemctl --user start bob-gate.service)" in out, out
        assert "<cell>" not in out
    unit.unlink()
    rc, out = run(phone_cli.cmd_list, args(env, dir=str(env.cell)))
    assert out.splitlines()[-1] == (f"Next: start the gate (robot-gate install-systemd --user-unit --dir {env.cell} "
                                    f"--port {env.gate.port} --now)")


def test_the_restart_line_names_the_service_the_gate_runs_as(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(phone_cli, "find_gate_unit", lambda port: "bob-gate.service")
    assert phone_cli.token_restart_lines(8785)[1] == (
        "   Restarting the gate fixes it: systemctl --user restart bob-gate.service (then run this again).")
    monkeypatch.setattr(phone_cli, "find_gate_unit", lambda port: None)
    assert phone_cli.token_restart_lines(8785) == phone_cli.TOKEN_RESTART_LINES


@pytest.mark.parametrize("safety, words", [
    ('estop: {devices: []}', "No stop device is declared yet. In an emergency, cut the robot's power."),
    ('stop_means: {kind: power_switch}', "Use the robot's power switch for emergencies."),
])
def test_no_red_estop_is_named_on_a_cell_without_one(env, safety: str, words: str) -> None:
    declare_stop(env.cell, safety)
    rc, out = run(phone_cli.cmd_on, args(env), wait_s=2.0)
    assert rc == 0 and f"Software HOLD (0 PL/SIL). {words}" in out.splitlines(), out
    rc, off = run(phone_cli.cmd_off, args(env))
    assert rc == 0 and off.splitlines()[1] == (
        f"{words} The gate itself was not touched and keeps running for this computer.")
    assert "red E-stop" not in out + off
