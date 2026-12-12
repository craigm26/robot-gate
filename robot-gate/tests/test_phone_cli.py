"""Tests for `robot-gate phone on|off|status|list|remove` (robot_gate.phone_cli).

systemctl and loginctl are always faked (tests/conftest.py refuses the real ones); the home and
config folders are temporary; the gate is a mock on a random loopback port.
"""

from __future__ import annotations

import io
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

UNIT = phone_cli.UNIT_NAME


class FakeSystemd:
    """Records every service-tool call. ``restart`` of the phone unit publishes listen.json, as the
    real unit does once it listens."""

    def __init__(self, cell: Path, *, manager: str = "running", active: str = "inactive", linger: str = "no",
                 fail: str | None = None) -> None:
        self.cell = cell
        self.manager = manager
        self.active = active
        self.linger = linger
        self.fail = fail
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str], **_kw: Any) -> phone_cli.ToolResult:
        phone_cli.check_service_argv(argv)  # the same guard the real function applies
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
            pdir = pl.phone_dir(self.cell)
            pin = pl.cert_pin(pdir / pl.CERT_NAME)
            (pdir / pl.LISTEN_NAME).write_text(json.dumps({
                "schema": pl.LISTEN_SCHEMA, "address": "cell.local", "bind": "192.168.1.20", "port": 8795,
                "tls_sha256": pin, "gate_url": "http://127.0.0.1:8785", "pid": 1, "version": "x",
            }))
            self.active = "active"
        if verb == "disable":
            self.active = "inactive"
        return phone_cli.ToolResult(0, "")

    def verbs(self) -> list[tuple[str, ...]]:
        return [tuple(c[2:]) if c[0] == "systemctl" else tuple(c) for c in self.calls]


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
    gate = MockGate(cell, workspace=str(cell))
    fake = FakeSystemd(cell)
    monkeypatch.setattr(phone_cli, "run_service_tool", fake)
    monkeypatch.setattr(phone_cli, "find_gate_unit", lambda port: "robot-gate.service")
    monkeypatch.setattr(pl, "detect_lan_address", lambda: "192.168.1.20")
    monkeypatch.setattr(pl, "mdns_name", lambda: "cell.local")
    try:
        yield SimpleNamespace(home=home, cell=cell, gate=gate, fake=fake, tmp=tmp_path)
    finally:
        gate.close()


def args(e, **kw: Any) -> SimpleNamespace:
    base = dict(gate=e.gate.url, dir=None, json=False, port=None, bind=None, host=None, ip=None,
                surface=None, model_surface=None)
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


def _unit(gate_unit: str | None = "robot-gate.service", python: str = "/home/u/.local/share/uv/tools/robot-gate/bin/python") -> str:
    argv = phone_cli.serve_argv(cell=Path("/home/u/cell"), gate_url="http://127.0.0.1:8785", port=8795, bind="lan",
                                host=None, ip=None, python=python)
    return phone_cli.render_unit(exec_argv=argv, gate_unit=gate_unit, gate_port=8785, port=8795)


def test_unit_text() -> None:
    text = _unit()
    lines = text.splitlines()
    exec_line = next(ln for ln in lines if ln.startswith("ExecStart="))
    assert exec_line == ("ExecStart=/home/u/.local/share/uv/tools/robot-gate/bin/python -I -m robot_gate.cli phone "
                         "serve --dir /home/u/cell --gate http://127.0.0.1:8785 --port 8795 --bind lan")
    for want in ("After=robot-gate.service", "PartOf=robot-gate.service", "Restart=on-failure",
                 "WantedBy=default.target robot-gate.service", "NoNewPrivileges=yes", "UMask=0077",
                 "MemoryDenyWriteExecute=yes", "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK",
                 "SystemCallFilter=@system-service"):
        assert want in lines, want
    assert "0 PL/SIL" in text
    # A user unit: no User=, no system targets, nothing that starts or restarts the gate.
    for never in ("User=", "multi-user.target", "ExecStartPre", "ExecStartPost", "ExecStop", "systemctl",
                  "Requires=", "BindsTo=", "0.0.0.0", "PrivateUsers", "ProtectHome", "emergency"):
        assert never not in text, never


def test_unit_without_a_gate_unit() -> None:
    text = _unit(gate_unit=None)
    assert "After=" not in text and "PartOf=" not in text
    assert "WantedBy=default.target\n" in text


def test_unit_needs_an_absolute_exec_and_quotes_paths() -> None:
    with pytest.raises(ValueError):
        _unit(python="python3")
    argv = phone_cli.serve_argv(cell=Path("/home/u/my cell %x"), gate_url="http://127.0.0.1:8785", port=8795,
                                bind="lan", host="cell.local", ip=None, python="/opt/py/bin/python",
                                surfaces=("hearaura-cockpit",), model_surfaces=("hearaura-bob",))
    text = phone_cli.render_unit(exec_argv=argv, gate_unit=None, gate_port=8785, port=8795)
    assert '--dir "/home/u/my cell %%x"' in text
    assert "--host cell.local --surface hearaura-cockpit --model-surface hearaura-bob" in text
    with pytest.raises(ValueError):
        phone_cli.render_unit(exec_argv=["/p", "/a\nb"], gate_unit=None, gate_port=1, port=1)


def test_service_python_is_absolute_and_not_resolved() -> None:
    p = phone_cli.service_python()
    assert Path(p).is_absolute()
    assert p == str(Path(sys.executable).absolute())


@pytest.mark.parametrize("text,want", [
    ("0::/user.slice/user-1000.slice/user@1000.service/app.slice/robot-gate.service\n", "robot-gate.service"),
    ("0::/user.slice/user-1000.slice/user@1000.service/robot-gate-bob.service\n", "robot-gate-bob.service"),
    ("0::/user.slice/user-1000.slice/user@1000.service/app.slice/robot-gate-phone.service\n", None),
    ("0::/system.slice/robot-gate.service\n", None),
    ("0::/user.slice/user-1000.slice/session-3.scope\n", None),
])
def test_unit_from_cgroup(text: str, want: str | None) -> None:
    assert phone_cli.unit_from_cgroup(text) == want


# --- phone on ------------------------------------------------------------------------------


def test_on_writes_the_unit_and_starts_only_the_link(env) -> None:
    rc, out = run(phone_cli.cmd_on, args(env), wait_s=2.0)
    assert rc == 0, out
    unit = env.home / ".config" / "systemd" / "user" / UNIT
    text = unit.read_text()
    assert f"--dir {env.cell}" in text and f"--gate {env.gate.url}" in text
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
    assert out.splitlines() == [
        "Phone link on.",
        "  Address:     https://cell.local:8795",
        f"  Certificate: {pl.grouped(pin)}  (new: phones pair again)",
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


def test_on_refuses_a_remote_gate_url(env) -> None:
    rc, out = run(phone_cli.cmd_on, args(env, gate="http://192.168.1.5:8785"))
    assert rc == 2 and "this machine only" in out
    assert env.fake.calls == []


def test_on_without_a_user_manager_prints_the_serve_line(env) -> None:
    env.fake.manager = "offline"
    rc, out = run(phone_cli.cmd_on, args(env))
    assert rc == 1
    assert "no systemd user manager" in out
    assert re.search(r"^  robot-gate phone serve --dir \S+ --gate http://127\.0\.0\.1:\d+ --port 8795 --bind lan$",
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
    env.fake.active = "active"
    pl.write_pairing_window(pl.phone_dir(env.cell), pairing_id="p", expires_at_ms=2**41)
    rc, out = run(phone_cli.cmd_off, args(env))
    assert rc == 0
    assert env.fake.verbs() == [("is-system-running",), ("disable", "--now", UNIT)]
    assert out.splitlines() == [
        "Phone link off. Phones can no longer reach this robot, including their HOLD button.",
        "Use the red E-stop for emergencies. The gate itself was not touched and keeps running for this computer.",
        "Next: robot-gate phone on (when phones should reach this robot again)",
    ]
    assert not (pl.phone_dir(env.cell) / pl.PAIR_WINDOW_NAME).exists()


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
                                       "issued_at_utc": "2026-12-11T00:00:00Z"}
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
        f"Gate: {env.gate.url} (robot-gate 0.0.0-test), cell {env.cell}",
        f'Phones paired: 1 ({rec.device_id} "Test iPhone")',
        "Approvers pinned: 1",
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


def test_list_public_facts_only(env) -> None:
    rec, tok = env.gate.store.issue(label="Test iPhone", kind="phone")
    env.gate.devices[rec.device_id] = {"revoked": False, "kind": "phone", "label": "Test iPhone",
                                       "issued_at_utc": "2026-12-11T00:00:00Z", "token_sha256": "f" * 64}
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
    rc = phone_cli.cmd_remove(SimpleNamespace(gate=env.gate.url, device_id="dev-1"), out,
                              stdin=io.StringIO(), stdout=io.StringIO(), env={},
                              read_token=lambda: pytest.fail("token asked"))
    assert rc == 2
    assert "refused" in out.getvalue() and "terminal" in out.getvalue()
    assert env.gate.requests == []


def test_remove_refused_in_an_agent_session(env) -> None:
    for marker in ("CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "GEMINI_CLI", "ANTIGRAVITY_CONVERSATION_ID"):
        out = io.StringIO()
        rc = phone_cli.cmd_remove(SimpleNamespace(gate=env.gate.url, device_id="dev-1"), out,
                                  stdin=_Tty(), stdout=_Tty(), env={marker: "1"},
                                  read_token=lambda: pytest.fail("token asked"))
        assert rc == 2, marker
        assert "AI agent" in out.getvalue()
    assert env.gate.requests == []


def test_remove_at_a_terminal_revokes_at_the_gate(env) -> None:
    rec, _tok = env.gate.store.issue(label="Test iPhone", kind="phone")
    env.gate.devices[rec.device_id] = {"revoked": False, "kind": "phone", "label": "Test iPhone"}
    out = io.StringIO()
    rc = phone_cli.cmd_remove(SimpleNamespace(gate=env.gate.url, device_id=rec.device_id), out,
                              stdin=_Tty(), stdout=_Tty(), env={}, read_token=lambda: CLEAR)
    assert rc == 0, out.getvalue()
    assert CLEAR not in out.getvalue()
    assert env.gate.devices[rec.device_id]["revoked"] is True
    assert out.getvalue().rstrip().splitlines()[-1] == "Next: robot-gate phone list"
    bad = io.StringIO()
    rc = phone_cli.cmd_remove(SimpleNamespace(gate=env.gate.url, device_id=rec.device_id), bad,
                              stdin=_Tty(), stdout=_Tty(), env={}, read_token=lambda: "wrong-token")
    assert rc == 1 and "did not accept the clear token" in bad.getvalue() and "wrong-token" not in bad.getvalue()


def test_revoke_device_checks_the_id_first(env) -> None:
    with pytest.raises(pl.ConsoleRequestFailed):
        phone_cli.revoke_device(env.gate.url, "dev 1; x", clear_token=CLEAR)
    assert env.gate.requests == []


# --- The command line --------------------------------------------------------------------------


def test_phone_group_in_the_cli(capsys: pytest.CaptureFixture[str]) -> None:
    from robot_gate import cli

    with pytest.raises(SystemExit) as exc:
        cli.main(["phone", "--help"])
    assert exc.value.code == 0
    text = capsys.readouterr().out
    for cmd in ("on", "off", "status", "list", "remove", "serve"):
        assert cmd in text
    for never in ("pair ", "go-live", "estop"):
        assert never not in text.split("positional arguments:")[1].split("options:")[0]


def test_remove_from_the_cli_without_a_terminal(env, capsys: pytest.CaptureFixture[str],
                                                monkeypatch: pytest.MonkeyPatch) -> None:
    from robot_gate import cli

    monkeypatch.setattr(sys, "stdin", io.StringIO())
    rc = cli.main(["phone", "remove", "dev-1", "--gate", env.gate.url])
    assert rc == 2
    assert "refused" in capsys.readouterr().out
    assert env.gate.requests == []


def test_gate_url_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GRAFT_CELL_URL", raising=False)
    assert phone_cli.resolve_gate_url(None) == ("http://127.0.0.1:8785", 8785)
    monkeypatch.setenv("GRAFT_CELL_URL", "http://localhost:9100")
    assert phone_cli.resolve_gate_url(None) == ("http://127.0.0.1:9100", 9100)
    assert phone_cli.resolve_gate_url("http://127.0.0.1:9200") == ("http://127.0.0.1:9200", 9200)


def test_dir_default(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    assert phone_cli.resolve_cell_dir(None, None) == tmp_path.resolve()
    assert phone_cli.resolve_cell_dir(None, {"workspace": str(tmp_path / "w")}) == (tmp_path / "w").resolve()
    assert phone_cli.resolve_cell_dir(str(tmp_path / "d"), {"workspace": "/x"}) == (tmp_path / "d").resolve()


def test_no_real_unit_or_home_touched(env) -> None:
    run(phone_cli.cmd_on, args(env), wait_s=2.0)
    real = Path(os.path.expanduser("~"))
    assert real == env.home
