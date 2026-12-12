"""`robot-gate init` signs by default, and `install-systemd --user-unit [--now]` writes and starts
the gate as a systemd user unit (SPEC-PAIRING section 5).

systemctl and loginctl are always faked (tests/conftest.py refuses the real ones); the home and
config folders are temporary; nothing here starts a real gate.
"""

from __future__ import annotations

import json
import stat
from pathlib import Path
from typing import Any

import pytest

from robot_gate import cli
from robot_gate import phone_cli

REPO = Path(__file__).resolve().parents[2]


class FakeSystemd:
    def __init__(self, *, manager: str = "running", active: str = "inactive", fail: str | None = None) -> None:
        self.manager = manager
        self.active = active
        self.fail = fail
        self.calls: list[tuple[list[str], dict[str, Any]]] = []

    def __call__(self, argv: list[str], **kw: Any) -> phone_cli.ToolResult:
        phone_cli.check_service_argv(argv, allow_gate_start=bool(kw.get("allow_gate_start")))
        self.calls.append((list(argv), dict(kw)))
        if argv[0] == "loginctl":
            return phone_cli.ToolResult(0, "yes\n")
        verb = argv[2]
        if self.fail == verb:
            return phone_cli.ToolResult(1, "", f"Failed to {verb}: test\n")
        if verb == "is-system-running":
            return phone_cli.ToolResult(0 if self.manager == "running" else 1, self.manager + "\n")
        if verb == "is-active":
            return phone_cli.ToolResult(0 if self.active == "active" else 3, self.active + "\n")
        if verb == "start":
            self.active = "active"
        return phone_cli.ToolResult(0, "")

    def argvs(self) -> list[list[str]]:
        return [a for a, _ in self.calls]


@pytest.fixture()
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(h / ".config"))
    return h


@pytest.fixture()
def cell(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> Path:
    ws = tmp_path / "cell"
    assert cli.main(["init", "--dir", str(ws)]) == 0
    capsys.readouterr()
    return ws


@pytest.fixture()
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeSystemd:
    f = FakeSystemd()
    monkeypatch.setattr(phone_cli, "run_service_tool", f)
    monkeypatch.setattr(phone_cli, "robot_gate_executable", lambda: "/home/u/.local/bin/robot-gate")
    monkeypatch.setattr(phone_cli, "port_holders", lambda port, addresses=None: [])
    monkeypatch.setattr(cli, "_wait_for_gate_health", lambda port, timeout_s: {"ok": True})
    return f


# --- init -----------------------------------------------------------------------------------------


def test_init_signs_by_default(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    ws = tmp_path / "cell"
    assert cli.main(["init", "--dir", str(ws)]) == 0
    out = capsys.readouterr().out
    assert "(signed, ML-DSA-65 + Ed25519)" in out
    assert out.rstrip().splitlines()[-1] == f"Next: robot-gate install-systemd --user-unit --dir {ws.resolve()} --now"
    assert "signature:" in (ws / "ROBOT.md").read_text(encoding="utf-8").lower() or any(
        (ws / ".robot-gate" / "keys").iterdir())
    assert stat.S_IMODE((ws / ".robot-gate" / "keys").stat().st_mode) == 0o700
    # init's own state folder is never left writable by group or others.
    assert stat.S_IMODE((ws / ".robot-gate").stat().st_mode) & 0o022 == 0
    # No E-stop device is written by init (it is recorded later by a person).
    assert "estop" not in (ws / "gate.yaml").read_text(encoding="utf-8").lower()
    assert cli.main(["check", "--dir", str(ws), "--sim-only"]) == 0


def test_init_no_sign_and_sign_flags(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    ws = tmp_path / "plain"
    assert cli.main(["init", "--dir", str(ws), "--no-sign"]) == 0
    out = capsys.readouterr().out
    assert "(unsigned)" in out and "--no-sign" in out
    assert not (ws / ".robot-gate" / "keys").exists()
    ws2 = tmp_path / "signed"
    assert cli.main(["init", "--dir", str(ws2), "--sign"]) == 0
    assert "(signed, ML-DSA-65 + Ed25519)" in capsys.readouterr().out
    parser = cli.build_parser()
    assert parser.parse_args(["init"]).sign is None
    assert parser.parse_args(["init", "--sign"]).sign is True
    assert parser.parse_args(["init", "--no-sign"]).sign is False


def test_init_signs_under_the_manifest_lock(tmp_path: Path, capsys: pytest.CaptureFixture[str],
                                            monkeypatch: pytest.MonkeyPatch) -> None:
    """init holds the lock every writer of ROBOT.md holds (FIXLIST-gate-2, shared names) while it
    signs and replaces ROBOT.md, and the result verifies. A held lock makes it say so plainly."""
    import fcntl
    import os

    from robot_gate import golive
    from robot_gate.manifest import verify_manifest_signature

    held: list[bool] = []
    real = golive.sign_manifest_text

    def probe(text: str, key: Path, kid: str) -> str:
        fd = os.open(str(ws / ".robot-gate" / "manifest.lock"), os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            held.append(False)
        except BlockingIOError:
            held.append(True)
        finally:
            os.close(fd)
        return real(text, key, kid)

    monkeypatch.setattr(golive, "sign_manifest_text", probe)
    ws = tmp_path / "cell"
    assert cli.main(["init", "--dir", str(ws)]) == 0
    assert held == [True]
    keys = sorted((ws / ".robot-gate" / "keys").iterdir())
    pub = next(p for p in keys if ".pub." in p.name)
    assert verify_manifest_signature(ws / "ROBOT.md", pub).valid
    assert stat.S_IMODE((ws / ".robot-gate" / "manifest.lock").stat().st_mode) == 0o600
    # Another writer holds the lock: init waits, then says so (no traceback).
    monkeypatch.setattr(golive, "MANIFEST_LOCK_WAIT_S", 0.2)
    fd = os.open(str(ws / ".robot-gate" / "manifest.lock"), os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        capsys.readouterr()
        assert cli.main(["init", "--dir", str(ws), "--force"]) == 2
    finally:
        os.close(fd)
    assert "another program is changing ROBOT.md now (it holds the manifest lock)" in capsys.readouterr().err


# --- install-systemd --user-unit ----------------------------------------------------------------


def test_user_unit_text(cell: Path, home: Path, fake: FakeSystemd, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["install-systemd", "--user-unit", "--dir", str(cell)]) == 0
    out = capsys.readouterr().out
    unit = home / ".config" / "systemd" / "user" / "robot-gate.service"
    text = unit.read_text(encoding="utf-8")
    lines = text.splitlines()
    assert (f"ExecStart=/home/u/.local/bin/robot-gate serve --dir {cell.resolve()} --host 127.0.0.1 "
            "--port 8785") in lines
    assert f"WorkingDirectory={cell.resolve()}" in lines
    for want in ("Restart=on-failure", "UMask=0077", "NoNewPrivileges=yes", "WantedBy=default.target"):
        assert want in lines, want
    for never in ("User=", "ExecStartPre", "/usr/bin/env", "multi-user.target", "0.0.0.0", "--tls"):
        assert never not in text, never
    assert "0 PL/SIL" in text
    assert stat.S_IMODE(unit.stat().st_mode) == 0o644
    assert fake.argvs() == [["systemctl", "--user", "is-system-running"], ["systemctl", "--user", "daemon-reload"],
                            ["loginctl", "show-user", __import__("getpass").getuser(), "--property=Linger", "--value"]]
    assert out.rstrip().splitlines()[-1] == "Next: systemctl --user enable --now robot-gate.service"


def test_user_unit_now_enables_and_starts(cell: Path, home: Path, fake: FakeSystemd,
                                          capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["install-systemd", "--user-unit", "--dir", str(cell), "--now"]) == 0
    out = capsys.readouterr().out
    unit = home / ".config" / "systemd" / "user" / "robot-gate.service"
    assert out.splitlines() == [
        f"Wrote the gate's user unit -> {unit}",
        f"  Runs:      /home/u/.local/bin/robot-gate serve --dir {cell.resolve()}",
        "  Listens:   http://127.0.0.1:8785/ (this computer only)",
        "  Service:   robot-gate.service enabled and started; the gate answers.",
        "Software HOLD (0 PL/SIL). Use the red E-stop for emergencies.",
        "Next: robot-gate phone pair",
    ]
    argvs = fake.argvs()
    assert ["systemctl", "--user", "daemon-reload"] in argvs
    assert ["systemctl", "--user", "enable", "robot-gate.service"] in argvs
    assert ["systemctl", "--user", "start", "robot-gate.service"] in argvs
    for argv, kw in fake.calls:
        if argv[0] == "systemctl" and argv[2] in ("enable", "start"):
            assert kw.get("allow_gate_start") is True
        assert argv[2:3] != ["restart"] and argv[2:3] != ["stop"]
    # Running it again never restarts the running gate.
    fake.calls.clear()
    assert cli.main(["install-systemd", "--user-unit", "--dir", str(cell), "--now", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["already_running"] is True and doc["unit_changed"] is False and doc["next"] == "robot-gate phone pair"
    assert not any(a[2] in ("enable", "start", "restart") for a in fake.argvs() if a[0] == "systemctl")


def test_user_unit_now_with_the_port_taken(cell: Path, home: Path, fake: FakeSystemd, monkeypatch: pytest.MonkeyPatch,
                                           capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(phone_cli, "port_holders", lambda port, addresses=None: [
        {"pid": 77, "uid": 1, "address": "127.0.0.1", "command": "python3 other.py", "unit": None}])
    monkeypatch.setattr(phone_cli, "fetch_json", lambda url, timeout=2.5: (None, "no answer"))
    assert cli.main(["install-systemd", "--user-unit", "--dir", str(cell), "--now"]) == 1
    out = capsys.readouterr().out
    assert "port 8785 is taken by process 77 (python3 other.py)" in out
    assert not any(a[2] in ("enable", "start") for a in fake.argvs() if a[0] == "systemctl")


def test_user_unit_refusals(cell: Path, home: Path, fake: FakeSystemd, capsys: pytest.CaptureFixture[str],
                            monkeypatch: pytest.MonkeyPatch) -> None:
    assert cli.main(["install-systemd", "--user-unit", "--user", "robot", "--dir", str(cell)]) == 2
    assert cli.main(["install-systemd", "--user-unit", "--out", str(home / "x"), "--dir", str(cell)]) == 2
    assert cli.main(["install-systemd", "--now", "--dir", str(cell)]) == 2
    assert cli.main(["install-systemd", "--user-unit", "--dir", str(home / "not-a-cell")]) == 2
    capsys.readouterr()
    monkeypatch.setattr(phone_cli, "robot_gate_executable",
                        lambda: (_ for _ in ()).throw(phone_cli.pl.LinkSetupError(phone_cli.UV_CACHE_SENTENCE)))
    assert cli.main(["install-systemd", "--user-unit", "--dir", str(cell)]) == 2
    assert phone_cli.UV_CACHE_SENTENCE in capsys.readouterr().out
    assert fake.calls == []
    assert not (home / ".config" / "systemd").exists()


def test_user_unit_without_a_user_manager(cell: Path, home: Path, fake: FakeSystemd,
                                          capsys: pytest.CaptureFixture[str]) -> None:
    fake.manager = "offline"
    assert cli.main(["install-systemd", "--user-unit", "--dir", str(cell), "--now"]) == 1
    out = capsys.readouterr().out
    assert "no systemd user manager" in out
    assert out.rstrip().splitlines()[-1].startswith("Next: robot-gate serve --dir ")


def test_system_unit_keeps_user_and_has_no_pre_start(cell: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["install-systemd", "--dir", str(cell), "--user", "robot"]) == 0
    text = capsys.readouterr().out
    assert "User=robot" in text and "ExecStartPre" not in text


@pytest.mark.parametrize("name", ["robot-gate.service", "robot-gate-hardened.service"])
def test_shipped_units_have_no_pre_start(name: str) -> None:
    text = (REPO / "robot-gate" / "systemd" / name).read_text(encoding="utf-8")
    assert "ExecStartPre" not in text
    assert "ExecStart=" in text



# --- The install path (RS4-05, RS4-12, RS4-13, RS4-17) ---------------------------------------------


def test_rs4_12_a_user_unit_listens_on_this_computer_only(cell: Path, home: Path, fake: FakeSystemd,
                                                         capsys: pytest.CaptureFixture[str]) -> None:
    """The reviewer's case: --host 0.0.0.0 printed "(this computer only)" and the unit could not
    start (no token), restarting every 3 s."""
    for host in ("0.0.0.0", "192.168.1.20", "::"):
        assert cli.main(["install-systemd", "--user-unit", "--dir", str(cell), "--host", host, "--now"]) == 2
        out = capsys.readouterr().out
        assert out.splitlines()[0] == (
            f"robot-gate install-systemd: --host {host} would let other computers reach the gate. The user unit "
            "listens on this computer only (127.0.0.1), and phones reach it through the phone link. A gate other "
            "computers reach needs its own user, a token and TLS: see docs/GATE_HOST_HARDENING.md.")
    assert fake.calls == []
    assert not (home / ".config" / "systemd").exists()
    # Only 127.0.0.1, the address go-live and the phone link use (FIXLIST-gate-3 B3; localhost was
    # taken here before and can listen on ::1 only).
    assert cli.main(["install-systemd", "--user-unit", "--dir", str(cell), "--host", "127.0.0.1"]) == 0


def test_rs4_13_a_running_gate_unit_is_replaced_only_after_a_yes(cell: Path, home: Path, fake: FakeSystemd,
                                                                tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                                capsys: pytest.CaptureFixture[str]) -> None:
    """The reviewer's case: running install again with another --dir rewrote the running gate's
    unit, and the gate served another cell after its next start without a word."""
    assert cli.main(["install-systemd", "--user-unit", "--dir", str(cell), "--now"]) == 0
    unit = home / ".config" / "systemd" / "user" / "robot-gate.service"
    first = unit.read_text(encoding="utf-8")
    other = tmp_path / "other"
    assert cli.main(["init", "--dir", str(other)]) == 0
    capsys.readouterr()
    asked: list[str] = []
    for answer, rc in ((None, 1), ("", 1), ("n", 1)):
        monkeypatch.setattr(cli, "_install_ask", lambda q, a=answer: asked.append(q) or a)
        assert cli.main(["install-systemd", "--user-unit", "--dir", str(other), "--port", "8786"]) == rc
        assert unit.read_text(encoding="utf-8") == first
    out = capsys.readouterr().out
    assert asked[0] == (f"robot-gate.service is running and serves {cell.resolve()} on 127.0.0.1:8785. Replace its "
                        "unit with this one? It takes effect when the gate next starts. [y/N] ")
    assert (f"robot-gate install-systemd: robot-gate.service is running and serves {cell.resolve()} on "
            "127.0.0.1:8785, so its unit was not changed.") in out
    assert "Next: systemctl --user stop robot-gate.service, then run this again" in out
    monkeypatch.setattr(cli, "_install_ask", lambda q: "y")
    assert cli.main(["install-systemd", "--user-unit", "--dir", str(other), "--port", "8786"]) == 0
    assert f"--dir {other.resolve()}" in unit.read_text(encoding="utf-8")
    assert not any(a[2] in ("restart", "stop") for a in fake.argvs() if a[0] == "systemctl")


def test_rs4_05_a_gate_already_serving_the_cell_is_not_doubled(cell: Path, home: Path, fake: FakeSystemd,
                                                               capsys: pytest.CaptureFixture[str]) -> None:
    """The reviewer's case: a gate served the cell on another port; install --now started a
    second gate on the same cell. Now the serve lock that a serving gate holds is tried first."""
    import fcntl
    import os

    lock = cell / ".robot-gate" / "serve.lock"
    fd = os.open(str(lock), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert cli.main(["install-systemd", "--user-unit", "--dir", str(cell), "--now", "--port", "8786"]) == 1
    finally:
        os.close(fd)
    out = capsys.readouterr().out
    assert out.splitlines()[0] == (f"robot-gate install-systemd: a gate already serves {cell.resolve()} (it holds "
                                   f"{cell.resolve() / '.robot-gate' / 'serve.lock'}), so a second one was not "
                                   "started. The unit was written.")
    assert not any(a[2] in ("enable", "start") for a in fake.argvs() if a[0] == "systemctl")
    # The lock released: it starts.
    assert cli.main(["install-systemd", "--user-unit", "--dir", str(cell), "--now", "--port", "8786"]) == 0


@pytest.mark.parametrize("name", ['bob\'s "cell" 100% $HOME', "cell\\", "a\\b"])
def test_rs4_17_unit_text_is_escaped_or_refused(tmp_path: Path, name: str) -> None:
    """The reviewer's cases: the system unit put the path inside quotes without escaping and
    left --host unquoted; a user unit path ending in a backslash joined the next line."""
    ws = tmp_path / name
    if "\\" in name:
        with pytest.raises(ValueError, match="backslash or a control character"):
            cli._render_systemd_unit(workspace_dir=ws, port=8785)
        with pytest.raises(ValueError, match="backslash or a control character"):
            cli._render_user_systemd_unit(workspace_dir=ws, port=8785, host="127.0.0.1", exec_path="/u/bin/robot-gate")
        return
    text = cli._render_systemd_unit(workspace_dir=ws, port=8785, host="127.0.0.1 --tls")
    (line,) = [ln for ln in text.splitlines() if ln.startswith("ExecStart=")]
    argv = phone_cli.unit_exec_argv(text)
    assert argv == ["/usr/bin/env", "robot-gate", "serve", "--dir", str(ws), "--host", "127.0.0.1 --tls",
                    "--port", "8785"]
    assert "%%" in line and "$$HOME" in line
    (wd,) = [ln for ln in text.splitlines() if ln.startswith("WorkingDirectory=")]
    assert wd == f"WorkingDirectory={str(ws).replace('%', '%%')}"
