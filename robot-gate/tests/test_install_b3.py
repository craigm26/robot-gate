"""install-systemd, estop add, init and the package (FIXLIST-gate-3 B3).

systemctl and loginctl are always faked; home and config folders are temporary; a made-up gate
answers /v1/health on a random 127.0.0.1 port. Nothing here starts a real gate or opens a servo
bus. Made-up keys only.
"""

from __future__ import annotations

import contextlib
import json
import threading
import tomllib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from test_install_and_init import FakeSystemd, cell, fake, home  # noqa: F401

try:
    from test_golive import rig, sent  # noqa: F401
except pytest.skip.Exception:  # rcan.hitl missing: only the estop add case needs it
    pass

from robot_gate import cli
from robot_gate import phone_cli

PKG = Path(__file__).resolve().parents[1]
LOCK_LINK_SENTENCE = ".robot-gate/manifest.lock is a symbolic link. Replace it with a plain file. Nothing was changed."


# --- --user-unit accepts only 127.0.0.1 (FV4-07) --------------------------------------------------


@pytest.mark.parametrize("host", ["::1", "localhost", "127.0.0.2", "LOCALHOST"])
def test_a_user_unit_takes_only_127_0_0_1(cell: Path, home: Path, fake: FakeSystemd, capsys, host: str) -> None:
    """FV4 G3: ``localhost`` listened on ::1 here, and go-live and the phone link reach the gate
    on 127.0.0.1 only. Refused before anything is written."""
    assert cli.main(["install-systemd", "--user-unit", "--dir", str(cell), "--host", host, "--now"]) == 2
    out = capsys.readouterr().out
    assert out.splitlines()[0] == (
        f"robot-gate install-systemd: --host {host}: the user unit listens on 127.0.0.1 only, the address go-live "
        "and the phone link use to reach the gate. Leave out --host.")
    assert fake.calls == []
    assert not (home / ".config" / "systemd").exists()


def test_127_0_0_1_is_still_taken(cell: Path, home: Path, fake: FakeSystemd, capsys) -> None:
    assert cli.main(["install-systemd", "--user-unit", "--dir", str(cell), "--host", "127.0.0.1"]) == 0
    assert cli.main(["install-systemd", "--user-unit", "--dir", str(cell)]) == 0


# --- the replace question for every state but inactive (FV4-06) -----------------------------------


@pytest.mark.parametrize("state", ["activating", "reloading", "deactivating", "failed", "active", ""])
def test_a_unit_that_is_not_stopped_is_replaced_only_after_a_yes(cell: Path, home: Path, fake: FakeSystemd,
                                                                 tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                                 capsys, state: str) -> None:
    """FV4 G2: a unit between two restarts (activating) was replaced with no question."""
    assert cli.main(["install-systemd", "--user-unit", "--dir", str(cell)]) == 0
    unit = home / ".config" / "systemd" / "user" / "robot-gate.service"
    first = unit.read_text(encoding="utf-8")
    other = tmp_path / "other"
    assert cli.main(["init", "--dir", str(other)]) == 0
    capsys.readouterr()
    fake.active = state
    asked: list[str] = []
    monkeypatch.setattr(cli, "_install_ask", lambda q: asked.append(q) or "n")
    assert cli.main(["install-systemd", "--user-unit", "--dir", str(other), "--port", "8786"]) == 1
    assert unit.read_text(encoding="utf-8") == first
    assert len(asked) == 1
    if state == "active":
        assert asked[0].startswith(f"robot-gate.service is running and serves {cell.resolve()} on 127.0.0.1:8785. ")
    else:
        assert asked[0].startswith(f"robot-gate.service is not stopped (systemctl says {state or 'nothing'}) and "
                                   f"serves {cell.resolve()} on 127.0.0.1:8785. ")
    monkeypatch.setattr(cli, "_install_ask", lambda q: None)  # no terminal
    assert cli.main(["install-systemd", "--user-unit", "--dir", str(other), "--port", "8786", "--json"]) == 1
    assert unit.read_text(encoding="utf-8") == first
    assert not any(a[2] in ("restart", "stop", "start", "enable") for a in fake.argvs() if a[0] == "systemctl")


@pytest.mark.parametrize("state", ["inactive", "unknown-unit"])
def test_a_stopped_unit_or_an_unchanged_one_is_not_asked_about(cell: Path, home: Path, fake: FakeSystemd,
                                                               tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                               capsys, state: str) -> None:
    asked: list[str] = []
    monkeypatch.setattr(cli, "_install_ask", lambda q: asked.append(q) or "n")
    assert cli.main(["install-systemd", "--user-unit", "--dir", str(cell)]) == 0  # no unit yet
    fake.active = "activating"
    assert cli.main(["install-systemd", "--user-unit", "--dir", str(cell)]) == 0  # the same unit
    other = tmp_path / "other"
    assert cli.main(["init", "--dir", str(other)]) == 0
    fake.active = "inactive"
    assert cli.main(["install-systemd", "--user-unit", "--dir", str(other)]) == 0
    assert asked == []


# --- a gate on the port: no "pass --port" (FV4-05) ------------------------------------------------


class _Health(BaseHTTPRequestHandler):
    workspace = ""

    def do_GET(self) -> None:  # noqa: N802
        body = json.dumps({"ok": True, "version": "0.8.0", "workspace": self.workspace, "mode": "sim"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a: Any) -> None:
        pass


@contextlib.contextmanager
def _old_gate(workspace: str):
    _Health.workspace = workspace
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Health)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield srv.server_address[1]
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.parametrize("which", ["another_cell", "this_cell_not_ours"])
def test_a_gate_on_the_port_is_not_answered_with_pass_port(cell: Path, home: Path, fake: FakeSystemd,
                                                           tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                           capsys, which: str) -> None:
    """A gate older than 0.9.0 (no serve lock) holds the port. The refusal never suggests a
    second gate on another port."""
    ws = str(tmp_path / "elsewhere") if which == "another_cell" else str(cell.resolve())
    with _old_gate(ws) as port:
        monkeypatch.setattr(phone_cli, "port_holders", lambda p, addresses=None: [
            {"pid": 4242, "uid": 1, "address": "127.0.0.1", "command": "robot-gate serve", "unit": None}])
        monkeypatch.setattr(phone_cli, "gate_listener_state_ok", lambda p: False)
        rc = cli.main(["install-systemd", "--user-unit", "--dir", str(cell), "--now", "--port", str(port)])
    out = capsys.readouterr().out
    assert rc == 1, out
    assert "--port" not in out.splitlines()[0], out
    assert out.splitlines()[0] == (
        f"robot-gate install-systemd: port {port} is taken by process 4242 (robot-gate serve), which answers as a "
        "robot-gate gate, so the gate's unit was written but not started. A second gate is not started beside "
        "it. Stop that gate first.")
    assert not any(a[2] in ("enable", "start") for a in fake.argvs() if a[0] == "systemctl")


def test_something_else_on_the_port_still_gets_pass_port(cell: Path, home: Path, fake: FakeSystemd,
                                                         monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    monkeypatch.setattr(phone_cli, "port_holders", lambda port, addresses=None: [
        {"pid": 77, "uid": 1, "address": "127.0.0.1", "command": "python3 other.py", "unit": None}])
    monkeypatch.setattr(phone_cli, "fetch_json", lambda url, timeout=2.5: (None, "no answer"))
    assert cli.main(["install-systemd", "--user-unit", "--dir", str(cell), "--now"]) == 1
    assert capsys.readouterr().out.splitlines()[0] == (
        "robot-gate install-systemd: port 8785 is taken by process 77 (python3 other.py), so the gate's unit was "
        "written but not started. Stop that process, or pass --port.")


# --- a manifest.lock that is a symbolic link (FV4-09) ---------------------------------------------


def test_estop_add_says_the_lock_is_a_link(rig: Any, sent: list, tmp_path: Path) -> None:
    """FV4 E4: the refusal said "Could not read .../ROBOT.md (OSError)"."""
    from test_golive import _md, _no_estop, estop_add

    _no_estop(rig)
    lock = rig.root / ".robot-gate" / "manifest.lock"
    with contextlib.suppress(FileNotFoundError):
        lock.unlink()
    (tmp_path / "elsewhere").write_text("")
    lock.symlink_to(tmp_path / "elsewhere")
    before = _md(rig).read_bytes()
    rc, term = estop_add(rig, ["Red E-stop", "bench edge"])
    assert rc == 2, term.text()
    assert term.text().splitlines()[-1].endswith(LOCK_LINK_SENTENCE), term.text()
    assert _md(rig).read_bytes() == before
    assert (tmp_path / "elsewhere").read_text() == ""
    assert [m for m, _p, _b in sent if m != "GET"] == []


def test_init_says_the_lock_is_a_link(tmp_path: Path, capsys) -> None:
    ws = tmp_path / "cell"
    (ws / ".robot-gate").mkdir(parents=True)
    (tmp_path / "elsewhere").write_text("")
    (ws / ".robot-gate" / "manifest.lock").symlink_to(tmp_path / "elsewhere")
    assert cli.main(["init", "--dir", str(ws)]) == 2
    err = capsys.readouterr().err
    assert err.splitlines()[-1] == ("error: .robot-gate/manifest.lock is a symbolic link. Replace it with a plain "
                                    "file, then run init again.")
    assert (tmp_path / "elsewhere").read_text() == ""


# --- the package (FV2-07, FV4-11) -----------------------------------------------------------------


def test_the_sdist_takes_the_changelog_and_the_robot_extra_keeps_comments() -> None:
    doc = tomllib.loads((PKG / "pyproject.toml").read_text(encoding="utf-8"))
    include = doc["tool"]["hatch"]["build"]["targets"]["sdist"]["include"]
    assert "/CHANGELOG.md" in include
    robot = doc["project"]["optional-dependencies"]["robot"]
    assert any(dep.replace(" ", "").lower().startswith("ruamel.yaml") for dep in robot), robot
    lock = tomllib.loads((PKG / "uv.lock").read_text(encoding="utf-8"))
    (me,) = [p for p in lock["package"] if p["name"] == "robot-gate"]
    assert "ruamel-yaml" in {d["name"] for d in me["optional-dependencies"]["robot"]}
