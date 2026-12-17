"""phone pair, phone off, phone status, phone serve and go-live's link row (FIXLIST-gate-3 B2).

Against robot-gate's real app (``phone_link_support.RealGateRig``) or the mock gate of
test_phone_cli, with real phone links on random loopback ports. systemctl and loginctl are
always faked. Made-up keys and tokens only, in temporary folders. Nothing here reaches a real
gate, a real phone or a servo bus.

Software only (0 PL/SIL). A software HOLD is not an emergency stop.
"""

from __future__ import annotations

import io
import json
import os
import socket
import stat
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from hitl_support import Phone  # noqa: E402
from test_phone_cli import FakeSystemd, _never_undumpable, _private_temp_folder, env  # noqa: E402,F401
from test_phone_cli import args as cli_args  # noqa: E402
from test_phone_cli import run as cli_run  # noqa: E402
from test_phone_pair import Person, _promote_to_l1, _safe_process, device_for, plain, rig, run  # noqa: E402,F401

from robot_gate import golive  # noqa: E402
from robot_gate import phone_cli  # noqa: E402
from robot_gate import phone_link as pl  # noqa: E402


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class _Svc:
    """The service tools for a RealGateRig test: a user manager that runs, the link unit active."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str], **kw: Any) -> phone_cli.ToolResult:
        phone_cli.check_service_argv(argv, allow_gate_start=bool(kw.get("allow_gate_start")))
        self.calls.append(list(argv))
        if argv[0] == "loginctl":
            return phone_cli.ToolResult(0, "yes\n")
        if argv[2] == "is-system-running":
            return phone_cli.ToolResult(0, "running\n")
        if argv[2] == "is-active":
            return phone_cli.ToolResult(0, "active\n")
        return phone_cli.ToolResult(0, "")


# --- N1: the motion state is read after the last prompt, right before every enroll call ------------


def test_n1_armed_while_the_drop_question_waits_enrolls_nothing(rig, monkeypatch: pytest.MonkeyPatch) -> None:
    """FV3 c1: L0 when the phone connects, L1 while the code is typed, armed while the drop
    question waits. Nothing is sent and nothing is enrolled; the robot stays as it is."""
    person = Person(rig, Phone("approver-new-phone"))
    calls: list[Any] = []
    real = rig.runtime.enroll_approver
    monkeypatch.setattr(rig.runtime, "enroll_approver", lambda **kw: calls.append(kw) or real(**kw))
    seen: dict[str, Any] = {}

    def handler(term: Any, ctx: str) -> str | None:
        if ctx == "code" and "promoted" not in seen:
            seen["promoted"] = True
            _promote_to_l1(rig)
        if ctx == "question" and phone_cli.ENROLL_QUESTION in term.text().rsplit("\n", 1)[-1]:
            rig.runtime.mode = "armed"  # the phone arms the robot while the person reads the question
            return "y"
        return person(term, ctx)

    before = rig.approver_count()
    try:
        rc, term = run(rig, handler)
        text = plain(term.text())
        assert rc == 1, text
        assert f"[!!] {phone_cli.ARMED_SENTENCE} Nothing was enrolled." in text
        assert calls == []
        assert rig.approver_count() == before
        assert rig.runtime.mode == "armed"  # the enrollment did not disarm it
        (dev,) = device_for(rig, person.result["pairing_id"])
        assert dev["revoked"] is True
    finally:
        rig.runtime.mode = "sim"


@pytest.mark.parametrize("what", ["armed", "full_auto", "unknown"])
def test_n1_an_already_pinned_key_is_read_again_before_the_enroll(rig, monkeypatch: pytest.MonkeyPatch,
                                                                  what: str) -> None:
    """A key already pinned: armed, full auto, or no clear answer while the code is typed. The
    read right before the enroll call refuses, and nothing is sent."""
    person = Person(rig, rig.cell.phone)  # pinned in ROBOT.md by the cell
    calls: list[Any] = []
    real = rig.runtime.enroll_approver
    monkeypatch.setattr(rig.runtime, "enroll_approver", lambda **kw: calls.append(kw) or real(**kw))
    real_get = phone_cli._PairRun.get_json

    def handler(term: Any, ctx: str) -> str | None:
        if ctx == "code":
            if what == "armed":
                rig.runtime.mode = "armed"
            elif what == "full_auto":
                monkeypatch.setattr(rig.runtime.full_auto, "session", object())
            else:
                monkeypatch.setattr(phone_cli._PairRun, "get_json",
                                    lambda self, path: None if path == "/v1/ready" else real_get(self, path))
        return person(term, ctx)

    try:
        rc, term = run(rig, handler)
    finally:
        rig.runtime.mode = "sim"
        monkeypatch.setattr(rig.runtime.full_auto, "session", None)
    text = plain(term.text())
    assert rc == 1, text
    want = {"armed": phone_cli.ARMED_SENTENCE, "full_auto": phone_cli.FULL_AUTO_SENTENCE,
            "unknown": phone_cli.MOTION_UNKNOWN_SENTENCE}[what]
    assert f"[!!] {want} Nothing was enrolled." in text
    assert calls == []
    assert "Enrolled" not in text


# --- N2: phone off checks the gate the link forwards to --------------------------------------------


def test_n2_off_checks_the_gate_the_link_forwards_to(env) -> None:
    """FV3 e1: the link forwards to an armed gate; phone off is asked about another port (as the
    default 8785 would be). It reads listen.json's gate_url and refuses."""
    assert cli_run(phone_cli.cmd_on, cli_args(env), wait_s=2.0)[0] == 0
    env.gate.mode = "armed"
    env.fake.calls.clear()
    rc, out = cli_run(phone_cli.cmd_off, cli_args(env, gate_port=_free_port()))
    assert rc == 1, out
    assert out.splitlines()[0] == phone_cli.ARMED_SENTENCE
    assert f"  The phone link forwards to the gate on http://127.0.0.1:{env.gate.port}." in out.splitlines()
    assert not any(c[2:3] == ["disable"] for c in env.fake.calls if c[0] == "systemctl"), env.fake.calls
    assert env.fake.link is not None


def test_n2_off_falls_back_to_the_unit_and_works_on_a_dead_cell(env) -> None:
    """No listen.json: the link unit's --gate-port is checked (still armed: refused). With no
    gate listening there, phone off goes ahead: a dead cell's link can always be turned off."""
    assert cli_run(phone_cli.cmd_on, cli_args(env), wait_s=2.0)[0] == 0
    env.fake.stop_link()
    pdir = pl.phone_dir(env.cell)
    (pdir / pl.LISTEN_NAME).unlink(missing_ok=True)
    env.gate.mode = "armed"
    rc, out = cli_run(phone_cli.cmd_off, cli_args(env, gate_port=_free_port()))
    assert rc == 1 and out.splitlines()[0] == phone_cli.ARMED_SENTENCE, out
    env.gate.close()  # the gate is gone: nothing listens where the link forwards
    env.fake.calls.clear()
    rc, out = cli_run(phone_cli.cmd_off, cli_args(env, gate_port=_free_port()))
    assert rc == 0, out
    assert ["systemctl", "--user", "disable", "--now", phone_cli.UNIT_NAME] in env.fake.calls


def test_n2_a_listen_json_gate_url_that_is_not_loopback_is_not_used(env, tmp_path: Path) -> None:
    pdir = tmp_path / "state"
    pdir.mkdir()
    for url, want in (("http://127.0.0.1:9", 9), ("http://10.0.0.5:9", None), ("https://127.0.0.1:9", None),
                      ("http://127.0.0.1:0", None), ("http://127.0.0.1:70000", None), (None, None)):
        (pdir / pl.LISTEN_NAME).write_text(json.dumps({"schema": pl.LISTEN_SCHEMA, "gate_url": url}))
        got = phone_cli.link_gate_port_for_off(pdir, 8123)
        assert got == (want if want is not None else 8123), url


# --- P1: phone off judges every gate the link can forward to (FIXLIST-gate-4 P1, LV3-1) ------------

_DISABLE = ["systemctl", "--user", "disable", "--now", phone_cli.UNIT_NAME]


def _stale_listen(folder: Path, port: int, *, state_dir: bool = False) -> Path:
    """A listen.json left from an earlier link, naming 127.0.0.1:``port``. ``folder`` is a cell
    (its phone folder gets the file) or, with ``state_dir``, a link state folder itself."""
    if state_dir:
        pdir = folder
        pdir.mkdir(parents=True, exist_ok=True, mode=0o700)
    else:
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "gate.yaml").write_text("robot_id: other\n")
        pdir = pl.phone_dir(folder)
        pdir.mkdir(parents=True, exist_ok=True, mode=0o700)
    (pdir / pl.LISTEN_NAME).write_text(json.dumps({"schema": pl.LISTEN_SCHEMA,
                                                   "gate_url": f"http://127.0.0.1:{port}"}))
    return pdir


class _NotAGate:
    """Something on 127.0.0.1 that is not a gate: every GET gets a 404."""

    def __init__(self) -> None:
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        class _H(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *a: Any) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _H)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture()
def default_port(monkeypatch: pytest.MonkeyPatch):
    """The default gate port moved to a free test port (tests never touch 8785). Yields a setter."""
    def set_to(port: int) -> int:
        monkeypatch.setattr(phone_cli, "DEFAULT_GATE_PORT", port)
        return port

    set_to(_free_port())
    return set_to


def test_p1_off_with_dir_of_another_cell_whose_listen_json_is_stale(env, tmp_path: Path) -> None:
    """LV3-1: the link serves this cell and forwards to the armed gate. phone off --dir names
    another cell whose listen.json names a port where nothing listens. It refuses."""
    assert cli_run(phone_cli.cmd_on, cli_args(env), wait_s=2.0)[0] == 0
    assert env.fake.link is not None
    env.gate.mode = "armed"
    other = tmp_path / "old-cell"
    _stale_listen(other, _free_port())
    env.fake.calls.clear()
    rc, out = cli_run(phone_cli.cmd_off, cli_args(env, dir=str(other)))
    assert rc == 1, out
    assert out.splitlines()[0] == phone_cli.ARMED_SENTENCE
    assert _DISABLE not in env.fake.calls, env.fake.calls
    assert env.fake.link is not None


def test_p1_plain_off_and_off_with_the_links_own_cell_refuse_while_armed(env) -> None:
    """The second look's variants: as before, plain phone off and phone off --dir <the link's own
    cell> refuse while the gate is armed."""
    assert cli_run(phone_cli.cmd_on, cli_args(env), wait_s=2.0)[0] == 0
    env.gate.mode = "armed"
    env.fake.calls.clear()
    for d in (None, str(env.cell)):
        rc, out = cli_run(phone_cli.cmd_off, cli_args(env, dir=d))
        assert rc == 1 and out.splitlines() == [phone_cli.ARMED_SENTENCE,
                                                "Next: robot-gate phone off (once the robot is disarmed)"], out
    assert _DISABLE not in env.fake.calls
    env.gate.mode = "sim"
    rc, out = cli_run(phone_cli.cmd_off, cli_args(env))
    assert rc == 0 and _DISABLE in env.fake.calls, out
    assert not (pl.phone_dir(env.cell) / pl.LISTEN_NAME).exists()


def test_p1_off_with_state_dir_of_an_old_state_folder(env, tmp_path: Path, default_port) -> None:
    """The second look's variant: the same cell, --state-dir an old state folder whose listen.json
    names a free port. No --gate-port given: the unit's gate is armed, so it refuses and names it."""
    assert cli_run(phone_cli.cmd_on, cli_args(env), wait_s=2.0)[0] == 0
    env.gate.mode = "armed"
    sd = _stale_listen(tmp_path / "oldstate", _free_port(), state_dir=True)
    env.fake.calls.clear()
    for gate_port in (None, phone_cli.DEFAULT_GATE_PORT):  # not given, or the parser's default
        rc, out = cli_run(phone_cli.cmd_off, cli_args(env, dir=str(env.cell), state_dir=str(sd),
                                                      gate_port=gate_port))
        assert rc == 1, out
        assert out.splitlines()[:2] == [phone_cli.ARMED_SENTENCE,
                                        f"  The phone link forwards to the gate on {env.gate.url}."], out
    assert _DISABLE not in env.fake.calls, env.fake.calls
    assert (sd / pl.LISTEN_NAME).is_file()  # nothing was cleared


def test_p1_a_disarmed_gate_in_the_named_folder_does_not_hide_the_armed_one(env, tmp_path: Path,
                                                                            default_port) -> None:
    """The named folder's listen.json names a second gate that is disarmed; the gate the unit
    forwards to is armed. phone off refuses and names the armed gate."""
    from phone_link_support import MockGate

    assert cli_run(phone_cli.cmd_on, cli_args(env), wait_s=2.0)[0] == 0
    env.gate.mode = "armed"
    other = tmp_path / "cell-b"
    other.mkdir()
    gate_b = MockGate(other, workspace=str(other))
    try:
        gate_b.mode = "sim"
        _stale_listen(other, gate_b.port)
        env.fake.calls.clear()
        rc, out = cli_run(phone_cli.cmd_off, cli_args(env, dir=str(other), gate_port=None))
        assert rc == 1, out
        assert out.splitlines()[:2] == [phone_cli.ARMED_SENTENCE,
                                        f"  The phone link forwards to the gate on {env.gate.url}."], out
        assert _DISABLE not in env.fake.calls
        # Only GETs reached either gate: no HOLD, no demote.
        for g in (env.gate, gate_b):
            assert all(r.get("method", "GET") == "GET" for r in g.requests), g.requests
    finally:
        gate_b.close()


def test_p1_the_named_folders_armed_gate_refuses_too(env, tmp_path: Path, default_port) -> None:
    """The unit's gate is disarmed, the gate named by --dir's listen.json is armed: refused."""
    from phone_link_support import MockGate

    assert cli_run(phone_cli.cmd_on, cli_args(env), wait_s=2.0)[0] == 0
    env.gate.mode = "sim"
    other = tmp_path / "cell-b"
    other.mkdir()
    gate_b = MockGate(other, workspace=str(other))
    try:
        gate_b.mode = "armed"
        _stale_listen(other, gate_b.port)
        env.fake.calls.clear()
        rc, out = cli_run(phone_cli.cmd_off, cli_args(env, dir=str(other), gate_port=None))
        assert rc == 1 and out.splitlines()[0] == phone_cli.ARMED_SENTENCE, out
        # The line says where that gate was named: the folder, not the running link (XP F2).
        assert f"  The listen.json in {pl.phone_dir(other)} names the gate on {gate_b.url}." in out.splitlines()
        assert "The phone link forwards to the gate on" not in out
        assert _DISABLE not in env.fake.calls
    finally:
        gate_b.close()


def test_a_refused_phone_on_leaves_the_unit_as_it_was(env, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                      default_port) -> None:
    """phone on for another cell, refused because another process holds the port, writes no unit
    file and reloads nothing. The unit file keeps naming the link that runs, so plain phone off
    still refuses while that link's gate is armed (XP F1)."""
    from phone_link_support import MockGate

    assert cli_run(phone_cli.cmd_on, cli_args(env), wait_s=2.0)[0] == 0
    unit = phone_cli.user_unit_dir() / phone_cli.UNIT_NAME
    before = unit.read_text(encoding="utf-8")
    env.gate.mode = "armed"
    cell_b = tmp_path / "cell-b"
    cell_b.mkdir()
    (cell_b / "gate.yaml").write_text("robot_id: other\n", encoding="utf-8")
    gate_b = MockGate(cell_b, workspace=str(cell_b))
    os.chmod(cell_b / ".robot-gate", 0o700)
    try:
        gate_b.mode = "sim"
        monkeypatch.setattr(phone_cli, "port_holders", lambda port, addresses=None: [
            {"pid": 4242, "command": "other-server", "unit": None, "uid": os.getuid()}])
        env.fake.calls.clear()
        rc, out = cli_run(phone_cli.cmd_on, cli_args(env, dir=str(cell_b), gate_port=gate_b.port, port=_free_port()),
                          wait_s=2.0)
        assert rc == 1 and "is taken by" in out, out
        assert unit.read_text(encoding="utf-8") == before, "a refused phone on rewrote the unit file"
        assert ["systemctl", "--user", "daemon-reload"] not in env.fake.calls
        assert env.fake.link is not None and env.fake.link.cfg.upstream_port == env.gate.port
        env.fake.calls.clear()
        rc, out = cli_run(phone_cli.cmd_off, cli_args(env, gate_port=None))
        assert rc == 1 and out.splitlines()[0] == phone_cli.ARMED_SENTENCE, out
        assert _DISABLE not in env.fake.calls
    finally:
        gate_b.close()


def test_a_typed_gate_port_that_is_armed_gets_no_forwards_line(env, default_port) -> None:
    """A gate the person named with --gate-port is not called the gate the link forwards to."""
    from phone_link_support import MockGate

    assert cli_run(phone_cli.cmd_on, cli_args(env), wait_s=2.0)[0] == 0
    env.gate.mode = "sim"
    other = env.cell.parent / "cell-typed"
    other.mkdir()
    gate_b = MockGate(other, workspace=str(other))
    try:
        gate_b.mode = "armed"
        env.fake.calls.clear()
        rc, out = cli_run(phone_cli.cmd_off, cli_args(env, gate_port=gate_b.port))
        assert rc == 1 and out.splitlines()[0] == phone_cli.ARMED_SENTENCE, out
        assert "forwards to the gate on" not in out and "names the gate on" not in out
        assert _DISABLE not in env.fake.calls
    finally:
        gate_b.close()


def test_p1_no_gate_anywhere_goes_ahead(env, tmp_path: Path, default_port) -> None:
    """A dead cell still turns off: nothing listens on any candidate port."""
    assert cli_run(phone_cli.cmd_on, cli_args(env), wait_s=2.0)[0] == 0
    other = tmp_path / "old-cell"
    _stale_listen(other, _free_port())
    env.fake.stop_link()
    env.gate.close()
    env.fake.calls.clear()
    rc, out = cli_run(phone_cli.cmd_off, cli_args(env, dir=str(other), gate_port=_free_port()))
    assert rc == 0, out
    assert _DISABLE in env.fake.calls
    assert not (pl.phone_dir(other) / pl.LISTEN_NAME).exists()  # the named folder is what is cleared


def test_p1_the_default_port_is_a_candidate_only_when_nothing_else_names_one(env, default_port) -> None:
    """The unit forwards to a disarmed gate on another port; something that is not a gate holds
    the default port. With no --gate-port given, phone off goes ahead (the default port is not a
    candidate). A port the person typed is always one: a non-gate there keeps the link on."""
    not_gate = _NotAGate()
    typed = _NotAGate()
    try:
        assert cli_run(phone_cli.cmd_on, cli_args(env), wait_s=2.0)[0] == 0
        default_port(not_gate.port)
        env.gate.mode = "sim"
        env.fake.calls.clear()
        rc, out = cli_run(phone_cli.cmd_off, cli_args(env, gate_port=typed.port))
        assert rc == 1, out
        # The port the person asked about made it refuse, so no other gate is named.
        assert out.splitlines() == [phone_cli.OFF_UNKNOWN_SENTENCE,
                                    "Next: robot-gate phone status, then robot-gate phone off again"], out
        assert _DISABLE not in env.fake.calls
        rc, out = cli_run(phone_cli.cmd_off, cli_args(env, gate_port=phone_cli.DEFAULT_GATE_PORT))
        assert rc == 0, out
        assert _DISABLE in env.fake.calls
    finally:
        not_gate.close()
        typed.close()


def test_p1_with_no_unit_and_no_folder_the_default_port_is_judged(env, default_port) -> None:
    """Nothing names a port (no unit, no listen.json): the default port is the one judged."""
    default_port(env.gate.port)
    env.gate.mode = "armed"
    assert phone_cli.link_gate_ports_for_off(None, None) == [env.gate.port]
    rc, out = cli_run(phone_cli.cmd_off, cli_args(env, gate_port=None))
    assert rc == 1 and out.splitlines() == [phone_cli.ARMED_SENTENCE,
                                            "Next: robot-gate phone off (once the robot is disarmed)"], out
    assert _DISABLE not in env.fake.calls


def test_p1_candidates_are_listed_once_in_order(env, tmp_path: Path, default_port) -> None:
    assert cli_run(phone_cli.cmd_on, cli_args(env), wait_s=2.0)[0] == 0
    other = _stale_listen(tmp_path / "old", 4567, state_dir=True)
    g = env.gate.port
    assert phone_cli.link_gate_ports_for_off(other, None) == [g, 4567]
    assert phone_cli.link_gate_ports_for_off(other, phone_cli.DEFAULT_GATE_PORT) == [g, 4567]
    assert phone_cli.link_gate_ports_for_off(other, 4568) == [g, 4567, 4568]
    assert phone_cli.link_gate_ports_for_off(pl.phone_dir(env.cell), g) == [g]


# --- P2: a special file at listen.json never makes a command wait (FIXLIST-gate-4 P2, LV3-2) --------


def _release_fifo(path: Path, times: int = 6) -> None:
    """Let a reader that did block on the FIFO at ``path`` go: open it for writing a few times."""
    for _ in range(times):
        try:
            os.close(os.open(str(path), os.O_WRONLY | os.O_NONBLOCK))
        except OSError:
            break
        time.sleep(0.05)


def _make_special(path: Path, kind: str, good: str, tmp: Path) -> None:
    path.unlink(missing_ok=True)
    if kind == "fifo":
        os.mkfifo(path, 0o600)
    elif kind == "link":
        target = tmp / f"elsewhere-{time.monotonic_ns()}.json"
        target.write_text(good)
        path.symlink_to(target)
    else:  # a 1 MiB listen.json that would parse
        doc = json.loads(good)
        doc["pad"] = ""
        pad = 1024 * 1024 - len(json.dumps(doc))
        doc["pad"] = "x" * max(pad, 0)
        path.write_text(json.dumps(doc))
        assert path.stat().st_size >= 1024 * 1024


@pytest.mark.parametrize("kind", ["fifo", "link", "huge"])
def test_p2_a_special_listen_json_reads_as_missing_and_never_waits(env, tmp_path: Path, kind: str) -> None:
    """phone status and phone off end within 3 s and say what they say when listen.json is missing."""
    assert cli_run(phone_cli.cmd_on, cli_args(env), wait_s=2.0)[0] == 0
    env.gate.mode = "sim"
    lj = pl.phone_dir(env.cell) / pl.LISTEN_NAME
    good = lj.read_text()
    lj.unlink()
    want_status = cli_run(phone_cli.cmd_status, cli_args(env))
    _make_special(lj, kind, good, tmp_path)
    try:
        done, got = _in_thread(cli_run, phone_cli.cmd_status, cli_args(env))
        assert done, f"phone status waited on a {kind} listen.json"
        assert got == want_status
        assert pl.read_listen_info(lj.parent) is None
        env.fake.calls.clear()
        done, got = _in_thread(cli_run, phone_cli.cmd_off, cli_args(env, dir=str(env.cell)))
        assert done, f"phone off waited on a {kind} listen.json"
        assert got[0] == 0 and got[1].startswith("Phone link off."), got
        assert _DISABLE in env.fake.calls
    finally:
        if kind == "fifo" and os.path.lexists(lj) and stat.S_ISFIFO(os.lstat(lj).st_mode):
            _release_fifo(lj)
            lj.unlink()  # the link's own stop at teardown must not find it either


def test_p2_a_good_listen_json_still_reads(env) -> None:
    assert cli_run(phone_cli.cmd_on, cli_args(env), wait_s=2.0)[0] == 0
    pdir = pl.phone_dir(env.cell)
    doc = json.loads((pdir / pl.LISTEN_NAME).read_text())
    assert doc["schema"] == pl.LISTEN_SCHEMA
    assert pl.read_listen_info(pdir) == doc
    (pdir / pl.LISTEN_NAME).write_text(json.dumps({"schema": "other"}))
    assert pl.read_listen_info(pdir) is None
    (pdir / pl.LISTEN_NAME).write_text("not json")
    assert pl.read_listen_info(pdir) is None


# --- N3: a link that forwards elsewhere is its own state ------------------------------------------


def _link_to(rig: Any, upstream_port: int) -> None:
    """The rig's phone link replaced by one of this cell that forwards to ``upstream_port``."""
    rig.link.stop()
    rig.link = pl.PhoneLink(pl.Config(cell_dir=rig.root, bind="127.0.0.1", port=0, upstream_port=upstream_port,
                                      detect_lan=False, detect_mdns=False, advertise="robot.local",
                                      log_stream=io.StringIO()))
    rig.link_port = rig.link.start()


def test_n3_a_link_that_forwards_to_another_port(rig, monkeypatch: pytest.MonkeyPatch) -> None:
    """FV3 b8: the link answers as itself but forwards to a port where no gate answers. phone
    status never says "on", phone pair draws no QR, go-live's row says it and go-live stops."""
    elsewhere = _free_port()
    _link_to(rig, elsewhere)
    pdir = rig.phone_dir
    chk = phone_cli.check_link(pdir, gate_port=rig.gate_port)
    why = f"it forwards to 127.0.0.1:{elsewhere}, not to the gate on 127.0.0.1:{rig.gate_port}"
    assert chk.state == "no_gate" and chk.problem == why and chk.link is None and not chk.on
    assert phone_cli.check_link(pdir).state == "on"  # without a gate to compare, as before

    svc = _Svc()
    monkeypatch.setattr(phone_cli, "run_service_tool", svc)
    out = io.StringIO()
    rc = phone_cli.cmd_status(SimpleNamespace(gate_port=rig.gate_port, dir=None, state_dir=None, json=False), out)
    text = out.getvalue()
    assert rc == 1, text
    assert "Phone link: on" not in text
    assert f"  {phone_cli.NO_GATE_SENTENCE}: {why}." in text.splitlines()
    assert text.rstrip().splitlines()[-1].startswith("Next: robot-gate phone on --gate-port ")

    rc, term = run(rig, Person(rig, Phone("approver-new-phone")))
    ptext = plain(term.text())
    assert rc == 1, ptext
    assert f"[!!] {phone_cli.NO_GATE_SENTENCE}: {why}. No pairing QR was shown. Nothing was started." in ptext
    assert rig.links == []

    from test_golive import go, own, posts, sent  # noqa: F401

    rc, term = go(rig, check=True)
    gtext = term.text()
    assert rc == 1
    assert f"[!!] {phone_cli.NO_GATE_SENTENCE}: {why}." in gtext.splitlines()
    assert "The phone link is on" not in gtext
    assert own(gtext).rstrip().splitlines()[-1].startswith("Next: robot-gate phone status")
    rig.requests.clear()
    rc, term = go(rig, ["", "", ""])
    gtext = term.text()
    assert rc == 1 and term.prompts == []
    assert f"[!!] {phone_cli.NO_GATE_SENTENCE}: {why}. Nothing more was done." in gtext.splitlines()
    assert {m for m, _p in rig.requests} == {"GET"}


def test_n3_no_gate_answers_where_the_link_forwards(rig) -> None:
    rig._stop()
    chk = phone_cli.check_link(rig.phone_dir, gate_port=rig.gate_port)
    assert chk.state == "no_gate"
    assert chk.problem == f"no gate answers at 127.0.0.1:{rig.gate_port}, where it forwards"


def test_n3_phone_serve_applies_the_address_rule_of_phone_on(env, monkeypatch: pytest.MonkeyPatch) -> None:
    """FV3 N3 case 2: phone serve --bind 127.0.0.1 gave phones a loopback address. It now refuses
    as phone on does, before it listens."""
    started: list[Any] = []
    monkeypatch.setattr(pl, "run_link", lambda cfg, out=None: started.append(cfg) or 0)
    for kw in (dict(bind="127.0.0.1"), dict(bind="127.0.0.1", host="cell.example"),
               dict(ip="192.168.1.77"), dict(host="nowhere.local")):
        out = io.StringIO()
        assert phone_cli.cmd_serve(cli_args(env, pose=None, **kw), out) == 2, (kw, out.getvalue())
        want = phone_cli.advertised_bind_problem(
            pl.resolve_bind_address(kw.get("bind") or "lan", "192.168.1.20"), host=kw.get("host"), ip=kw.get("ip"))
        assert out.getvalue() == f"robot-gate phone serve: {want}\n"
    assert started == []
    out = io.StringIO()
    assert phone_cli.cmd_serve(cli_args(env, pose=None, bind="127.0.0.1", ip="127.0.0.1"), out) == 0, out.getvalue()
    assert phone_cli.cmd_serve(cli_args(env, pose=None), io.StringIO()) == 0
    assert len(started) == 2


# --- N5: after a good enrollment, the link is checked once ---------------------------------------


def test_n5_the_link_stopping_at_the_code_prompt_is_said_after_enrolled(rig) -> None:
    """FV3 c4: the link stops after the phone connected. The run still enrolls, and says that
    phones cannot reach the robot. The device just enrolled is kept."""
    person = Person(rig, Phone("approver-new-phone"))

    def handler(term: Any, ctx: str) -> str | None:
        if ctx == "code":
            rig.link.stop()
        return person(term, ctx)

    before = rig.approver_count()
    rc, term = run(rig, handler)
    text = plain(term.text())
    assert rc == 0, text
    lines = text.splitlines()
    i = next(n for n, ln in enumerate(lines) if ln.startswith("[ok] Enrolled."))
    assert lines[i + 1] == f"[!!] {phone_cli.LINK_STOPPED_LINE}"
    assert rig.approver_count() == before + 1
    (dev,) = device_for(rig, person.result["pairing_id"])
    assert dev["revoked"] is False and dev["provisional"] is False


# --- N7: the window file and the forward record are never waited on ------------------------------


def _in_thread(fn: Any, *a: Any, **kw: Any) -> tuple[bool, Any]:
    box: dict[str, Any] = {}

    def go() -> None:
        box["v"] = fn(*a, **kw)

    t = threading.Thread(target=go, daemon=True)
    t.start()
    t.join(3.0)
    return (not t.is_alive()), box.get("v")


@pytest.mark.parametrize("name", [pl.PAIR_WINDOW_NAME, pl.PAIR_FORWARDED_NAME])
def test_n7_a_fifo_a_link_or_a_huge_file_is_never_read(tmp_path: Path, name: str) -> None:
    pdir = tmp_path / "phone"
    pdir.mkdir(mode=0o700)
    path = pdir / name
    readers = [lambda: pl.read_pairing_window(pdir), lambda: pl.read_pair_forwarded(pdir, "pair-abc"),
               lambda: pl.close_pairing_window(pdir, pairing_id="pair-abc")]
    os.mkfifo(path, 0o600)
    try:
        for r in readers:
            done, got = _in_thread(r)
            assert done, "a reader waited on a FIFO"
            assert got is None
        assert stat.S_ISFIFO(os.lstat(path).st_mode)  # not a window this run wrote: left alone
    finally:
        # Let a reader that did block go: open the FIFO for writing once, then remove it.
        for _ in range(len(readers)):
            try:
                os.close(os.open(str(path), os.O_WRONLY | os.O_NONBLOCK))
            except OSError:
                break
            time.sleep(0.05)
        path.unlink()
    target = tmp_path / "target.json"
    target.write_text(json.dumps({"schema": pl.PAIR_WINDOW_SCHEMA, "pairing_id": "pair-abc",
                                  "expires_at_ms": int(time.time() * 1000) + 60_000, "code_sha256": "0" * 64}))
    path.symlink_to(target)
    assert pl.read_pairing_window(pdir) is None and pl.read_pair_forwarded(pdir, "pair-abc") is None
    path.unlink()
    path.write_bytes(b" " * (pl.SMALL_STATE_FILE_MAX + 1))
    assert pl.read_small_state_file(path) is None
    path.write_text("{}")
    assert pl.read_small_state_file(path) == "{}"


def test_n7_a_real_window_still_reads(tmp_path: Path) -> None:
    pdir = tmp_path / "phone"
    pl.write_pairing_window(pdir, pairing_id="pair-abc", expires_at_ms=int(time.time() * 1000) + 60_000,
                            code_sha256="0" * 64)
    assert pl.read_pairing_window(pdir)["pairing_id"] == "pair-abc"
    pl.write_pair_forwarded(pdir, pairing_id="pair-abc", status=409, code="MATCH_CODE_MISMATCH")
    assert pl.read_pair_forwarded(pdir, "pair-abc") == {"status": 409, "code": "MATCH_CODE_MISMATCH"}
    pl.close_pairing_window(pdir, pairing_id="pair-other")
    assert pl.read_pairing_window(pdir) is not None
    pl.close_pairing_window(pdir, pairing_id="pair-abc")
    assert pl.read_pairing_window(pdir) is None


# --- N8: "closed" only when the mode read back says so ---------------------------------------------


def test_n8_a_chmod_that_does_not_take_is_not_called_closed(env, monkeypatch: pytest.MonkeyPatch) -> None:
    """FV3 e5: on a file system that accepts a chmod and keeps the mode, the command said
    "Closed: ... now mode 0700". Now it reads the mode back and refuses."""
    assert cli_run(phone_cli.cmd_on, cli_args(env), wait_s=2.0)[0] == 0
    env.fake.stop_link()
    pdir = pl.phone_dir(env.cell)
    pdir.chmod(0o755)
    monkeypatch.setattr(os, "fchmod", lambda fd, mode: None)  # a mount that ignores chmod
    (item,) = [i for i in phone_cli.loose_secrets(env.cell) if i.path == pdir]
    assert phone_cli._close_one(item) == 0o755
    out = io.StringIO()

    class Tty(io.StringIO):
        def isatty(self) -> bool:
            return True

    ok = phone_cli.close_loose_secrets(env.cell, "robot-gate phone pair", out, stdin=Tty(), stdout=Tty(),
                                       ask=lambda q: "y")
    text = out.getvalue()
    assert ok is False, text
    assert f"Could not close it: {pdir} is still mode 0755 after the change" in text
    assert "Closed:" not in text
    assert f"  chmod 700 {pdir}" in text.splitlines()
    monkeypatch.undo()


def test_n8_a_real_close_is_read_back_and_said(env) -> None:
    assert cli_run(phone_cli.cmd_on, cli_args(env), wait_s=2.0)[0] == 0
    env.fake.stop_link()
    pdir = pl.phone_dir(env.cell)
    pdir.chmod(0o755)
    out = io.StringIO()

    class Tty(io.StringIO):
        def isatty(self) -> bool:
            return True

    assert phone_cli.close_loose_secrets(env.cell, "robot-gate phone pair", out, stdin=Tty(), stdout=Tty(),
                                         ask=lambda q: "y") is True, out.getvalue()
    assert f"Closed: {pdir} is now mode 0700." in out.getvalue()
    assert stat.S_IMODE(pdir.stat().st_mode) == 0o700
