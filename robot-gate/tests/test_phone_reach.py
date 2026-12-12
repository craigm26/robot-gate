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

    from test_golive import go, posts, sent  # noqa: F401

    rc, term = go(rig, check=True)
    gtext = term.text()
    assert rc == 1
    assert f"[!!] {phone_cli.NO_GATE_SENTENCE}: {why}." in gtext.splitlines()
    assert "The phone link is on" not in gtext
    assert gtext.rstrip().splitlines()[-1].startswith("Next: robot-gate phone status")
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
