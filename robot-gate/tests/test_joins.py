"""The joins between the gate and the commands, against robot-gate's REAL app and the real
commands (no fake gate), in temporary cells on loopback.

- One manifest lock: the gate's enrollment and `estop add`, `init` and `sign` exclude each other
  on ``.robot-gate/manifest.lock``; nothing is lost either way, and a HOLD never waits for it.
- One serve lock: while a real `serve` holds ``.robot-gate/serve.lock``, `install-systemd
  --user-unit --now` starts nothing and a second `serve` exits 2 with GATE_ALREADY_SERVING.
- Upgrade: a cell as 0.8.0 left it, served by this code, works with `go-live --check`, `phone
  status`, `go-live` and `phone pair` with no manual step. Its 0.8.0 phone record is not an
  approver's phone, so `go-live` names `robot-gate phone pair` first; after a pairing, `go-live`
  goes on. Lock files and the HOLD file appear only when first needed.

Made-up keys and tokens only. The servo reads are the mock bus of ``test_hitl_authorize.make_cell``;
systemctl and loginctl are always faked (tests/conftest.py refuses the real ones).
"""

from __future__ import annotations

import contextlib
import io
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from fastapi.testclient import TestClient  # noqa: E402
from hitl_support import Phone  # noqa: E402
from phone_link_support import RealGateRig  # noqa: E402
from test_golive import _md, _no_estop, _sig_ok, estop_add, go, own  # noqa: E402
from test_pairing_v2 import LOOPBACK, _enroll  # noqa: E402
from test_ready import pair_phone  # noqa: E402

from robot_gate import cli, golive  # noqa: E402
from robot_gate import manifest as manifest_mod  # noqa: E402
from robot_gate import phone_cli as pc  # noqa: E402
from robot_gate import server as server_mod  # noqa: E402
from robot_gate.serial_port import SOURCE_ENV, ServoPortChoice  # noqa: E402

LOCK_FILES = (".robot-gate/serve.lock", ".robot-gate/manifest.lock", ".robot-gate/check.lock")


@pytest.fixture(autouse=True)
def _safe_process(monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory) -> None:
    monkeypatch.setattr(pc, "make_undumpable", lambda: True)
    monkeypatch.setattr(pc, "limit_core_dumps", lambda: None)
    monkeypatch.setattr(golive, "_limit_core_dumps", lambda: None)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path_factory.mktemp("tmpdir")))


def _fake_serial(rig: RealGateRig, tmp_path: Path) -> None:
    serial = tmp_path / "ttyFAKE-arm"
    serial.write_text("")
    rig.runtime.servo_port_choice = ServoPortChoice(port=str(serial), source=SOURCE_ENV, candidates=1)


@pytest.fixture()
def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    r = RealGateRig(tmp_path / "cell", monkeypatch)
    _fake_serial(r, tmp_path)
    real_qr = pc.make_pairing_qr

    def spy(link: str) -> Any:
        r.links.append(link)
        return real_qr(link)

    monkeypatch.setattr(pc, "make_pairing_qr", spy)
    try:
        yield r
    finally:
        r.close()


def _console(rig: RealGateRig) -> TestClient:
    return TestClient(rig.app, client=LOOPBACK)


def _refused_unchanged(r: Any) -> None:
    assert r.status_code == 409, r.text
    assert r.json()["code"] == "ENROLLMENT_REFUSED"
    assert "ROBOT.md was not changed" in r.json()["reason"]


# --- a. One manifest lock ------------------------------------------------------------------------


def test_an_enrollment_while_estop_add_holds_the_lock_is_refused_and_nothing_is_lost(
        rig: RealGateRig, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(manifest_mod, "MANIFEST_LOCK_WAIT_S", 0.3)
    _no_estop(rig)
    got = pair_phone(rig.cell, Phone("approver-joined"), confirm=False)
    seen: dict[str, Any] = {}
    real_sign = golive.sign_manifest_text

    def sign_while_held(*a: Any, **k: Any) -> str:
        if "reply" not in seen:  # estop add holds the manifest lock here
            seen["before"] = _md(rig).read_bytes()
            seen["reply"] = _enroll(rig.app, got["pairing_id"], code=got["match_code"])
            seen["after"] = _md(rig).read_bytes()
        return real_sign(*a, **k)

    monkeypatch.setattr(golive, "sign_manifest_text", sign_while_held)
    rc, term = estop_add(rig, ["Red E-stop", "bench edge"])
    assert rc == 0, term.text()
    _refused_unchanged(seen["reply"])
    assert seen["after"] == seen["before"]
    text = _md(rig).read_text(encoding="utf-8")
    assert "bench edge" in text and "approver-joined" not in text and _sig_ok(rig)
    # Afterwards the same code enrolls, and both changes are in the signed file.
    r = _enroll(rig.app, got["pairing_id"], code=got["match_code"])
    assert r.status_code == 200 and r.json()["enrolled"] is True, r.text
    text = _md(rig).read_text(encoding="utf-8")
    assert "bench edge" in text and "approver-joined" in text and _sig_ok(rig)


def test_an_enrollment_while_sign_holds_the_lock_is_refused(rig: RealGateRig, monkeypatch: pytest.MonkeyPatch,
                                                            capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(manifest_mod, "MANIFEST_LOCK_WAIT_S", 0.3)
    got = pair_phone(rig.cell, Phone("approver-joined"), confirm=False)
    seen: dict[str, Any] = {}
    real_sign = manifest_mod.sign_manifest_text

    def sign_while_held(*a: Any, **k: Any) -> Any:
        if "reply" not in seen:  # robot-gate sign holds the manifest lock here
            seen["before"] = _md(rig).read_bytes()
            seen["reply"] = _enroll(rig.app, got["pairing_id"], code=got["match_code"])
            seen["after"] = _md(rig).read_bytes()
        return real_sign(*a, **k)

    monkeypatch.setattr(manifest_mod, "sign_manifest_text", sign_while_held)
    assert cli.main(["sign", "--dir", str(rig.root)]) == 0
    capsys.readouterr()
    _refused_unchanged(seen["reply"])
    assert seen["after"] == seen["before"] and _sig_ok(rig)
    assert "approver-joined" not in _md(rig).read_text(encoding="utf-8")
    r = _enroll(rig.app, got["pairing_id"], code=got["match_code"])
    assert r.status_code == 200 and r.json()["enrolled"] is True, r.text
    assert "approver-joined" in _md(rig).read_text(encoding="utf-8") and _sig_ok(rig)


def test_an_enrollment_while_init_holds_the_lock_is_refused(rig: RealGateRig, monkeypatch: pytest.MonkeyPatch,
                                                            capsys: pytest.CaptureFixture[str]) -> None:
    """init --force on a cell whose gate is not started by robot-gate serve (here the test's
    app): init writes the new ROBOT.md under the lock and the enrollment changes nothing."""
    monkeypatch.setattr(manifest_mod, "MANIFEST_LOCK_WAIT_S", 0.3)
    got = pair_phone(rig.cell, Phone("approver-joined"), confirm=False)
    seen: dict[str, Any] = {}
    real_sign = golive.sign_manifest_text

    def sign_while_held(*a: Any, **k: Any) -> str:
        if "reply" not in seen:  # init holds the manifest lock here
            seen["before"] = _md(rig).read_bytes()
            seen["reply"] = _enroll(rig.app, got["pairing_id"], code=got["match_code"])
            seen["after"] = _md(rig).read_bytes()
        return real_sign(*a, **k)

    monkeypatch.setattr(golive, "sign_manifest_text", sign_while_held)
    assert cli.main(["init", "--dir", str(rig.root), "--force"]) == 0
    capsys.readouterr()
    _refused_unchanged(seen["reply"])
    assert seen["after"] == seen["before"]
    text = _md(rig).read_text(encoding="utf-8")
    assert "approver-joined" not in text and "ROBOT-MD-SIG v=3" in text


def test_estop_add_waits_for_an_enrollment_that_holds_the_lock_and_loses_nothing(
        rig: RealGateRig, monkeypatch: pytest.MonkeyPatch) -> None:
    _no_estop(rig)
    got = pair_phone(rig.cell, Phone("approver-joined"), confirm=False)
    gate_holds = threading.Event()
    estop_waits = threading.Event()
    real_gate_lock = server_mod.manifest_lock
    real_cmd_lock = golive.manifest_lock
    first = {"gate": True}

    @contextlib.contextmanager
    def gate_lock(root: Path, **kw: Any):
        with real_gate_lock(root, **kw):
            if first.pop("gate", False):
                gate_holds.set()
                assert estop_waits.wait(15)
                time.sleep(0.3)  # estop add is waiting on the flock now
            yield

    @contextlib.contextmanager
    def cmd_lock(cell: Path, **kw: Any):
        estop_waits.set()
        with real_cmd_lock(cell, **kw):
            yield

    monkeypatch.setattr(server_mod, "manifest_lock", gate_lock)
    monkeypatch.setattr(golive, "manifest_lock", cmd_lock)
    replies: list[Any] = []
    t = threading.Thread(target=lambda: replies.append(_enroll(rig.app, got["pairing_id"], code=got["match_code"])))
    t.start()
    try:
        assert gate_holds.wait(15)
        t0 = time.monotonic()
        rc, term = estop_add(rig, ["Red E-stop", "bench edge"])
    finally:
        t.join(30)
    assert rc == 0, term.text()
    assert time.monotonic() - t0 >= 0.3  # it waited for the enrollment
    assert replies and replies[0].status_code == 200 and replies[0].json()["enrolled"] is True, replies
    text = _md(rig).read_text(encoding="utf-8")
    assert "bench edge" in text and "approver-joined" in text and _sig_ok(rig)


def test_a_hold_latches_at_once_while_estop_add_holds_the_manifest_lock(
        rig: RealGateRig, monkeypatch: pytest.MonkeyPatch) -> None:
    _no_estop(rig)
    seen: dict[str, Any] = {}
    real_sign = golive.sign_manifest_text

    def sign_while_held(*a: Any, **k: Any) -> str:
        if "hold" not in seen:
            t0 = time.monotonic()
            seen["hold"] = _console(rig).post("/v1/hold", json={})
            seen["took"] = time.monotonic() - t0
            seen["latched"] = rig.runtime.estop_latched
        return real_sign(*a, **k)

    monkeypatch.setattr(golive, "sign_manifest_text", sign_while_held)
    rc, term = estop_add(rig, ["Red E-stop", "bench edge"])
    assert seen["hold"].status_code == 200, seen["hold"].text
    assert seen["latched"] is True and seen["took"] < 2.0
    assert rc == 0, term.text()


def test_a_hold_latches_at_once_while_an_enrollment_waits_for_the_lock(
        rig: RealGateRig, monkeypatch: pytest.MonkeyPatch) -> None:
    """Another process holds the manifest lock; an enrollment waits for it. A HOLD sent then
    latches at once: the enrollment waits before it takes the gate's own lock."""
    import fcntl
    import os

    monkeypatch.setattr(manifest_mod, "MANIFEST_LOCK_WAIT_S", 5.0)
    got = pair_phone(rig.cell, Phone("approver-joined"), confirm=False)
    path = rig.root / ".robot-gate" / "manifest.lock"
    fd = os.open(str(path), os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    replies: list[Any] = []
    t = threading.Thread(target=lambda: replies.append(_enroll(rig.app, got["pairing_id"], code=got["match_code"])))
    try:
        t.start()
        time.sleep(0.5)  # the enrollment is waiting on the flock
        assert t.is_alive()
        t0 = time.monotonic()
        r = _console(rig).post("/v1/hold", json={})
        took = time.monotonic() - t0
        assert r.status_code == 200, r.text
        assert rig.runtime.estop_latched is True and took < 2.0
        assert t.is_alive()  # the enrollment still waits
    finally:
        os.close(fd)
        t.join(30)
    assert replies and replies[0].status_code in (200, 409), replies


# --- b. One serve lock ---------------------------------------------------------------------------


class _Systemd:
    """The service tools, replaced: records every call and starts nothing."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str], **kw: Any) -> pc.ToolResult:
        pc.check_service_argv(argv, allow_gate_start=bool(kw.get("allow_gate_start")))
        self.calls.append(list(argv))
        if argv[0] == "loginctl":
            return pc.ToolResult(0, "yes\n")
        verb = argv[2]
        if verb == "is-system-running":
            return pc.ToolResult(0, "running\n")
        if verb == "is-active":
            return pc.ToolResult(3, "inactive\n")
        return pc.ToolResult(0, "")


def _tree(root: Path) -> dict[str, bytes]:
    return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


def test_while_a_real_serve_holds_the_lock_install_and_a_second_serve_start_nothing(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """serve as the serve tests run it (the lock, the bound port, the runtime; only uvicorn's
    loop is replaced). While it serves: install-systemd --user-unit --now refuses with its
    sentence and starts nothing; a second serve exits 2 with GATE_ALREADY_SERVING and changes
    nothing in the cell."""
    import socket

    import uvicorn

    from test_hitl_authorize import make_cell

    (tmp_path / "cell").mkdir()
    cell = make_cell(tmp_path / "cell", monkeypatch)
    cell.runtime.shutdown()
    cell.runtime.full_auto.stop_watchdog()
    root = cell.root.resolve()
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    systemd = _Systemd()
    monkeypatch.setattr(pc, "run_service_tool", systemd)
    monkeypatch.setattr(pc, "robot_gate_executable", lambda: "/home/u/.local/bin/robot-gate")
    monkeypatch.setattr(pc, "port_holders", lambda port, addresses=None: [])
    monkeypatch.setattr(cli, "_wait_for_gate_health", lambda port, timeout_s: {"ok": True})

    def free_port() -> int:
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        return port

    seen: dict[str, Any] = {}

    def serving(server_self: Any, sockets: Any = None) -> None:
        if "first" in seen:
            raise AssertionError("a second serve reached uvicorn")
        seen["first"] = True
        info = server_mod.serving_gate_info(root)
        seen["info"] = info
        capsys.readouterr()
        rc = cli.main(["install-systemd", "--user-unit", "--dir", str(root), "--now", "--port", str(free_port())])
        seen["install"] = (rc, capsys.readouterr().out)
        before = _tree(root)
        rc = cli._cmd_serve(cli.build_parser().parse_args(
            ["serve", "--dir", str(root), "--host", "127.0.0.1", "--port", str(free_port())]))
        seen["second"] = (rc, capsys.readouterr())
        seen["changed"] = [k for k, v in _tree(root).items() if before.get(k) != v] + [
            k for k in before if not (root / k).exists()]
        rc = cli.main(["init", "--dir", str(root), "--force"])
        seen["init"] = (rc, capsys.readouterr())
        seen["init_changed"] = [k for k, v in _tree(root).items() if before.get(k) != v] + [
            k for k in before if not (root / k).exists()]

    monkeypatch.setattr(uvicorn.Server, "run", serving)
    port = free_port()
    rc = cli._cmd_serve(cli.build_parser().parse_args(
        ["serve", "--dir", str(root), "--host", "127.0.0.1", "--port", str(port)]))
    assert rc == 0
    assert seen["info"] is not None and seen["info"]["port"] == port
    rc, out = seen["install"]
    assert rc == 1, out
    assert out.splitlines()[0] == (f"robot-gate install-systemd: a gate already serves {root} (it holds "
                                   f"{root / '.robot-gate' / 'serve.lock'}), so a second one was not started. "
                                   "The unit was written.")
    assert not any(c[0] == "systemctl" and c[2] in ("enable", "start", "restart") for c in systemd.calls)
    rc, out = seen["second"]
    assert rc == 2 and "GATE_ALREADY_SERVING" in out.err and str(port) in out.err, out
    assert seen["changed"] == []
    # init --force would replace ROBOT.md and the keys under the serving gate: refused.
    rc, out = seen["init"]
    assert rc == 2, out
    assert out.err.splitlines() == [
        f"error: a gate serves {root} now (it holds {root / '.robot-gate' / 'serve.lock'}), so init --force "
        "replaced nothing. Stop that gate first, then run init again."]
    assert seen["init_changed"] == []
    assert server_mod.serving_gate_info(root) is None  # let go when serve ended


# --- d. Upgrade: a cell as 0.8.0 left it ----------------------------------------------------------


def _as_080(rig: RealGateRig, tmp_path: Path) -> None:
    """Stop the gate, leave the cell the way 0.8.0 left it (test_080_cell_starts), and serve it
    again with this code on the same port. The phone link keeps running."""
    from test_080_cell_starts import _make_it_080

    from robot_gate.server import create_app

    port = rig.gate_port
    rig._stop()
    rig.cell.token_080 = _make_it_080(rig.cell)
    rig.app = create_app(rig.root, rig.cell.cfg)
    rig._start(rig.app, port)
    rig.cell.app, rig.cell.runtime, rig.cell.client = rig.app, rig.app.state.runtime, TestClient(rig.app)
    _fake_serial(rig, tmp_path)


def _present(root: Path) -> set[str]:
    return {rel for rel in (*LOCK_FILES, server_mod.HOLD_FILE_REL) if (root / rel).exists()}


def test_a_080_cell_works_with_every_command_and_makes_files_only_when_needed(
        rig: RealGateRig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    from test_phone_pair import Person, plain, run

    _as_080(rig, tmp_path)
    assert _present(rig.root) == set()

    # go-live --check and --json read only.
    rc, term = go(rig, check=True)
    assert rc == 1 and "Traceback" not in term.text(), term.text()
    assert "[ok] Approvers pinned in ROBOT.md:" in term.text()
    rc, term = go(rig, json=True)
    assert rc in (0, 1) and term.text().lstrip().startswith("{")
    assert _present(rig.root) == set()

    # phone status (service tools replaced).
    monkeypatch.setattr(pc, "run_service_tool", _Systemd())
    monkeypatch.setattr(pc, "find_gate_unit", lambda port: None)
    monkeypatch.setattr(pc, "port_holders", lambda port, addresses=None: [])
    status_args = SimpleNamespace(gate_port=rig.gate_port, dir=str(rig.root), json=False, port=None, bind=None,
                                  host=None, ip=None, surface=None, model_surface=None, state_dir=None,
                                  bearers_file=None, new_certificate=False)
    out = io.StringIO()
    rc = pc.cmd_status(status_args, out=out)
    text = out.getvalue()
    # The 0.8.0 phone record is shown as such and not counted, as in go-live below.
    assert "Traceback" not in text and "Phones paired: 0" in text, text
    assert pc.OLD_PHONE_LINE in text and "  phone   0.8.0  " in text, text
    assert "Approvers pinned in ROBOT.md: 2" in text, text
    assert text.rstrip().splitlines()[-1] == "Next: robot-gate phone pair", text
    assert _present(rig.root) == set()

    # go-live: the 0.8.0 phone record is not an approver's phone (its key was never confirmed
    # by this gate), so the first step is a pairing. Nothing is written.
    rc, term = go(rig, ["", ""])
    out_text = term.text()
    assert rc != 0 and "Traceback" not in out_text, out_text
    assert own(out_text).rstrip().splitlines()[-1] == "Run: robot-gate phone pair", out_text
    assert _present(rig.root) == set()

    # phone pair with a simulated phone: enrolled, ROBOT.md re-signed under the new manifest lock.
    person = Person(rig, Phone("approver-after-upgrade"))
    rc, term = run(rig, person)
    text = plain(term.text())
    assert rc == 0, text
    assert pc.OLD_PHONE_NOTE in text and pc.ALREADY_PAIRED_QUESTION.strip() not in text, text
    assert "Enrolled. This phone can approve on" in text
    assert _present(rig.root) == {".robot-gate/manifest.lock"}
    assert "approver-after-upgrade" in _md(rig).read_text(encoding="utf-8") and _sig_ok(rig)

    # go-live: the rest pose, the live check and a check run, with no manual step.
    rc, term = go(rig, ["", ""])
    out_text = term.text()
    assert rc == 0, out_text
    assert "[ok] Recorded the arm's rest pose." in out_text and f"[ok] {golive.CHECK_RUN_DONE}" in out_text
    assert _present(rig.root) == {".robot-gate/check.lock", ".robot-gate/manifest.lock"}

    # The HOLD file appears with the first HOLD.
    assert _console(rig).post("/v1/hold", json={}).status_code == 200
    assert server_mod.HOLD_FILE_REL in _present(rig.root)
    capsys.readouterr()


def test_go_live_check_on_a_080_cell_before_anything_else(rig: RealGateRig, tmp_path: Path) -> None:
    """The first command after the upgrade is go-live --check: it names a step and writes nothing."""
    _as_080(rig, tmp_path)
    before = _tree(rig.root)
    rc, term = go(rig, check=True)
    out = term.text()
    assert out.rstrip().splitlines()[-1].startswith("Now, on the Pi: pair a phone. ")
    assert golive.L3_NEXT not in out and "manifest" not in out.lower().split("next:")[-1]
    changed = [k for k, v in _tree(rig.root).items() if before.get(k) != v and not k.endswith(".jsonl")]
    assert changed == [], changed
