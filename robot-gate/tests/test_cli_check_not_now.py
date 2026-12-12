"""Commands that run a check in this process, when the check cannot run now.

``run_gate_check`` raises ``CheckBusy`` when the gate serving the cell has its motors armed or a
check of the cell runs, and ``CheckLockUnavailable`` when the check lock file cannot be opened or
locked. ``robot-gate check`` (with and without ``--live``), ``change``, ``demo``, ``demo --ros2``,
``connect`` and ``handover`` then print one plain sentence, exit 2, change nothing and show no
traceback. With ``--json`` the output is JSON with ``ok`` false and the code, the way the MCP tool
reports it.

Temp cells, throwaway keys and mock servos only. The live check's port is a temp file; no serial
device is opened and no real gate is reached.
"""

from __future__ import annotations

import contextlib

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from robot_gate import cli  # noqa: E402
from robot_gate.gate import CHECK_LOCK_REL, acquire_serve_lock, check_single_flight  # noqa: E402
from test_hitl_authorize import make_cell  # noqa: E402
from test_one_rule_for_every_check import _promote_and_arm, _to_ready  # noqa: E402


def _tree(root: Path) -> dict[str, bytes]:
    return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


def _run(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    rc = cli.main(argv)
    out = capsys.readouterr()
    return rc, out.out, out.err


def _assert_refused(rc: int, out: str, err: str, code: str, *, as_json: bool, root: Path | None = None) -> None:
    sentence = cli.CHECK_NOT_NOW_SENTENCE if code == "CHECK_NOT_NOW" else None
    if code == "GATE_ALREADY_SERVING":
        assert root is not None
        sentence = (f"No files were written, because a gate serves {root.resolve()} now (it holds "
                    f"{root.resolve() / '.robot-gate' / 'serve.lock'}). Use another folder, or stop that gate first.")
    assert rc == 2, (out, err)
    assert "Traceback" not in out + err
    assert "could not read the arm" not in out + err
    if as_json:
        doc = json.loads(out)  # stdout is one JSON document and nothing else
        assert doc["ok"] is False and doc["code"] == code
        if sentence:
            assert doc["error"] == sentence
    else:
        text = (out + err).strip()
        if sentence:
            assert text.endswith(sentence), text
        else:
            assert text.startswith("No check was run, because this user cannot open or lock"), text


@pytest.fixture()
def armed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """A real gate app on a temp cell, at L1 and armed, serving the cell (it holds the serve
    lock as `robot-gate serve` does)."""
    cell = make_cell(tmp_path, monkeypatch)
    _to_ready(cell)
    _promote_and_arm(cell)
    serve = acquire_serve_lock(cell.root)
    try:
        yield cell
    finally:
        serve.release()


@pytest.mark.parametrize("extra", [[], ["--json"], ["--live"], ["--live", "--json"], ["--sim-only"]])
def test_check_while_the_serving_gate_is_armed(armed: SimpleNamespace, capsys: pytest.CaptureFixture[str],
                                               extra: list[str]) -> None:
    fake_port = armed.root / "fake-serial-port"
    fake_port.write_bytes(b"")
    before = _tree(armed.root)
    argv = ["check", "--dir", str(armed.root), *extra]
    if "--live" in extra:
        argv += ["--port", str(fake_port)]
    rc, out, err = _run(argv, capsys)
    _assert_refused(rc, out, err, "CHECK_NOT_NOW", as_json="--json" in extra)
    assert _tree(armed.root) == before
    assert armed.runtime.mode == "armed"


@pytest.mark.parametrize("extra", [[], ["--json"]])
def test_change_while_the_serving_gate_is_armed(armed: SimpleNamespace, capsys: pytest.CaptureFixture[str],
                                                extra: list[str]) -> None:
    before = _tree(armed.root)
    rc, out, err = _run(["change", "--dir", str(armed.root), *extra], capsys)
    _assert_refused(rc, out, err, "CHECK_NOT_NOW", as_json="--json" in extra)
    assert _tree(armed.root) == before


def test_the_check_runs_once_the_gate_is_disarmed(armed: SimpleNamespace, capsys: pytest.CaptureFixture[str]) -> None:
    from test_ready import console

    assert console(armed).post("/v1/disarm", json={}).status_code in (200, 204)
    rc, out, err = _run(["check", "--dir", str(armed.root), "--sim-only"], capsys)
    assert rc == 0, (out, err)
    assert "No check was run" not in out + err


# --- a check that starts while this command already looked (the catch at the check) -------


@pytest.mark.parametrize("extra", [[], ["--json"], ["--live"]])
def test_a_check_refused_at_the_check_itself(armed: SimpleNamespace, capsys: pytest.CaptureFixture[str],
                                             monkeypatch: pytest.MonkeyPatch, extra: list[str]) -> None:
    """The look before the command (``_check_refusal_now``) can miss a check that starts right
    after it: the refusal from ``run_gate_check`` itself gets the same sentence, and the arm is
    never read."""
    monkeypatch.setattr(cli, "_check_refusal_now", lambda root: None)
    fake_port = armed.root / "fake-serial-port"
    fake_port.write_bytes(b"")
    read: list[Any] = []
    monkeypatch.setattr(cli.SOArm101LiveProvider, "read_snapshot", lambda self, emb: read.append(1))
    before = _tree(armed.root)
    argv = ["check", "--dir", str(armed.root), *extra]
    if "--live" in extra:
        argv += ["--port", str(fake_port)]
    rc, out, err = _run(argv, capsys)
    _assert_refused(rc, out, err, "CHECK_NOT_NOW", as_json="--json" in extra)
    assert read == []
    assert _tree(armed.root) == before


def test_change_refused_at_the_check_itself(armed: SimpleNamespace, capsys: pytest.CaptureFixture[str],
                                            monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "_check_refusal_now", lambda root: None)
    before = _tree(armed.root)
    rc, out, err = _run(["change", "--dir", str(armed.root), "--json"], capsys)
    _assert_refused(rc, out, err, "CHECK_NOT_NOW", as_json=True)
    assert _tree(armed.root) == before


# --- the check lock file cannot be used ----------------------------------------------------


@pytest.fixture()
def bad_lock(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """A temp cell whose check lock path is a folder: no check can take it."""
    cell = make_cell(tmp_path, monkeypatch)
    (cell.root / CHECK_LOCK_REL).mkdir(parents=True)
    return cell


@pytest.mark.parametrize("argv", [["check"], ["check", "--json"], ["check", "--sim-only"], ["change"],
                                  ["change", "--json"]])
def test_a_check_lock_this_user_cannot_use(bad_lock: SimpleNamespace, capsys: pytest.CaptureFixture[str],
                                           argv: list[str]) -> None:
    before = _tree(bad_lock.root)
    rc, out, err = _run([*argv, "--dir", str(bad_lock.root)], capsys)
    _assert_refused(rc, out, err, "CHECK_LOCK_UNAVAILABLE", as_json="--json" in argv)
    assert str(bad_lock.root / CHECK_LOCK_REL) in out + err
    assert _tree(bad_lock.root) == before


def test_a_check_lock_refused_at_the_check_itself(bad_lock: SimpleNamespace, capsys: pytest.CaptureFixture[str],
                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "_check_refusal_now", lambda root: None)
    rc, out, err = _run(["check", "--dir", str(bad_lock.root), "--json"], capsys)
    _assert_refused(rc, out, err, "CHECK_LOCK_UNAVAILABLE", as_json=True)


# --- the commands that make a cell and run its first check ---------------------------------


@pytest.fixture()
def busy_folder(tmp_path: Path):
    """A folder a gate serves (its serve lock held) while a check of it runs (its check lock
    held): every check from this process is refused at once."""
    root = tmp_path / "served"
    root.mkdir()
    serve = acquire_serve_lock(root)
    try:
        with check_single_flight(root, wait=False):
            yield root
    finally:
        serve.release()


@pytest.mark.parametrize("argv", [
    ["demo", "--dir", "{root}"],
    ["handover", "--dir", "{root}"],
    ["handover", "--dir", "{root}", "--json"],
])
def test_commands_that_make_a_cell_change_nothing_when_the_check_cannot_run(
    busy_folder: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, argv: list[str]
) -> None:
    served: list[Any] = []
    monkeypatch.setattr(cli, "_cmd_serve", lambda a: served.append(a) or 0)
    before = _tree(busy_folder)
    rc, out, err = _run([a.format(root=busy_folder) for a in argv], capsys)
    _assert_refused(rc, out, err, "CHECK_NOT_NOW", as_json="--json" in argv)
    assert _tree(busy_folder) == before
    assert served == []


@pytest.mark.parametrize("argv", [
    ["demo", "--ros2", "--dir", "{root}"],
    ["demo", "--ros2", "--dir", "{root}", "--json"],
    ["connect", "--out", "{root}"],
    ["connect", "--out", "{root}", "--json"],
])
@pytest.mark.parametrize("busy", [True, False])
def test_commands_that_write_a_new_robot_md_never_write_into_a_served_folder(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], argv: list[str], busy: bool
) -> None:
    """connect and demo --ros2 write a new ROBOT.md and cell key: into a folder a gate serves
    they write nothing, whether or not a check of it runs."""
    root = tmp_path / "served"
    root.mkdir()
    (root / "ROBOT.md").write_text("the served cell's own file\n", encoding="utf-8")
    serve = acquire_serve_lock(root)
    try:
        with contextlib.ExitStack() as stack:
            if busy:
                stack.enter_context(check_single_flight(root, wait=False))
            before = _tree(root)
            rc, out, err = _run([a.format(root=root) for a in argv], capsys)
            after = _tree(root)
    finally:
        serve.release()
    _assert_refused(rc, out, err, "GATE_ALREADY_SERVING", as_json="--json" in argv, root=root)
    assert after == before


@pytest.mark.parametrize("argv", [
    ["demo", "--ros2", "--dir", "{root}", "--json"],
    ["connect", "--out", "{root}", "--json"],
])
def test_commands_that_make_a_cell_refused_at_the_check_itself(
    busy_folder: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, argv: list[str]
) -> None:
    """When a gate starts serving and a check starts after the look, the cell files are already
    written; the command still says plainly that no check was run, and shows no traceback."""
    monkeypatch.setattr(cli, "_serving_refusal", lambda root: None)
    monkeypatch.setattr(cli, "_check_refusal_now", lambda root: None)
    rc, out, err = _run([a.format(root=busy_folder) for a in argv], capsys)
    _assert_refused(rc, out, err, "CHECK_NOT_NOW", as_json=True)
