"""A special file in the cell's state folder never makes the gate wait (FV1 F1, F4, F12).

``hold.json``, ``check.lock`` and ``serve.lock`` are opened without blocking and without
following a link, and only a regular file counts:

* ``hold.json``: missing means unlatched; anything else present that is not a readable regular
  file of sane size (a FIFO, a link, a folder, a huge file) means latched. The start never waits.
* ``check.lock``: a FIFO, a link or a folder is "the check lock cannot be used". The arm is
  refused at once, check and snapshot answer 503, and it never counts as free. A check held by
  another process is still seen.
* ``serve.lock`` (only read): a FIFO counts as "a gate serves" and never blocks the reader.

Temp cells only; nothing here opens a device. robot-gate is a software check (0 PL/SIL); a HOLD
is not an ISO 13850 E-stop.
"""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient  # noqa: E402

from robot_gate.gate import (  # noqa: E402
    CHECK_LOCK_REL,
    SERVE_LOCK_REL,
    CheckLockUnavailable,
    check_lock_busy,
    check_single_flight,
    serving_gate_info,
)
from robot_gate.server import HOLD_FILE_REL, RobotGateRuntime, read_hold_file  # noqa: E402
from test_hitl_authorize import make_cell  # noqa: E402
from test_pairing_v2 import LOOPBACK  # noqa: E402

#: Long enough for a passing run on a slow Pi; a run that blocks on a FIFO never finishes.
WAIT_S = 3.0


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    return make_cell(tmp_path, monkeypatch)


def _unblock(path: Path) -> None:
    """Open the FIFO for writing once, so a reader stuck in open() (the old code) can finish."""
    try:
        fd = os.open(str(path), os.O_WRONLY | os.O_NONBLOCK)
    except OSError:
        return
    os.close(fd)


def _finishes(fn: Callable[[], Any], fifo: Path | None = None) -> tuple[bool, Any]:
    """(finished within WAIT_S, result or exception)."""
    box: dict[str, Any] = {}

    def run() -> None:
        try:
            box["result"] = fn()
        except BaseException as exc:  # noqa: BLE001 - reported to the test
            box["result"] = exc

    th = threading.Thread(target=run, daemon=True)
    th.start()
    th.join(WAIT_S)
    done = not th.is_alive()
    if not done and fifo is not None:
        for _ in range(20):
            _unblock(fifo)
            th.join(0.25)
            if not th.is_alive():
                break
    return done, box.get("result")


def _replace_with_fifo(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() or path.is_symlink():
        path.unlink()
    os.mkfifo(path)
    return path


# --- hold.json ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["fifo", "link_to_fifo", "link_to_file", "folder", "too_large"])
def test_a_hold_file_that_is_not_a_plain_file_means_latched_and_the_start_never_waits(
    cell: SimpleNamespace, tmp_path: Path, kind: str
) -> None:
    p = cell.root / HOLD_FILE_REL
    if p.exists():
        p.unlink()
    fifo: Path | None = None
    if kind == "fifo":
        fifo = _replace_with_fifo(p)
    elif kind == "link_to_fifo":
        fifo = _replace_with_fifo(tmp_path / "elsewhere.fifo")
        os.symlink(fifo, p)
    elif kind == "link_to_file":
        target = tmp_path / "elsewhere.json"
        target.write_text('{"latched": true, "reason": "from elsewhere"}\n', encoding="utf-8")
        os.symlink(target, p)
    elif kind == "folder":
        p.mkdir()
    else:
        with open(p, "wb") as fh:
            fh.truncate(8 * 1024 * 1024)  # sparse: no disk space used

    done, res = _finishes(lambda: read_hold_file(cell.root), fifo)
    assert done, "reading the HOLD file waited"
    assert res == (True, "hold_file_unreadable")

    def start() -> tuple[bool, str | None]:
        rt = RobotGateRuntime(cell.root, cell.cfg)
        try:
            return rt.estop_latched, rt.estop_reason
        finally:
            rt.shutdown()

    done, res = _finishes(start, fifo)
    assert done, "a runtime's start waited on the HOLD file"
    assert res == (True, "hold_file_unreadable")


def test_no_hold_file_means_unlatched_and_a_written_one_is_read_back(cell: SimpleNamespace) -> None:
    p = cell.root / HOLD_FILE_REL
    if p.exists():
        p.unlink()
    assert read_hold_file(cell.root) == (False, None)
    r = TestClient(cell.app, client=LOOPBACK).post("/v1/hold", json={"reason": "fault seen"})
    assert r.status_code == 200 and r.json()["hold_complete"] is True
    latched, reason = read_hold_file(cell.root)
    assert latched is True and reason == "fault seen"


# --- check.lock ---------------------------------------------------------------------------


def test_a_fifo_at_the_check_lock_is_never_free_and_never_waits(cell: SimpleNamespace) -> None:
    fifo = _replace_with_fifo(cell.root / CHECK_LOCK_REL)
    done, res = _finishes(lambda: check_lock_busy(cell.root), fifo)
    assert done, "check_lock_busy waited on a FIFO"

    def single_flight() -> str:
        try:
            with check_single_flight(cell.root, wait=False):
                return "entered"
        except CheckLockUnavailable:
            return "unavailable"

    done, res = _finishes(single_flight, fifo)
    assert done and res == "unavailable", res

    done, res = _finishes(lambda: cell.runtime._take_armed_check_lock(), fifo)
    assert done and res is False
    assert cell.runtime._armed_lock_fd is None

    done, res = _finishes(lambda: cell.runtime.check_running_reason(), fifo)
    assert done and isinstance(res, str) and "lock" in res


def test_an_arm_on_a_fifo_check_lock_is_refused_at_once_and_a_hold_answers(cell: SimpleNamespace) -> None:
    fifo = _replace_with_fifo(cell.root / CHECK_LOCK_REL)
    c = TestClient(cell.app, client=LOOPBACK)
    t0 = time.monotonic()
    done, arm = _finishes(lambda: c.post("/v1/arm", json={}), fifo)
    assert done, "an unauthenticated arm waited on a FIFO at check.lock"
    assert arm.status_code != 200
    assert cell.runtime.mode != "armed"
    done, hold = _finishes(lambda: TestClient(cell.app, client=LOOPBACK).post("/v1/hold", json={"reason": "v"}), fifo)
    assert done and hold.status_code == 200 and hold.json()["hold_latched"] is True
    assert time.monotonic() - t0 < 2 * WAIT_S


@pytest.mark.parametrize("kind", ["fifo", "link", "folder"])
def test_check_and_snapshot_answer_503_for_a_check_lock_that_is_not_a_file(
    cell: SimpleNamespace, tmp_path: Path, kind: str
) -> None:
    p = cell.root / CHECK_LOCK_REL
    p.parent.mkdir(parents=True, exist_ok=True)
    if p.exists():
        p.unlink()
    fifo: Path | None = None
    if kind == "fifo":
        fifo = _replace_with_fifo(p)
    elif kind == "link":
        target = tmp_path / "elsewhere.lock"
        target.write_text("", encoding="utf-8")
        os.symlink(target, p)
    else:
        p.mkdir()
    c = TestClient(cell.app, client=LOOPBACK, raise_server_exceptions=False)
    for route in ("/v1/check", "/v1/snapshot"):
        done, r = _finishes(lambda route=route: c.post(route, json={"live": True}), fifo)
        assert done, f"{route} waited"
        assert r.status_code == 503 and r.json()["code"] == "CHECK_LOCK_UNAVAILABLE", r.text


def test_a_check_held_by_another_process_is_still_seen(cell: SimpleNamespace) -> None:
    import fcntl

    p = cell.root / CHECK_LOCK_REL
    p.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(p), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert check_lock_busy(cell.root) is True
        assert cell.runtime.check_running_reason() is not None
        assert cell.runtime._take_armed_check_lock() is False
    finally:
        os.close(fd)
    assert check_lock_busy(cell.root) is False
    assert cell.runtime.check_running_reason() is None


def test_a_missing_check_lock_is_free(cell: SimpleNamespace) -> None:
    p = cell.root / CHECK_LOCK_REL
    if p.exists():
        p.unlink()
    assert check_lock_busy(cell.root) is False
    assert cell.runtime.check_running_reason() is None


# --- serve.lock ----------------------------------------------------------------------------


def test_serving_gate_info_never_waits_on_a_fifo(cell: SimpleNamespace) -> None:
    fifo = _replace_with_fifo(cell.root / SERVE_LOCK_REL)
    done, res = _finishes(lambda: serving_gate_info(cell.root), fifo)
    assert done, "serving_gate_info waited on a FIFO"
    assert res == {}  # cannot be read: counts as a gate serving, never as free


def test_serving_gate_info_with_no_lock_file_is_none(cell: SimpleNamespace) -> None:
    p = cell.root / SERVE_LOCK_REL
    if p.exists():
        p.unlink()
    assert serving_gate_info(cell.root) is None
