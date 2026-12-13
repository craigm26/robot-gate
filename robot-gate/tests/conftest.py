"""Test-wide guards: no test may open a real serial device or reach a real gate.

robot-gate is often developed on the same machine that drives a real arm. A
test that forgets to mock the servo bus would otherwise open the default
serial port and talk to live servos. Every test runs with the default port
pointed at a path that does not exist, and opening any ``/dev/tty*`` path
raises instead of reaching hardware. Tests use mock serial only.

No test may open a camera device (``/dev/video*``, ``/dev/v4l``), and the gripper camera
manager is off in every test (``BOB_CAMERA_DISABLED=1``).

No test may connect to or bind ports 8785 (the gate) and 8795 (the phone link)
(``port_guard``, applied at import), and ``GRAFT_CELL_URL`` is removed from every
test's environment, so nothing a test runs can find the real gate.
"""

from __future__ import annotations

import builtins
import io
import os

import port_guard  # noqa: F401 - refuses ports 8785 and 8795 from here on
import pytest

os.environ["BOB_SERIAL_PORT"] = "/nonexistent/robot-gate-test-serial"
# The gripper camera manager opens /dev/video* through ffmpeg or OpenCV, which the open() guard
# below cannot see: no test starts it.
os.environ["BOB_CAMERA_DISABLED"] = "1"

_REAL_OS_OPEN = os.open


_REAL_BUILTIN_OPEN = builtins.open


def _refuse_serial(path: object) -> None:
    if isinstance(path, int):
        return
    try:
        text = os.fsdecode(path)  # type: ignore[arg-type]
    except TypeError:
        return
    real = os.path.realpath(text)
    for cand in (text, real):
        if cand.startswith("/dev/tty") or cand.startswith("/dev/serial"):
            raise PermissionError(f"tests must not open real serial devices ({text})")
        if cand.startswith("/dev/video") or cand.startswith("/dev/v4l"):
            raise PermissionError(f"tests must not open real camera devices ({text})")


def _guarded_os_open(path, flags, mode=0o777, *args, **kwargs):  # type: ignore[no-untyped-def]
    _refuse_serial(path)
    return _REAL_OS_OPEN(path, flags, mode, *args, **kwargs)


def _guarded_builtin_open(file, *args, **kwargs):  # type: ignore[no-untyped-def]
    _refuse_serial(file)
    return _REAL_BUILTIN_OPEN(file, *args, **kwargs)


# Applied at import, before any test module loads.
os.open = _guarded_os_open
builtins.open = _guarded_builtin_open
io.open = _guarded_builtin_open


@pytest.fixture(autouse=True)
def _no_real_serial(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BOB_SERIAL_PORT", "/nonexistent/robot-gate-test-serial")


@pytest.fixture(autouse=True)
def _no_real_gate_url(monkeypatch: pytest.MonkeyPatch) -> None:
    """No test finds the real gate through the environment. A test that needs the variable sets it."""
    monkeypatch.delenv("GRAFT_CELL_URL", raising=False)


@pytest.fixture(autouse=True)
def _no_real_service_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    """No test may run the real systemctl or loginctl. Tests that need them install a fake."""
    from robot_gate import phone_cli

    def _refuse(argv, **_kw):  # type: ignore[no-untyped-def]
        raise AssertionError(f"tests must not run {list(argv)[:3]}; replace phone_cli.run_service_tool")

    monkeypatch.setattr(phone_cli, "run_service_tool", _refuse)


@pytest.fixture(autouse=True)
def _private_runtime_dir(monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory) -> None:
    """A gate made in a test writes its clear token file to a temporary folder, never to this
    user's real runtime folder (where a real gate on the same machine keeps its own)."""
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path_factory.mktemp("xdg-runtime")))
