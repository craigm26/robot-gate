"""systemd/gate-own-account.sh: what can be checked without being an administrator.

The moves themselves need root and a second account; the script's own ``check`` is the test of the
boundary on a real computer."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "systemd" / "gate-own-account.sh"
pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")


def run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["bash", str(SCRIPT), *args], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)


def test_it_parses_and_says_how_to_use_it() -> None:
    assert subprocess.run(["bash", "-n", str(SCRIPT)], timeout=30).returncode == 0
    r = run()
    assert r.returncode == 2
    for word in ("setup --cell", "check", "undo", "0 PL/SIL", "emergency stop"):
        assert word in r.stdout


@pytest.mark.skipif(os.geteuid() == 0, reason="needs an ordinary account")
def test_setup_and_undo_refuse_without_sudo() -> None:
    for args in (("setup", "--cell", "/nowhere", "--yes"), ("undo", "--yes")):
        r = run(*args)
        assert r.returncode == 2 and "Run this with sudo." in r.stderr


def test_it_deletes_only_two_named_files_and_never_a_folder() -> None:
    """The cell, its records and its keys are moved aside, never deleted."""
    code = "\n".join(line for line in SCRIPT.read_text().splitlines() if not line.lstrip().startswith("#"))
    assert set(re.findall(r"\brm\s+[^;|&\n]+", code)) == {
        "rm -f /etc/udev/rules.d/99-robot-gate-port.rules", "rm -f /usr/local/bin/robot-gate-cell"}


def test_it_refuses_while_armed_on_hold_or_in_full_auto() -> None:
    text = SCRIPT.read_text()
    body = text[text.index("refuse_if_it_can_move() {"):text.index("confirm() {")]
    for name in ("armed", "hold_latched", "full_auto"):
        assert name in body
    assert text.count('refuse_if_it_can_move "$PORT"') == 2


def test_the_command_name_is_the_one_the_refusals_give() -> None:
    from robot_gate.phone_cli import GATE_ACCOUNT_COMMAND

    assert f"WRAPPER={GATE_ACCOUNT_COMMAND}\n" in SCRIPT.read_text()
