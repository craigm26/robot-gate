"""`robot-gate phone pair` as a person runs it: a child process on a real pseudo-terminal that is
its controlling terminal, in front of robot-gate's real app and a real phone link (the same rig
as ``test_phone_pair.py``). Ctrl-C is the terminal's own ^C, a closed terminal is the parent
closing the pty, and a window size change is TIOCSWINSZ on the pty.

The child gets a small environment: the test's temporary runtime folder (where the test gate
wrote its made-up clear token), a temporary HOME and temp folder, an empty PATH (so it could not
find systemctl even by mistake), and no agent marker. Nothing here reaches a real gate.
"""

from __future__ import annotations

import fcntl
import os
import re
import select
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time
from pathlib import Path

import pytest
from hitl_support import Phone
from phone_link_support import LinkClient, RealGateRig

from robot_gate import pair_qr
from robot_gate import phone_cli
from robot_gate import phone_link as pl

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux pseudo-terminals")

LINK = re.compile(r"hearaura://robot/pair/2/[A-Z0-9.:-]+/[A-Z2-7]{26}/[A-Z2-7]{26}/[A-Z2-7]{26}")
# The child makes the pty its controlling terminal, then runs the command. robot.local is the
# test link's name and leads to its loopback address here (never asked of the real network).
_CHILD = ("import fcntl, os, runpy, sys, termios; fcntl.ioctl(0, termios.TIOCSCTTY, 0); "
          "import robot_gate.phone_cli as pc; "
          "pc.resolve_link_name = lambda n: ['127.0.0.1'] if str(n).lower().rstrip('.') in "
          "('robot.local', '127.0.0.1') else []; "
          "sys.argv = ['robot-gate'] + sys.argv[1:]; runpy.run_module('robot_gate.cli', run_name='__main__')")


# As a job of an interactive shell: the session leader stays as the "shell" and the command
# runs in its own foreground process group, so Ctrl-Z can stop it (a process group whose
# parent is in another session is orphaned, and Linux drops stop signals sent to one). The
# shell writes "stopped" next to the test when the command stops, then lets it go on.
_CHILD_JOB = (
    "import fcntl, os, runpy, signal, sys, termios; fcntl.ioctl(0, termios.TIOCSCTTY, 0); "
    "marker = os.environ.pop('PAIR_TEST_STOP_MARKER'); pid = os.fork()\n"
    "if pid == 0:\n"
    "    os.setpgid(0, 0); signal.signal(signal.SIGTTOU, signal.SIG_IGN); os.tcsetpgrp(0, os.getpgrp())\n"
    "    signal.signal(signal.SIGTTOU, signal.SIG_DFL)\n"
    "    import robot_gate.phone_cli as pc\n"
    "    pc.resolve_link_name = lambda n: ['127.0.0.1'] if str(n).lower().rstrip('.') in "
    "('robot.local', '127.0.0.1') else []\n"
    "    sys.argv = ['robot-gate'] + sys.argv[1:]; runpy.run_module('robot_gate.cli', run_name='__main__')\n"
    "else:\n"
    "    open(marker + '.pid', 'w').write(str(pid))\n"
    "    while True:\n"
    "        _p, st = os.waitpid(pid, os.WUNTRACED)\n"
    "        if os.WIFSTOPPED(st):\n"
    "            open(marker, 'a').write('stopped\\n'); os.kill(pid, signal.SIGCONT); continue\n"
    "        sys.exit(os.WEXITSTATUS(st) if os.WIFEXITED(st) else 128 + os.WTERMSIG(st))\n"
)


@pytest.fixture(autouse=True)
def _safe_process(monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory) -> None:
    monkeypatch.setattr(phone_cli, "make_undumpable", lambda: True)
    monkeypatch.setattr(phone_cli, "limit_core_dumps", lambda: None)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path_factory.mktemp("tmpdir")))


@pytest.fixture()
def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    r = RealGateRig(tmp_path / "cell", monkeypatch)
    try:
        yield r
    finally:
        r.close()


def set_size(fd: int, cols: int, rows: int) -> None:
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


class Child:
    """`robot-gate phone pair --text` on a pseudo-terminal."""

    def __init__(self, rig: RealGateRig, tmp: Path, *, cols: int = 160, rows: int = 60, launcher: str = "",
                 extra_env: dict[str, str] | None = None) -> None:
        self.master, slave = os.openpty()
        set_size(self.master, cols, rows)
        home = tmp / "home"
        home.mkdir(exist_ok=True)
        (tmp / "path").mkdir(exist_ok=True)
        (tmp / "tmp").mkdir(exist_ok=True)
        self.env = {
            "PATH": str(tmp / "path"),
            "HOME": str(home),
            "TMPDIR": str(tmp / "tmp"),
            "XDG_RUNTIME_DIR": os.environ["XDG_RUNTIME_DIR"],
            "TERM": "xterm-256color",
            "COLORTERM": "truecolor",
            "LANG": "C.UTF-8",
            "BOB_SERIAL_PORT": "/nonexistent/robot-gate-test-serial",
        }
        if os.environ.get("PYTHONPATH"):  # the child runs the same robot_gate as the test
            self.env["PYTHONPATH"] = os.environ["PYTHONPATH"]
        self.env.update(extra_env or {})
        self.argv = [sys.executable, "-c", launcher or _CHILD, "phone", "pair", "--gate-port", str(rig.gate_port),
                     "--text"]
        self.proc = subprocess.Popen(self.argv, stdin=slave, stdout=slave, stderr=slave, env=self.env,
                                     start_new_session=True, close_fds=True)
        os.close(slave)
        self.buf = b""
        self.closed = False

    def read_until(self, pattern: str | re.Pattern, timeout: float = 30.0) -> re.Match:
        rx = re.compile(pattern) if isinstance(pattern, str) else pattern
        deadline = time.monotonic() + timeout
        while True:
            m = rx.search(self.flat())
            if m:
                return m
            left = deadline - time.monotonic()
            if left <= 0:
                raise AssertionError(f"timed out waiting for {rx.pattern!r}; output so far:\n{self.flat()[-3000:]}")
            ready, _, _ = select.select([self.master], [], [], min(left, 0.5))
            if ready:
                try:
                    chunk = os.read(self.master, 65536)
                except OSError:
                    chunk = b""
                if not chunk:
                    if self.proc.poll() is not None:
                        m = rx.search(self.flat())
                        if m:
                            return m
                        raise AssertionError(f"the command ended before {rx.pattern!r}:\n{self.flat()[-3000:]}")
                    time.sleep(0.05)
                self.buf += chunk

    def text(self) -> str:
        return self.buf.decode("utf-8", "replace")

    def flat(self) -> str:
        """The output without escape sequences and line ends (a wrapped link reads whole)."""
        t = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", self.text())
        return t.replace("\r", "").replace("\n", "")

    def type(self, text: str) -> None:
        os.write(self.master, text.encode())

    def finish(self, timeout: float = 30.0) -> int:
        deadline = time.monotonic() + timeout
        while self.proc.poll() is None and time.monotonic() < deadline:
            if not self.closed:
                ready, _, _ = select.select([self.master], [], [], 0.2)
                if ready:
                    try:
                        chunk = os.read(self.master, 65536)
                    except OSError:
                        chunk = b""
                    self.buf += chunk
            else:
                time.sleep(0.1)
        if self.proc.poll() is None:
            self.proc.kill()
            raise AssertionError("the command did not end")
        if not self.closed:
            while True:
                ready, _, _ = select.select([self.master], [], [], 0.2)
                if not ready:
                    break
                try:
                    chunk = os.read(self.master, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                self.buf += chunk
            os.close(self.master)
            self.closed = True
        return self.proc.returncode

    def hang_up(self) -> None:
        os.close(self.master)
        self.closed = True


def pair_phone(rig: RealGateRig, link: str, phone: Phone) -> dict:
    client = LinkClient(rig.link_port)
    assert client.hello().json()["pairing_open"] is True
    out = phone.pair_with_link(client, link, device_label="Test iPhone", tls_seen_sha256=client.seen_sha256)
    assert out["status"] == 200, out
    return out


def test_a_person_pairs_on_a_real_terminal(rig: RealGateRig, tmp_path: Path) -> None:
    child = Child(rig, tmp_path)
    try:
        link = child.read_until(LINK).group(0)
        child.read_until(r"This code works for \d:\d\d more")
        # The window shrinks: the QR gives way to the exact size needed, and comes back.
        drawn = child.text().count(pair_qr.UPPER_HALF)
        set_size(child.master, 30, 12)
        child.read_until(r"too small for ?the pairing QR: it needs at ?least 41 columns and \d+ rows")  # wrapped
        set_size(child.master, 160, 60)
        deadline = time.monotonic() + 10
        while child.text().count(pair_qr.UPPER_HALF) < 2 * drawn and time.monotonic() < deadline:
            try:
                child.read_until(r"(?!)", timeout=0.3)
            except AssertionError:
                pass
        assert child.text().count(pair_qr.UPPER_HALF) >= 2 * drawn
        # The token is in no argument of the running command, and its environment cannot be read
        # (the command made itself undumpable) or does not hold it.
        token = rig.token()
        cmdline = Path(f"/proc/{child.proc.pid}/cmdline").read_bytes()
        assert token.encode() not in cmdline
        try:
            environ = Path(f"/proc/{child.proc.pid}/environ").read_bytes()
        except PermissionError:
            environ = b""
        assert token.encode() not in environ
        assert all(token not in v for v in child.env.values())
        out = pair_phone(rig, link, Phone("approver-pty-phone"))
        child.read_until(re.escape(phone_cli.CODE_PROMPT))
        child.type(out["match_code"][:3] + " " + out["match_code"][3:] + "\r")
        rc = child.finish()
    finally:
        if child.proc.poll() is None:
            child.proc.kill()
    raw = child.text()
    assert rc == 0, raw[-2000:]
    assert raw.count(pair_qr.ALT_SCREEN_ON) == raw.count(pair_qr.ALT_SCREEN_OFF) >= 1
    assert "\x1b[38;2;0;0;0;48;2;255;255;255m" in raw  # explicit black on white, 24-bit
    assert phone_cli.ERASE_PREVIOUS_LINE in raw
    assert "Enrolled. This phone can approve on" in raw
    assert "Next: robot-gate go-live" in raw
    assert token not in raw
    (dev,) = [d for d in rig.devices() if d.get("pairing_id") == out["pairing_id"]]
    assert dev["provisional"] is False and not dev["revoked"]
    assert not (rig.phone_dir / pl.PAIR_WINDOW_NAME).exists()


def test_a_closed_terminal_revokes_and_closes(rig: RealGateRig, tmp_path: Path) -> None:
    """B3 red team H2: the terminal closes (SIGHUP) after a phone used the code."""
    child = Child(rig, tmp_path)
    try:
        link = child.read_until(LINK).group(0)
        out = pair_phone(rig, link, Phone("approver-pty-phone"))
        child.read_until(re.escape(phone_cli.CODE_PROMPT))
        child.hang_up()
        child.finish()
    finally:
        if child.proc.poll() is None:
            child.proc.kill()
    (dev,) = [d for d in rig.devices() if d.get("pairing_id") == out["pairing_id"]]
    # The cancel call ends the gate's session and revokes its provisional device.
    assert dev["revoked"] is True and dev["revoke_reason"] == "pairing_cancelled"
    assert not (rig.phone_dir / pl.PAIR_WINDOW_NAME).exists()
    assert rig.approver_count() == 2


def test_sigterm_while_the_qr_is_up(rig: RealGateRig, tmp_path: Path) -> None:
    """A phone gets in, and SIGTERM arrives before the command looks again (B3 red team H1, H2)."""
    child = Child(rig, tmp_path)
    try:
        link = child.read_until(LINK).group(0)
        child.proc.send_signal(signal.SIGSTOP)  # the command cannot look while the phone pairs
        out = pair_phone(rig, link, Phone("approver-pty-phone"))
        child.proc.send_signal(signal.SIGTERM)
        child.proc.send_signal(signal.SIGCONT)
        rc = child.finish()
    finally:
        if child.proc.poll() is None:
            child.proc.kill()
    raw = child.text()
    assert rc == 1
    assert "Stopped by SIGTERM. Nothing was enrolled." in raw
    assert raw.rfind(pair_qr.ALT_SCREEN_OFF) > raw.rfind(pair_qr.UPPER_HALF)
    (dev,) = [d for d in rig.devices() if d.get("pairing_id") == out["pairing_id"]]
    assert dev["revoked"] is True
    assert f"({dev['device_id']}) can no longer reach the robot." in raw
    assert not (rig.phone_dir / pl.PAIR_WINDOW_NAME).exists()


def test_ctrl_c_on_the_terminal_at_the_code_prompt(rig: RealGateRig, tmp_path: Path) -> None:
    child = Child(rig, tmp_path)
    try:
        link = child.read_until(LINK).group(0)
        out = pair_phone(rig, link, Phone("approver-pty-phone"))
        child.read_until(re.escape(phone_cli.CODE_PROMPT))
        child.type("\x03")
        rc = child.finish()
    finally:
        if child.proc.poll() is None:
            child.proc.kill()
    raw = child.text()
    assert rc == 1
    assert "Stopped (Ctrl-C). Nothing was enrolled." in raw
    (dev,) = [d for d in rig.devices() if d.get("pairing_id") == out["pairing_id"]]
    assert dev["revoked"] is True
    assert rig.approver_count() == 2


def test_no_terminal_no_run(rig: RealGateRig, tmp_path: Path) -> None:
    """The same command with its input from a pipe refuses before it talks to the gate."""
    env = {"PATH": str(tmp_path), "HOME": str(tmp_path), "XDG_RUNTIME_DIR": os.environ["XDG_RUNTIME_DIR"],
           "TMPDIR": str(tmp_path), "LANG": "C.UTF-8"}
    p = subprocess.run([sys.executable, "-m", "robot_gate.cli", "phone", "pair", "--gate-port", str(rig.gate_port)],
                       input=b"", capture_output=True, env=env, timeout=60)
    assert p.returncode == 2
    assert b"needs a terminal" in p.stdout
    assert rig.devices() == []


# --- RS3-04: every way to stop cleans up ---------------------------------------------------------------


def _state(pid: int) -> str:
    text = Path(f"/proc/{pid}/stat").read_text()
    return text.rsplit(")", 1)[1].split()[0]


def test_rs3_04_ctrl_backslash_while_the_qr_is_up_cleans_up(rig: RealGateRig, tmp_path: Path) -> None:
    """The reviewer's case: Ctrl-\\ killed the command with the QR on screen, the window open and
    the device that used the code still trusted."""
    child = Child(rig, tmp_path)
    try:
        link = child.read_until(LINK).group(0)
        child.proc.send_signal(signal.SIGSTOP)  # the command cannot look while the phone pairs
        out = pair_phone(rig, link, Phone("approver-pty-phone"))
        child.type("\x1c")  # Ctrl-\ on the terminal: SIGQUIT to the foreground group
        child.proc.send_signal(signal.SIGCONT)
        rc = child.finish()
    finally:
        if child.proc.poll() is None:
            child.proc.kill()
    raw = child.text()
    assert rc == 1, raw[-2000:]
    assert "Stopped by Ctrl-\\ (SIGQUIT). Nothing was enrolled." in raw
    assert raw.count(pair_qr.ALT_SCREEN_ON) == raw.count(pair_qr.ALT_SCREEN_OFF)
    assert raw.rfind(pair_qr.ALT_SCREEN_OFF) > raw.rfind(pair_qr.UPPER_HALF)
    (dev,) = [d for d in rig.devices() if d.get("pairing_id") == out["pairing_id"]]
    assert dev["revoked"] is True
    assert not (rig.phone_dir / pl.PAIR_WINDOW_NAME).exists()


def test_rs3_04_ctrl_z_is_ignored_while_the_qr_or_a_prompt_is_up(rig: RealGateRig, tmp_path: Path) -> None:
    """The reviewer's case: Ctrl-Z in an interactive shell left the job stopped with the QR drawn
    and the window open. Here the command runs as a shell's job and is never stopped."""
    marker = tmp_path / "stop-marker"
    child = Child(rig, tmp_path, launcher=_CHILD_JOB, extra_env={"PAIR_TEST_STOP_MARKER": str(marker)})
    try:
        link = child.read_until(LINK).group(0)
        job = int(Path(str(marker) + ".pid").read_text())
        child.type("\x1a")  # Ctrl-Z with the QR up
        time.sleep(0.5)
        assert not marker.exists() and _state(job) != "T"
        assert pl.read_pairing_window(rig.phone_dir) is not None
        out = pair_phone(rig, link, Phone("approver-pty-phone"))
        child.read_until(re.escape(phone_cli.CODE_PROMPT))
        child.type("\x1a")  # and at the code prompt
        time.sleep(0.5)
        assert not marker.exists() and _state(job) != "T"
        child.type(out["match_code"] + "\r")
        rc = child.finish()
    finally:
        if child.proc.poll() is None:
            child.proc.kill()
    raw = child.text()
    assert rc == 0, raw[-2000:]
    assert not marker.exists()
    assert "Enrolled. This phone can approve on" in raw
