"""`robot-gate phone ...`: turn the phone link on and off, show it, list and remove phones.

The handlers in ``cli.py`` are thin; the logic is here. Every systemctl and loginctl call goes
through :func:`run_service_tool`, which tests replace, and which refuses any command that would
start, stop, restart, enable or disable a unit other than the phone link's own (and, for
``install-systemd --user-unit --now`` only, enabling and starting the gate's own new unit). So
the phone commands never start, stop or restart the gate.

The gate is always ``http://127.0.0.1:<port>`` (``--gate-port``, default 8785). No setting or
environment variable can send a bearer or the clear token to another host, and the clear token
is sent only after this user is seen holding that port.

Helpers the pairing commands call (``phone pair``, ``go-live``, ``estop add``):

* :func:`person_only`: one check for steps a person must do at the robot;
* :func:`close_loose_secrets`: refuse, or offer to close, a secret folder or file of the cell
  that group or others can reach;
* :func:`version_problem`: the running gate must be this command's version;
* :func:`running_link` and :func:`qr_address`: the address and the certificate pin of the
  phone link that is running now (the pin is hashed from the certificate it presents);
* ``phone_link.write_pairing_window``: the window the link opens for one pairing.

Exit codes: 0 ok, 1 not ready or a check failed, 2 setup or usage problem.

Software only (0 PL/SIL). A software HOLD is not an emergency stop: the hardwired ISO 13850
E-stop stays within reach.
"""

from __future__ import annotations

import contextlib
import getpass
import hashlib
import ipaddress
import json
import os
import re
import select
import shlex
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, TextIO

from . import __version__
from . import pair_qr, pairing
from . import phone_link as pl
from .device_auth import DEVICE_BEARERS_REL

UNIT_NAME = "robot-gate-phone.service"
#: The gate's own user unit, written by `robot-gate install-systemd --user-unit`.
GATE_UNIT_NAME = "robot-gate.service"
DEFAULT_GATE_PORT = pl.DEFAULT_UPSTREAM_PORT
HOLD_LINE = "Software HOLD (0 PL/SIL). Use the red E-stop for emergencies."
ARMED_SENTENCE = "The robot is armed. Disarm it or press HOLD first."
SEPARATE_USER_LINE = ("   A gate run as its own user (docs/GATE_HOST_HARDENING.md) takes phone pair, phone on, "
                      "go-live, estop add and hold release only from that user.")
#: The command systemd/gate-own-account.sh installs: robot-gate as the gate's own account.
GATE_ACCOUNT_COMMAND = Path("/usr/local/bin/robot-gate-cell")


def separate_user_line() -> str:
    """What to do when the gate runs as another user: the command for it, when it is installed."""
    if GATE_ACCOUNT_COMMAND.is_file():
        return f"   This gate has its own account. Use {GATE_ACCOUNT_COMMAND.name} in place of robot-gate."
    return SEPARATE_USER_LINE


#: GET /v1/ready's ``next: manifest_invalid`` (``blocked_by: "manifest_signature"``), in the
#: words of FIXLIST-gate-2. ``{dir}`` is the cell folder.
MANIFEST_INVALID_SENTENCE = ("ROBOT.md does not verify. Someone changed it after it was signed. Check it, then sign "
                             "it yourself: robot-gate sign --dir {dir}")

#: A plain sentence for each refusal code a 0.9.0 gate adds (FIXLIST-gate-2, shared names).
#: ``{dir}`` is the cell folder.
CODE_SENTENCES = {
    "MANIFEST_SIGNATURE_INVALID": MANIFEST_INVALID_SENTENCE,
    "SNAPSHOT_INCOMPLETE": ("Not every servo answered, or one reports a fault, so the gate did not record the rest "
                            "pose. Check that the arm's power is on (the servo supply, not only USB) and that every "
                            "servo is connected."),
    "CHECK_LOCK_UNAVAILABLE": ("The gate could not use its check lock file ({dir}/.robot-gate/check.lock), so no "
                               "live check was run. Check that this user owns that file and can write it."),
    "APPROVALS_UNAVAILABLE": ("The gate cannot read the approvers in ROBOT.md now, so nothing that needs an "
                              "approval can go on. Run robot-gate go-live to see why."),
    "GATE_ALREADY_SERVING": ("Another gate already serves this cell. Only one gate may serve a cell: stop the "
                             "second one."),
}


def code_sentence(code: Any, cell: Path | str | None) -> str | None:
    """The plain sentence for a refusal code from the gate, or None when this command has none."""
    text = CODE_SENTENCES.get(str(code or ""))
    if text is None:
        return None
    return text.format(dir=shlex.quote(str(cell)) if cell is not None else "<cell folder>")


def manifest_invalid(ready: dict[str, Any] | None) -> bool:
    """True when GET /v1/ready says ROBOT.md does not verify."""
    return isinstance(ready, dict) and (ready.get("next") == "manifest_invalid"
                                        or ready.get("blocked_by") == "manifest_signature")


OFF_UNKNOWN_SENTENCE = ("The gate did not say whether the robot is armed or in full auto, so the phone link stays on. "
                        "Phones keep their HOLD button.")

#: Environment markers set by AI agent sessions (Claude Code, Gemini CLI, Antigravity). Not a
#: security boundary: it keeps person-only commands out of agent sessions by accident.
AGENT_MARKERS = ("CLAUDECODE", "AI_AGENT", "GEMINI_CLI", "_AGY_CMD", "ANTIGRAVITY_CONVERSATION_ID")
AGENT_MARKER_PREFIXES = ("CLAUDE_CODE_",)

#: systemctl verbs that change nothing.
_READ_ONLY_VERBS = frozenset({"is-active", "is-enabled", "is-system-running", "show", "status", "cat"})
#: systemctl verbs that change a unit: allowed only on the phone link's own unit.
_UNIT_VERBS = frozenset({"enable", "disable", "start", "stop", "restart", "reset-failed"})
#: The only verbs ever used on the gate's own unit, and only by install-systemd --user-unit --now.
_GATE_START_VERBS = frozenset({"enable", "start"})


# --- The one place that runs systemctl and loginctl ---------------------------------------


@dataclass
class ToolResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""


def check_service_argv(argv: list[str], *, allow_gate_start: bool = False) -> None:
    """Raise ValueError unless ``argv`` is a systemctl or loginctl call these commands may make.

    ``allow_gate_start`` (install-systemd --user-unit --now only) also allows ``enable`` and
    ``start`` of the gate's own user unit. Nothing ever stops, restarts or disables the gate.
    """
    if not argv:
        raise ValueError("empty command")
    tool = argv[0]
    if tool == "loginctl":
        if len(argv) < 2 or argv[1] != "show-user":
            raise ValueError("loginctl: only show-user is used")
        return
    if tool != "systemctl":
        raise ValueError(f"{tool}: not a service tool")
    if len(argv) < 3 or argv[1] != "--user":
        raise ValueError("systemctl: only the user manager (--user) is used")
    verb = argv[2]
    options = [a for a in argv[3:] if a.startswith("-")]
    units = [a for a in argv[3:] if not a.startswith("-")]
    if verb == "daemon-reload":
        if units:
            raise ValueError("systemctl daemon-reload takes no unit")
        return
    if verb in _READ_ONLY_VERBS:
        return
    if verb in _UNIT_VERBS:
        if not units:
            raise ValueError(f"systemctl {verb}: a unit is needed")
        for unit in units:
            if unit == UNIT_NAME:
                continue
            if allow_gate_start and unit == GATE_UNIT_NAME and verb in _GATE_START_VERBS and not options:
                continue
            raise ValueError(f"systemctl {verb}: only {UNIT_NAME} may be changed")
        return
    raise ValueError(f"systemctl {verb}: not used by robot-gate")


def run_service_tool(argv: list[str], *, timeout: float = 30.0, allow_gate_start: bool = False) -> ToolResult:
    """Run systemctl or loginctl. Tests replace this function; no test may call the real one."""
    check_service_argv(argv, allow_gate_start=allow_gate_start)
    exe = shutil.which(argv[0])
    if exe is None:
        return ToolResult(127, "", f"{argv[0]} not found")
    try:
        p = subprocess.run([exe, *argv[1:]], capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return ToolResult(126, "", f"{argv[0]}: {type(exc).__name__}")
    return ToolResult(p.returncode, p.stdout, p.stderr)


def _svc(*args: str, **kw: Any) -> ToolResult:
    # Looked up at call time, so a test that replaces run_service_tool replaces every call.
    return globals()["run_service_tool"](list(args), **kw)


def user_manager_running() -> bool:
    r = _svc("systemctl", "--user", "is-system-running")
    return r.stdout.strip() in ("running", "degraded", "starting", "initializing", "maintenance")


def unit_active(unit: str = UNIT_NAME) -> bool:
    return unit_state(unit) == "active"


def unit_state(unit: str = UNIT_NAME) -> str:
    """What ``systemctl --user is-active`` says about ``unit`` ("active", "inactive",
    "activating", "failed" and so on), or "" when it says nothing."""
    return (_svc("systemctl", "--user", "is-active", unit).stdout or "").strip()


def linger_enabled(user: str) -> bool | None:
    r = _svc("loginctl", "show-user", user, "--property=Linger", "--value")
    v = r.stdout.strip().lower()
    return True if v == "yes" else False if v == "no" else None


def linger_lines(what: str, user: str, linger: bool | None) -> list[str]:
    if linger is not False:
        return []
    return [f"  Linger is off: {what} stops when you log out and does not start at boot.",
            f"  To keep it running, type: loginctl enable-linger {user}"]


# --- Talking to the gate (GET only) ---------------------------------------------------------


def resolve_gate_port(arg: Any) -> tuple[str, int]:
    """(``http://127.0.0.1:PORT``, PORT) from ``--gate-port`` (default 8785). The host is fixed;
    GRAFT_CELL_URL is not read. Raises pl.LinkSetupError for a bad port."""
    port = pl.check_port(DEFAULT_GATE_PORT if arg is None else arg, what="--gate-port")
    return pl.gate_url(port), port


#: Every GET the phone commands send goes straight to 127.0.0.1: no proxy from the environment
#: (http_proxy and the like) is ever used.
_DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def fetch_json(url: str, *, timeout: float = 2.5) -> tuple[dict[str, Any] | None, str | None]:
    """GET ``url`` (never through a proxy) and parse a JSON object; (data, None) or (None, why)."""
    req = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
    try:
        with _DIRECT.open(req, timeout=timeout) as resp:
            data = json.loads(resp.read(pl.MAX_RESPONSE).decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        return None, f"HTTP {exc.code}"
    except (urllib.error.URLError, OSError, TimeoutError, ValueError) as exc:
        return None, f"no answer ({type(exc).__name__})"
    if not isinstance(data, dict):
        return None, "not a JSON object"
    return data, None


@dataclass
class GateProbe:
    """What the commands know about the gate on 127.0.0.1:port before they act."""

    port: int
    url: str
    listener: str  # "ok" (this user holds the port), "none", "other" or "unknown"
    health: dict[str, Any] | None
    error: str | None

    @property
    def trusted_health(self) -> dict[str, Any] | None:
        """/v1/health, only when this user is seen holding the gate port (else None)."""
        return self.health if self.listener == "ok" else None


def probe_gate(port: int, *, uid: int | None = None) -> GateProbe:
    """GET /v1/health on 127.0.0.1:``port`` and check who holds the port. Raises
    pl.LinkSetupError, in a plain sentence, when the gate is served with TLS."""
    url = pl.gate_url(port)
    listener = pl.gate_listener_state(port, os.getuid() if uid is None else int(uid))
    health, err = fetch_json(f"{url}/v1/health")
    if health is None and listener != "none" and pl.gate_serves_tls(port):
        raise pl.LinkSetupError(pl.tls_gate_sentence(port))
    if listener == "other":
        err = f"127.0.0.1:{port} is held by another user, not this one"
    return GateProbe(port, url, listener, health, err)


def resolve_cell_dir(arg_dir: str | None, health: dict[str, Any] | None) -> Path:
    """``--dir`` if given; else the running gate's workspace (GET /v1/health, passed in only after
    the listener check); else ``.``."""
    if arg_dir:
        return Path(arg_dir).expanduser().resolve()
    ws = (health or {}).get("workspace")
    if isinstance(ws, str) and ws.strip():
        return Path(ws).expanduser().resolve()
    return Path(".").resolve()


def _same_dir(a: str | Path, b: str | Path) -> bool:
    try:
        return Path(a).expanduser().resolve() == Path(b).expanduser().resolve()
    except OSError:
        return False


def state_dir_for(cell: Path, arg: str | None) -> Path:
    """``--state-dir`` or ``<cell>/.robot-gate/phone``."""
    return Path(arg).expanduser().resolve() if arg else pl.phone_dir(cell)


def bearers_file_for(cell: Path, arg: str | None) -> Path:
    """``--bearers-file`` or ``<cell>/.robot-gate/device_bearers.json``."""
    return Path(arg).expanduser().resolve() if arg else Path(cell) / DEVICE_BEARERS_REL


def gate_listener_state_ok(port: int) -> bool:
    """True when this user is what listens on 127.0.0.1:``port``."""
    return pl.gate_listener_state(port, os.getuid()) == "ok"


def listener_problem(state: str, port: int) -> str | None:
    """Why the link cannot forward to 127.0.0.1:``port``, from the listener check; None when it can."""
    if state == "ok":
        return None
    if state == "other":
        return f"127.0.0.1:{port} is held by another user, so the link forwards nothing to it"
    if state == "none":
        return f"no gate listens on 127.0.0.1:{port}"
    return (f"this computer does not show who listens on 127.0.0.1:{port} (/proc/net/tcp), so the link "
            "cannot check that it is the gate")


def gate_motion(gate_url: str) -> tuple[bool | None, bool | None]:
    """(armed, full_auto) as the running gate reports them; None where it does not say.

    Reads GET /v1/ready when the gate has it, else GET /v1/health (mode) and
    GET /v1/autonomy/full-auto. A field missing or of the wrong type is None, never a guess.
    GET only."""
    ready, _err = fetch_json(f"{gate_url}/v1/ready")
    armed: bool | None = None
    if ready is not None and isinstance(ready.get("mode"), str):
        armed = ready.get("mode") == "armed"
        if isinstance(ready.get("full_auto"), bool):
            return armed, ready["full_auto"]
    else:
        health, _err = fetch_json(f"{gate_url}/v1/health")
        if health is not None and isinstance(health.get("mode"), str):
            armed = health.get("mode") == "armed"
    fa_doc, _err = fetch_json(f"{gate_url}/v1/autonomy/full-auto")
    full_auto = fa_doc.get("full_auto_on") if fa_doc is not None and isinstance(fa_doc.get("full_auto_on"), bool) else None
    return armed, full_auto


def version_problem(health: dict[str, Any] | None) -> str | None:
    """The sentence ``phone pair`` and ``go-live`` refuse with when the running gate is another
    version than this command (SPEC-PAIRING 2.3), else None."""
    raw = (health or {}).get("version")
    shown = _clean(raw, 32) if isinstance(raw, str) else ""
    if not shown:
        return f"The running gate did not say its version and this command is {__version__}. Restart the gate."
    if shown != __version__:
        return f"The running gate is {shown} and this command is {__version__}. Restart the gate."
    return None


# --- Finding processes and units ------------------------------------------------------------


def _proc_listeners(port: int) -> list[dict[str, Any]]:
    """Listening TCP sockets on ``port`` (any address): local address, uid and socket inode."""
    out: list[dict[str, Any]] = []
    for name, width in (("tcp", 8), ("tcp6", 32)):
        try:
            text = Path("/proc/net", name).read_text(encoding="ascii")
        except OSError:
            continue
        for line in text.splitlines()[1:]:
            f = line.split()
            if len(f) <= 9 or f[3] != "0A":
                continue
            addr_hex, _, port_hex = f[1].rpartition(":")
            try:
                if int(port_hex, 16) != port:
                    continue
                uid = int(f[7])
            except ValueError:
                continue
            out.append({"address": _proc_addr(addr_hex, width), "uid": uid, "inode": f[9]})
    return out


def _proc_addr(hexaddr: str, width: int) -> str:
    try:
        raw = bytes.fromhex(hexaddr)
        if width == 8:
            return socket.inet_ntop(socket.AF_INET, raw[::-1] if sys.byteorder == "little" else raw)
        words = [raw[i:i + 4] for i in range(0, 16, 4)]
        fixed = b"".join(w[::-1] if sys.byteorder == "little" else w for w in words)
        return socket.inet_ntop(socket.AF_INET6, fixed)
    except (ValueError, OSError):
        return "?"


def _pids_for_inodes(inodes: set[str], *, proc: Path = Path("/proc")) -> dict[str, int]:
    """socket inode -> pid, for this user's processes (others' fd lists cannot be read)."""
    targets = {f"socket:[{i}]": i for i in inodes}
    found: dict[str, int] = {}
    uid = os.getuid()
    try:
        pids = [d for d in proc.iterdir() if d.name.isdigit()]
    except OSError:
        return found
    for pid_dir in pids:
        try:
            if pid_dir.stat().st_uid != uid:
                continue
            fds = list((pid_dir / "fd").iterdir())
        except OSError:
            continue
        for fd in fds:
            try:
                link = os.readlink(fd)
            except OSError:
                continue
            if link in targets:
                found[targets[link]] = int(pid_dir.name)
        if len(found) == len(targets):
            break
    return found


def _cmdline(pid: int) -> str:
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return ""
    return _clean(" ".join(a.decode("utf-8", "replace") for a in raw.split(b"\0") if a), 120)


def _cgroup_unit(pid: int, uid: int | None = None) -> str | None:
    try:
        return unit_from_cgroup(Path(f"/proc/{pid}/cgroup").read_text(encoding="utf-8"), uid=uid, keep_phone=True)
    except OSError:
        return None


def port_holders(port: int, *, addresses: set[str] | None = None) -> list[dict[str, Any]]:
    """Who listens on ``port``: one entry per socket with pid, command line and user unit when
    this user can see them. ``addresses`` limits it to sockets that would clash with a listener on
    one of those addresses (wildcard listeners always clash)."""
    out: list[dict[str, Any]] = []
    socks = _proc_listeners(port)
    if addresses is not None:
        wild = {"0.0.0.0", "::"}
        want = set(addresses) | {f"::ffff:{a}" for a in addresses}
        socks = [s for s in socks if s["address"] in wild or s["address"] in want
                 or bool(set(addresses) & wild)]
    pids = _pids_for_inodes({s["inode"] for s in socks})
    seen: set[tuple[Any, ...]] = set()
    for s in socks:
        pid = pids.get(s["inode"])
        key = (pid, s["uid"]) if pid is not None else (None, s["uid"], s["inode"])
        if key in seen:
            continue
        seen.add(key)
        out.append({"pid": pid, "uid": s["uid"], "address": s["address"],
                    "command": _cmdline(pid) if pid else "", "unit": _cgroup_unit(pid) if pid else None})
    return out


def describe_holder(h: dict[str, Any]) -> str:
    if h.get("pid") is None:
        return f"a process of user {h.get('uid')} (this user cannot see which)"
    text = f"process {h['pid']}"
    if h.get("command"):
        text += f" ({h['command']})"
    if h.get("unit"):
        text += f", unit {h['unit']}"
    return text


def find_gate_unit(port: int, *, proc: Path = Path("/proc")) -> str | None:
    """The systemd user unit of this user's own manager that runs the process listening on
    127.0.0.1:``port``, or None.

    Reads /proc only (the socket's inode, the owning process, its cgroup). A system unit, or
    a unit of another user's manager, cannot be ordered against this user unit: None then.
    """
    socks = [s for s in _proc_listeners(port) if s["address"] in ("127.0.0.1", "0.0.0.0", "::", "::ffff:127.0.0.1")]
    if not socks:
        return None
    pids = _pids_for_inodes({s["inode"] for s in socks}, proc=proc)
    for pid in pids.values():
        try:
            cgroup = (proc / str(pid) / "cgroup").read_text(encoding="utf-8")
        except OSError:
            return None
        return unit_from_cgroup(cgroup, uid=os.getuid())
    return None


def unit_from_cgroup(text: str, *, uid: int | None = None, keep_phone: bool = False) -> str | None:
    """``x.service`` from a /proc/<pid>/cgroup line under ``user@<uid>.service``, else None.

    With ``uid``, only a unit of that user's own manager counts."""
    for line in text.splitlines():
        path = line.split(":", 2)[-1]
        m = re.search(r"/user@(\d+)\.service/(?:[^/]+\.slice/)*([A-Za-z0-9:_.\\@-]+\.service)(?:/|$)", path)
        if not m:
            continue
        if uid is not None and int(m.group(1)) != uid:
            continue
        if m.group(2) != UNIT_NAME or keep_phone:
            return m.group(2)
    return None


# --- The unit -------------------------------------------------------------------------------


def user_unit_dir() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "systemd" / "user"


UV_CACHE_SENTENCE = (
    "robot-gate runs from uv's cache here (an uvx run), and uv may delete that folder at any time, so a "
    'service must not point at it. Install it first: uv tool install "robot-gate[robot]"'
)


def _uv_cache_dirs() -> list[Path]:
    out: list[Path] = []
    if os.environ.get("UV_CACHE_DIR"):
        out.append(Path(os.environ["UV_CACHE_DIR"]))
    xdg = os.environ.get("XDG_CACHE_HOME")
    out.append(Path(xdg) / "uv" if xdg else Path.home() / ".cache" / "uv")
    out.append(Path.home() / "Library" / "Caches" / "uv")
    return out


def in_uv_cache(path: str | Path) -> bool:
    """True when ``path`` (or what it points to) lies in uv's cache, where an ``uvx`` run lives."""
    candidates = {Path(path).absolute()}
    try:
        candidates.add(Path(path).resolve())
    except OSError:
        pass
    for cand in candidates:
        for cache in _uv_cache_dirs():
            try:
                cache_abs = cache.absolute()
            except OSError:
                continue
            if cand == cache_abs or cache_abs in cand.parents:
                return True
        parts = cand.parts
        if any(part.startswith(("archive-v", "builds-v", "environments-v")) for part in parts) and "uv" in parts:
            return True
    return False


def _running_commands() -> list[Path]:
    """The ``robot-gate`` command this process runs as: ``sys.argv[0]`` when it is that command,
    then the one next to this Python (``python -m robot_gate.cli`` in a tool or venv). Tests
    replace this function."""
    out: list[Path] = []
    argv0 = sys.argv[0] if sys.argv else ""
    if argv0 and Path(argv0).name == "robot-gate":
        out.append(Path(argv0).absolute())
    if getattr(sys, "executable", ""):
        out.append(Path(sys.executable).absolute().parent / "robot-gate")
    return out


def _command_version(path: Path) -> str | None:
    """What ``<path> --version`` says (``robot-gate X``), or None. Tests replace this function."""
    try:
        r = subprocess.run([str(path), "--version"], capture_output=True, text=True, timeout=30,
                           stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.fullmatch(r"robot-gate (\S{1,40})", (r.stdout or "").strip())
    return m.group(1) if m else None


def robot_gate_executable() -> str:
    """The absolute path of the ``robot-gate`` command for a unit's ExecStart: the command that
    is running now (RS4-11), so the service runs the same installation as the person who wrote
    it. Only when this process was not started as that command, the one on PATH, and only when
    it says the same version. Raises pl.LinkSetupError when there is none, it lives in uv's
    cache, or the one on PATH is another version."""
    for cand in globals()["_running_commands"]():
        if cand.is_file() and os.access(cand, os.X_OK):
            if in_uv_cache(cand):
                raise pl.LinkSetupError(UV_CACHE_SENTENCE)
            return str(cand)
    found = shutil.which("robot-gate")
    if not found:
        raise pl.LinkSetupError(
            "robot-gate is not on this computer's PATH, so a service could not start it. "
            'Install it with: uv tool install "robot-gate[robot]"'
        )
    path = Path(found).absolute()
    if in_uv_cache(path):
        raise pl.LinkSetupError(UV_CACHE_SENTENCE)
    seen = globals()["_command_version"](path)
    if seen != __version__:
        raise pl.LinkSetupError(
            f"the robot-gate on this computer's PATH ({path}) is {seen or 'of a version it did not say'} and this "
            f"command is {__version__}, so a service started from it would not match. Run this command as the "
            "robot-gate the service should use, by its full path")
    return str(path)


def _unit_quote(arg: str) -> str:
    if any(c in arg for c in "\n\r\0"):
        raise ValueError("a path or name in the unit has a line break")
    arg = arg.replace("%", "%%").replace("$", "$$")
    if re.fullmatch(r"[A-Za-z0-9_@%+=:,./-]+", arg):
        return arg
    return '"' + arg.replace("\\", "\\\\").replace('"', '\\"') + '"'


def serve_argv(*, exe: str, cell: Path, gate_port: int, port: int, bind: str, host: str | None, ip: str | None,
               surfaces: tuple[str, ...] | None = None, model_surfaces: tuple[str, ...] | None = None,
               state_dir: Path | None = None, bearers_file: Path | None = None, camera: bool = False) -> list[str]:
    """``robot-gate phone serve ...`` as a list; ``exe`` is the robot-gate command itself.
    ``camera`` adds ``--camera`` (the camera frame route is served to paired phones)."""
    argv = [exe, "phone", "serve", "--dir", str(cell), "--gate-port", str(int(gate_port)),
            "--port", str(int(port)), "--bind", bind]
    if state_dir is not None:
        argv += ["--state-dir", str(state_dir)]
    if bearers_file is not None:
        argv += ["--bearers-file", str(bearers_file)]
    if host:
        argv += ["--host", host]
    if ip:
        argv += ["--ip", ip]
    for name in surfaces or ():
        argv += ["--surface", name]
    for name in model_surfaces or ():
        argv += ["--model-surface", name]
    if camera:
        argv.append("--camera")
    return argv


def camera_in_gate_yaml(cell: Path) -> bool:
    """True only when the cell's gate.yaml says ``phone_link: {camera: true}`` (a YAML true, nothing
    else). No gate.yaml, one that does not parse, or one the link cannot read: False (off)."""
    return pl.camera_in_gate_yaml(cell)


def unit_camera_flag() -> bool:
    """True when the phone link unit's ExecStart carries ``--camera``."""
    try:
        argv = unit_exec_argv((user_unit_dir() / UNIT_NAME).read_text(encoding="utf-8")) or []
    except (OSError, UnicodeDecodeError):
        return False
    return "--camera" in argv[1:]


@dataclass
class CameraChange:
    """What ``phone on`` / ``phone pair`` did with gate.yaml ``phone_link.camera`` (0.10.0)."""

    action: str  # turned_on, turned_off, kept, not_changed_armed, not_changed_unknown, no_source, failed
    camera_on: bool
    changed: bool = False
    live_check_again: bool = False
    lines: list[str] = field(default_factory=list)

    def payload(self) -> dict[str, Any]:
        return {"action": self.action, "camera_on": self.camera_on, "changed": self.changed,
                "live_check_again": self.live_check_again}


CAMERA_ARMED_LINE = ("The robot is armed (or in full auto), so the camera setting in gate.yaml was not changed. "
                     "Disarm it or press HOLD, then run this again.")
CAMERA_UNKNOWN_LINE = ("The gate did not say whether the robot is armed or in full auto, so the camera setting in "
                       "gate.yaml was not changed.")
CAMERA_LIVE_CHECK_LINE = ("gate.yaml is part of the live check, so this change voids it: run the live check again "
                          "before a live move (robot-gate go-live).")


def _gate_has_camera_source(ready: dict[str, Any] | None) -> bool:
    """The running gate names at least one camera source it serves (GET /v1/ready camera.sources)."""
    cam = (ready or {}).get("camera")
    sources = cam.get("sources") if isinstance(cam, dict) else None
    return isinstance(sources, list) and any(isinstance(x, str) and x for x in sources)


def auto_camera(cell: Path, gate_url: str, camera_arg: bool | None) -> CameraChange:
    """Turn the robot's camera on for paired phones (Craig 12-12).

    Without a flag: when gate.yaml has no ``phone_link.camera`` and the gate has a camera source,
    write ``camera: true``; an explicit ``camera: false`` is kept. ``--camera`` writes true and
    ``--no-camera`` writes false. Only while the robot is not armed and not in full auto (the gate
    must say so). A minimal edit: the file's other lines and comments stay as they are."""
    from . import gate_yaml_edit as gye

    path = Path(cell) / "gate.yaml"
    try:
        current = gye.camera_value(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001 - unreadable: say so, change nothing
        return CameraChange("failed", camera_in_gate_yaml(cell), lines=[
            "  Camera:      gate.yaml could not be read, so the camera setting was not changed."])
    ready, _err = fetch_json(f"{gate_url}/v1/ready")
    if camera_arg is False:
        want: bool | None = False
    elif camera_arg is True:
        want = True
    elif current is False:
        return CameraChange("kept", False)  # an explicit false is kept, quietly (as before)
    elif current is True:
        want = True
    elif _gate_has_camera_source(ready):
        want = True
    else:
        return CameraChange("no_source", False)  # nothing to show: stays off, quietly (as before)
    if current is want:
        on = want is True
        return CameraChange("kept", on, lines=[
            "  Camera:      on (gate.yaml phone_link.camera: paired phones may view the robot's camera)"] if on else [])
    armed: bool | None
    full_auto: bool | None
    if ready is not None and isinstance(ready.get("mode"), str) and isinstance(ready.get("full_auto"), bool):
        armed, full_auto = ready.get("mode") == "armed", ready["full_auto"]
    else:
        armed, full_auto = gate_motion(gate_url)
    if armed or full_auto:
        return CameraChange("not_changed_armed", camera_in_gate_yaml(cell), lines=[f"  Camera:      {CAMERA_ARMED_LINE}"])
    if armed is None or full_auto is None:
        return CameraChange("not_changed_unknown", camera_in_gate_yaml(cell), lines=[f"  Camera:      {CAMERA_UNKNOWN_LINE}"])
    try:
        changed = gye.write_camera(path, bool(want))
    except (gye.GateYamlEditError, OSError) as exc:
        return CameraChange("failed", camera_in_gate_yaml(cell), lines=[
            f"  Camera:      gate.yaml was not changed: {_clean(str(exc), 160)}. "
            f"Set phone_link: camera: {'true' if want else 'false'} by hand."])
    cfg = _gate_config(cell)
    watched = list(getattr(cfg, "watched_paths", None) or ["gate.yaml"])
    again = changed and "gate.yaml" in watched
    if want:
        lines = ["  Camera:      on: wrote phone_link: camera: true to gate.yaml (paired phones may view the robot's "
                 "camera; robot-gate phone on --no-camera turns it off)"]
    else:
        lines = ["  Camera:      off: wrote phone_link: camera: false to gate.yaml"]
    if again:
        lines.append(f"  {CAMERA_LIVE_CHECK_LINE}")
    return CameraChange("turned_on" if want else "turned_off", bool(want), changed=changed,
                        live_check_again=again, lines=lines)


def _surfaces(args: Any) -> tuple[tuple[str, ...] | None, tuple[str, ...] | None]:
    """--surface and --model-surface, checked: lower-case names an app gives for itself. None
    when not given (the link's defaults: hearaura-cockpit and hearaura-bob)."""
    person = getattr(args, "surface", None)
    model = getattr(args, "model_surface", None)
    person = tuple(person) if person else None
    model = tuple(model) if model else None
    for name in (*(person or ()), *(model or ())):
        if not pl._SURFACE.fullmatch(name) or name == pl.LINK_PROPOSER:
            raise pl.LinkSetupError(f"not a surface name: {name!r} (lower-case letters, digits and '-')")
    return person, model


#: Sandbox options from the stopgap's user unit that let `phone serve` start and answer hello
#: under a user manager. Mount namespace options (ProtectSystem, ProtectHome, PrivateTmp) are
#: left out: in a user unit they depend on unprivileged user namespaces. AF_NETLINK stays allowed.
#: The LAN address is found with a UDP route lookup that needs no capabilities.
SANDBOX_OPTIONS = (
    "UMask=0077",
    "NoNewPrivileges=yes",
    "LockPersonality=yes",
    "RestrictRealtime=yes",
    "RestrictSUIDSGID=yes",
    "RestrictNamespaces=yes",
    "MemoryDenyWriteExecute=yes",
    "SystemCallArchitectures=native",
    "SystemCallFilter=@system-service",
    "SystemCallFilter=~@privileged @resources @mount @debug @cpu-emulation @obsolete",
    "SystemCallErrorNumber=EPERM",
    "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK",
)


def render_unit(*, exec_argv: list[str], gate_unit: str | None, gate_port: int, port: int) -> str:
    """The systemd user unit text for the phone link. ``gate_unit`` is given only when the gate
    runs as a user unit of the same manager (``find_gate_unit``)."""
    if not Path(exec_argv[0]).is_absolute():
        raise ValueError("ExecStart must start with an absolute path")
    lines = [
        f"# robot-gate phone link: HTTPS for paired phones on this network (port {port}) in front of",
        f"# the gate on 127.0.0.1:{gate_port}. Written by `robot-gate phone on`; `robot-gate phone off`",
        "# stops and disables it. It never starts, stops or restarts the gate itself.",
        f"# {HOLD_LINE}",
        "",
        "[Unit]",
        f"Description=robot-gate phone link (LAN:{port} -> 127.0.0.1:{gate_port})",
    ]
    if gate_unit:
        # Ordered after the gate and stopped or restarted with it; started with it (WantedBy).
        lines += [f"After={gate_unit}", f"PartOf={gate_unit}"]
    lines += [
        "",
        "[Service]",
        "Type=simple",
        "ExecStart=" + " ".join(_unit_quote(a) for a in exec_argv),
        "Environment=PYTHONUNBUFFERED=1",
        "Restart=on-failure",
        "RestartSec=3",
        *SANDBOX_OPTIONS,
        "",
        "[Install]",
        "WantedBy=default.target" + (f" {gate_unit}" if gate_unit else ""),
        "",
    ]
    return "\n".join(lines)


def write_unit_file(path: Path, text: str) -> bool:
    """Write ``text`` to ``path`` atomically (0644). False when it was already exactly that."""
    try:
        old = path.read_text(encoding="utf-8") if path.exists() else None
    except OSError:
        old = None
    if old == text:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    tmp.write_text(text, encoding="utf-8")
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)
    return True


# --- Person-only steps ----------------------------------------------------------------------


def make_undumpable() -> bool:
    """prctl(PR_SET_DUMPABLE, 0) on this process where the platform has it, so another process of
    the same user cannot read this one's memory through /proc or ptrace. True when it was set."""
    if not sys.platform.startswith("linux"):
        return False
    try:
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        return int(libc.prctl(4, 0, 0, 0, 0)) == 0  # PR_SET_DUMPABLE = 4
    except (OSError, AttributeError, ValueError):
        return False


def _is_tty(stream: Any) -> bool:
    try:
        return bool(stream is not None and stream.isatty())
    except (AttributeError, ValueError):
        return False


def agent_marker(env: dict[str, str] | None = None) -> str | None:
    """The first agent-session marker set in ``env``, or None."""
    env = env if env is not None else dict(os.environ)
    for k in sorted(env):
        if k in AGENT_MARKERS or any(k.startswith(p) for p in AGENT_MARKER_PREFIXES):
            return k
    return None


def person_problem(*, stdin: TextIO | None = None, stdout: TextIO | None = None,
                   env: dict[str, str] | None = None) -> str | None:
    """Why this is not a person at a terminal ("terminal" or "agent:<marker>"), or None."""
    stdin = stdin if stdin is not None else sys.stdin
    stdout = stdout if stdout is not None else sys.stdout
    if not (_is_tty(stdin) and _is_tty(stdout)):
        return "terminal"
    marker = agent_marker(env)
    if marker:
        return f"agent:{marker}"
    return None


PERSON_CHECK_LIMIT = ("This check stops mistakes, not a hostile agent running as this user: only a separate gate "
                      "user stops that (docs/GATE_HOST_HARDENING.md).")


def person_only(command: str, *, stdin: TextIO | None = None, stdout: TextIO | None = None,
                env: dict[str, str] | None = None) -> str | None:
    """The one check for steps only a person at the robot may take (``phone pair``,
    ``phone remove``, ``estop add``). Returns the refusal sentence, or None to go on.

    It first makes this process undumpable (:func:`make_undumpable`). Then standard input and
    output must be a terminal and no agent marker may be set. This stops mistakes, not a hostile
    agent: a process of the same user can fake a terminal. Only a separate gate user stops that
    (docs/GATE_HOST_HARDENING.md)."""
    globals()["make_undumpable"]()
    problem = person_problem(stdin=stdin, stdout=stdout, env=env)
    if problem is None:
        return None
    if problem == "terminal":
        return (f"{command} is a step for a person at the robot and needs a terminal (standard input and "
                f"output), so it was not run. {PERSON_CHECK_LIMIT}")
    marker = problem.split(":", 1)[1]
    return (f"{command} is a step for a person at the robot and this looks like an AI agent session "
            f"({marker} is set), so it was not run. {PERSON_CHECK_LIMIT}")


# --- Secret folders and files ---------------------------------------------------------------


@dataclass(frozen=True)
class LooseSecret:
    path: Path
    kind: str  # "folder" or "file"
    mode: int
    forbidden: int  # the mode bits that must go
    problem: str | None = None  # set when a chmod cannot fix it: a link, or another owner
    fix: str | None = None  # what to do instead of a chmod

    @property
    def target_mode(self) -> int:
        return self.mode & ~self.forbidden

    @property
    def fixable(self) -> bool:
        return self.problem is None

    def describe(self) -> str:
        """One plain sentence, without the fix, starting with a capital letter."""
        if self.problem is not None:
            return f"The secret {self.kind} {self.path} {self.problem}"
        return f"The secret {self.kind} {self.path} is open to group or others (mode {self.mode:04o})"

    def chmod_line(self) -> str:
        """The exact fix: a chmod line, or for a link or another owner what to do instead."""
        if self.fix is not None:
            return self.fix
        how = "go-w" if self.forbidden == 0o022 else ("700" if self.kind == "folder" else "600")
        return f"chmod {how} {shlex.quote(str(self.path))}"


def _gate_config(cell: Path) -> Any:
    try:
        from .gate import GateConfig

        return GateConfig.load(Path(cell) / "gate.yaml")
    except Exception:  # noqa: BLE001 - no or bad gate.yaml: the default folders are still checked
        return None


def _owner_problem(path: Path, st: os.stat_result, kind: str) -> LooseSecret | None:
    """A secret folder or file that belongs to another user (root excepted) can be changed by
    that user, whatever its mode (RS4-07)."""
    if st.st_uid in (os.getuid(), 0):
        return None
    where = shlex.quote(str(path))
    fix = (f"as an administrator, make this user its owner (sudo chown {_user_name()} {where}), or remove it "
           "if this user did not make it")
    return LooseSecret(path, kind, stat.S_IMODE(st.st_mode), 0, problem=f"belongs to another user (uid {st.st_uid})",
                       fix=fix)


def _user_name() -> str:
    try:
        import pwd

        return pwd.getpwuid(os.getuid()).pw_name
    except (ImportError, KeyError, OSError):
        return str(os.getuid())


def loose_secrets(cell: Path, *, state_dir: Path | None = None) -> list[LooseSecret]:
    """Every secret folder and file of the cell that another user can reach or change: open to
    group or others (``secret_modes.loose_secret_paths``), a secret folder or file that is a
    symbolic link (its own mode then protects nothing), or one that belongs to another user.
    The phone link's own folder and key are checked the same way. Only ``lstat`` is used: no
    secret is read."""
    from .device_auth import gate_secret_paths
    from .secret_modes import linked_secret_folders, loose_secret_paths, secret_folders

    cell = Path(cell)
    cfg = _gate_config(cell)
    out: list[LooseSecret] = []
    seen: set[Path] = set()
    for lf in linked_secret_folders(cell, cfg):
        seen.add(lf.path)
        where = shlex.quote(str(lf.path))
        if lf.loop:
            out.append(LooseSecret(lf.path, "folder", 0, 0, problem="is a symbolic link that points back to itself",
                                   fix=f"remove the link {where} and make a real folder (mode 700)"))
        else:
            out.append(LooseSecret(lf.path, "folder", 0, 0,
                                   problem=f"is a symbolic link to {_clean(lf.target, 200)}, so its mode protects "
                                           "nothing",
                                   fix=f"replace the link {where} with a real folder (mode 700) that holds the "
                                       "same files"))
    for lp in loose_secret_paths(cell, cfg):
        if lp.kind == "file":
            forbidden = 0o077
        else:
            forbidden = 0o077 if lp.fix.startswith("chmod 700") else 0o022
        if lp.path not in seen:
            seen.add(lp.path)
            out.append(LooseSecret(lp.path, lp.kind, lp.mode, forbidden))
    sdir = state_dir if state_dir is not None else pl.phone_dir(cell)
    folders = [p for p, _f in secret_folders(cell, cfg)] + [sdir]
    files: list[Path] = []
    try:
        files = [Path(p) for p in gate_secret_paths(cell, cfg) if p is not None]
    except Exception:  # noqa: BLE001 - a report, never a crash: the folders are still checked
        files = []
    files.append(sdir / pl.KEY_NAME)
    for path, kind in [*((f, "folder") for f in folders), *((f, "file") for f in files)]:
        if path in seen:
            continue
        try:
            st = path.lstat()
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode):
            seen.add(path)
            out.append(LooseSecret(path, kind, 0, 0, problem="is a symbolic link, so its own mode protects nothing",
                                   fix=f"replace the link {shlex.quote(str(path))} with the real {kind}"))
            continue
        if kind == "folder" and not stat.S_ISDIR(st.st_mode):
            continue
        if kind == "file" and not stat.S_ISREG(st.st_mode):
            continue
        other = _owner_problem(path, st, kind)
        if other is not None:
            seen.add(path)
            out.append(other)
            continue
        if path in (sdir, sdir / pl.KEY_NAME):
            mode = stat.S_IMODE(st.st_mode)
            if mode & 0o077:
                seen.add(path)
                out.append(LooseSecret(path, kind, mode, 0o077))
    return out


def _close_one(item: LooseSecret) -> int:
    """Take the forbidden bits away from ``item`` without following a link, and only on a
    folder or file of this user. Returns the mode it has afterwards, read back. Raises OSError."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_DIRECTORY", 0) if item.kind == "folder" else os.O_NONBLOCK
    fd = os.open(str(item.path), flags)
    try:
        st = os.fstat(fd)
        if st.st_uid != os.getuid():
            raise PermissionError("not this user's")
        if (item.kind == "folder") != stat.S_ISDIR(st.st_mode):
            raise IsADirectoryError("changed while checked")
        os.fchmod(fd, stat.S_IMODE(st.st_mode) & ~item.forbidden)
        # The mode the file has now, read back: some file systems accept a chmod and keep the
        # old mode.
        return stat.S_IMODE(os.fstat(fd).st_mode)
    finally:
        os.close(fd)


def close_loose_secrets(cell: Path, command: str, out: TextIO, *, state_dir: Path | None = None,
                        stdin: TextIO | None = None, stdout: TextIO | None = None,
                        ask: Callable[[str], str] | None = None) -> bool:
    """Refuse while a secret folder or file of the cell is open to group or others, is a
    symbolic link, or belongs to another user.

    For one that is only open, with a terminal it offers to close it ("Close it now? [Y/n]");
    closing only ever takes bits away (the group and other bits, or group and other write on
    ``.robot-gate``), never follows a link and never touches another user's folder or file.
    Without a terminal, or when the person says no, it prints the exact chmod line. A link or
    another owner is never changed here: it says what to do. True only when a second look at
    the folders and files, after closing, finds nothing left."""
    loose = loose_secrets(cell, state_dir=state_dir)
    if not loose:
        return True
    tty = _is_tty(stdin if stdin is not None else sys.stdin) and _is_tty(stdout if stdout is not None else out)
    ask = ask or input
    left: list[LooseSecret] = []
    for item in loose:
        if not item.fixable:
            out.write(f"{command}: {item.describe()[0].lower()}{item.describe()[1:]}.\n")
            out.flush()
            left.append(item)
            continue
        out.write(f"{command}: the secret {item.kind} {item.path} is open to group or others "
                  f"(mode {item.mode:04o}).\n")
        out.flush()
        if tty:
            try:
                answer = (ask("Close it now? [Y/n] ") or "").strip().lower()
            except (EOFError, KeyboardInterrupt):
                answer = "stopped"  # the input ended or Ctrl-C: nothing more is changed
            if answer == "stopped":
                out.write("\nStopped at the prompt. Nothing more was changed.\n")
                left.extend(loose[loose.index(item):])
                break
            if answer in ("", "y", "yes"):
                try:
                    mode = _close_one(item)
                except OSError as exc:
                    out.write(f"Could not change it ({type(exc).__name__}).\n")
                    left.append(item)
                    continue
                if mode & item.forbidden:
                    out.write(f"Could not close it: {item.path} is still mode {mode:04o} after the change (its file "
                              "system may not keep modes).\n")
                    left.append(item)
                    continue
                out.write(f"Closed: {item.path} is now mode {mode:04o}.\n")
                continue
        left.append(item)
    if not left:
        # "Closed" only when a second look at every secret folder and file says so.
        left = loose_secrets(cell, state_dir=state_dir)
        for item in left:
            out.write(f"{command}: {item.describe()[0].lower()}{item.describe()[1:]}.\n")
    if left:
        word = "Close" if all(i.fixable for i in left) else "Fix"
        out.write(f"{word} " + ("it" if len(left) == 1 else "them") + " first, then run this again:\n")
        for item in left:
            out.write(f"  {item.chmod_line()}\n")
        out.flush()
        return False
    return True


# --- Clear token use ------------------------------------------------------------------------

#: What a clear token may look like: printable ASCII without spaces, as a header carries it.
_TOKEN_TEXT = re.compile(r"[\x21-\x7e]{1,512}")
_TOKEN_FILE_MAX = 1024


class ClearToken:
    """The gate's clear token for one command run, kept in memory only.

    It is read by this process only (from the file the gate writes, or typed once with
    --ask-token, without echo), sent only in the header of a loopback console call, and never
    printed, logged, saved, put in argv or in the environment. Its repr never shows it, so a
    traceback cannot either. Copies the HTTP client made may stay in freed memory until the
    process ends; the process is undumpable and writes no core file."""

    __slots__ = ("_value", "source")

    def __init__(self, value: str, source: str) -> None:
        self._value = value
        self.source = source  # "file" or "typed"

    def __repr__(self) -> str:
        return "<clear token, not shown>"

    __str__ = __repr__

    def get(self) -> str:
        return self._value

    def replace(self, value: str, source: str) -> None:
        self._value = value
        self.source = source

    def clear(self) -> None:
        self._value = ""


TOKEN_RESTART_LINES = [
    "   The gate writes its clear token file only when it starts, so a file from an earlier run does not work.",
    "   Restarting the gate fixes it: systemctl --user restart robot-gate (then run this again).",
    "   If you have the token another way, run this again with --ask-token to type it.",
]


def token_restart_lines(port: int) -> list[str]:
    """``TOKEN_RESTART_LINES`` with the name of the service the gate on ``port`` really runs as."""
    unit = find_gate_unit(port)
    if unit is None or unit == "robot-gate.service":
        return TOKEN_RESTART_LINES
    return [ln.replace("restart robot-gate ", f"restart {unit} ") for ln in TOKEN_RESTART_LINES]


def _start_gate(args: Any, gate: GateProbe) -> str:
    """How to start the gate that did not answer, with this computer's own names."""
    from .gate_state import start_step

    return f"start the gate ({start_step(getattr(args, 'dir', None), port=gate.port)})"


def _stop_facts(cell: Path) -> dict[str, Any]:
    from .gate_state import stop_facts

    return stop_facts(cell)


def _hold_line(cell: Path) -> str:
    from .gate_state import hold_line

    return hold_line(_stop_facts(cell))


def _token_paths() -> list[Path]:
    """The places the gate writes its clear token (``device_auth.clear_token_paths()``). Tests
    replace this function."""
    from .device_auth import clear_token_paths

    return clear_token_paths()


def clear_token_candidates(paths: list[Path] | None = None) -> tuple[list[tuple[str, str]], list[str]]:
    """Every usable clear token file, newest first, as (token, path), and one plain sentence for
    each file that was there but not used.

    A file counts only when it is a regular file (a link is never followed), owned by this user,
    closed to group and others, at most 1024 bytes, and holds one token."""
    candidates = list(paths) if paths is not None else globals()["_token_paths"]()
    found: list[tuple[int, str, str]] = []
    skipped: list[str] = []
    uid = os.getuid()
    for path in candidates:
        where = _clean(str(path), 200)
        try:
            if stat.S_ISLNK(os.lstat(str(path)).st_mode):
                skipped.append(f"the clear token file {where} is a link, so it was not used")
                continue
        except OSError:
            continue
        try:
            fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
        except OSError:
            skipped.append(f"the clear token file {where} could not be opened, so it was not used")
            continue
        try:
            st = os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != uid or (st.st_mode & 0o077)
                    or st.st_size > _TOKEN_FILE_MAX):
                skipped.append(f"the clear token file {where} is not a private file of this user holding one "
                               "token, so it was not used")
                continue
            raw = os.read(fd, _TOKEN_FILE_MAX + 1)
        except OSError:
            continue
        finally:
            os.close(fd)
        try:
            text = raw.decode("ascii").strip()
        except UnicodeDecodeError:
            text = ""
        if not _TOKEN_TEXT.fullmatch(text):
            skipped.append(f"the clear token file {where} is not a private file of this user holding one token, "
                           "so it was not used")
            continue
        found.append((st.st_mtime_ns, text, str(path)))
    found.sort(key=lambda item: item[0], reverse=True)
    return [(tok, path) for _m, tok, path in found], skipped


def read_clear_token_file(paths: list[Path] | None = None) -> tuple[str | None, str]:
    """The newest usable clear token file's token, or (None, why not). A command that can ask
    the gate uses :func:`find_clear_token`, which tries every file."""
    found, skipped = clear_token_candidates(paths)
    if found:
        return found[0][0], ""
    if skipped:
        return None, skipped[0]
    return None, ("the gate wrote no clear token file where robot-gate looks for one (a gate given "
                  "GRAFT_CLEAR_TOKEN by its service writes none)")


def find_clear_token(prove: Callable[[str], int], paths: list[Path] | None = None) -> tuple[str | None, int | None, str]:
    """Try every usable clear token file, newest first, with ``prove`` (GET /v1/console/tls with
    that token: a console route with no side effect). Returns (token, 200, "") for the first the
    gate accepts. Otherwise (None, status, why): status is the gate's answer when it was neither
    200 nor 401 (the search stops there), else None."""
    found, skipped = clear_token_candidates(paths)
    tried: list[str] = []
    for token, path in found:
        status = prove(token)
        if status == 200:
            return token, 200, ""
        if status != 401:
            return None, status, ""
        tried.append(_clean(path, 200))
    if tried:
        files = ", ".join(tried)
        why = (f"the gate did not accept the clear token in {'its file' if len(tried) == 1 else 'any of its files'} "
               f"({files})")
        if skipped:
            why += "; " + "; ".join(skipped)
        return None, None, why
    if skipped:
        return None, None, "; ".join(skipped)
    return None, None, ("the gate wrote no clear token file where robot-gate looks for one (a gate given "
                        "GRAFT_CLEAR_TOKEN by its service writes none)")


def prove_clear_token(port: int, token: str) -> int:
    """The gate's answer to GET /v1/console/tls with ``token``, after the check that this user
    holds the port. Raises ``ConsoleRequestFailed`` when the gate cannot be reached."""
    pl.check_gate_listener(port, None)
    status, _doc = pl.console_call("GET", "/v1/console/tls", None, token, port)
    return status


def limit_core_dumps() -> None:
    """No core file can hold the clear token (B3 red team F9): the core size limit is set to 0
    for this process. Tests replace this function."""
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ImportError, ValueError, OSError):
        pass


def _ask_clear_token() -> str:
    return getpass.getpass("Clear token (not shown): ")


def revoke_device(gate_port: int, device_id: str, *, clear_token: str | None = None,
                  read_token: Callable[[], str] | None = None, gate_uid: int | None = None) -> dict[str, Any]:
    """Ask the gate to revoke ``device_id`` (POST /v1/pair/revoke on 127.0.0.1, with the clear token).

    The gate writes the revoke to its bearer file before it answers, so the phone link refuses
    the device on its next request. The token is used only in this call: never printed, logged,
    put in argv or in the environment, and only sent after this user is seen holding the port.
    Today the token comes from ``clear_token`` or ``read_token`` (default: asked without echo).
    """
    if not pl._DEVICE_ID.fullmatch(device_id or ""):
        raise pl.ConsoleRequestFailed("that is not a device id (see robot-gate phone status)")
    port = pl.check_port(gate_port, what="--gate-port")
    pl.check_gate_listener(port, gate_uid)
    token = clear_token if clear_token is not None else (read_token or _ask_clear_token)()
    body = json.dumps({"device_id": device_id, "reason": "removed_with_robot_gate_phone_remove"}).encode("utf-8")
    try:
        status, doc = pl.post_with_clear_token("/v1/pair/revoke", body, token, port)
    finally:
        token = ""
    if status == 200:
        return doc
    if status == 401:
        raise pl.ConsoleRequestFailed("the gate did not accept the clear token")
    if status == 404:
        raise pl.ConsoleRequestFailed(f"the gate has no device {device_id}")
    why = str(doc.get("detail") or doc.get("reason") or "")[:200]
    raise pl.ConsoleRequestFailed(f"the gate refused the revoke (HTTP {status}) {why}".strip())


# --- Reading the running link ---------------------------------------------------------------


def _link_host(info: dict[str, Any]) -> str:
    host = str(info.get("bind") or "")
    return "127.0.0.1" if host in ("0.0.0.0", "::", "") else host


def link_get(info: dict[str, Any], path: str = "/v1/phone/hello", *,
             timeout: float = 2.0) -> tuple[str | None, int | None, dict[str, Any] | None]:
    """GET ``path`` from the running link at listen.json's address. Returns (pin, status, doc):
    ``pin`` is the SHA-256 of the certificate the link actually presented (None when nothing
    answered over TLS)."""
    host = _link_host(info)
    try:
        port = int(info.get("port"))
    except (TypeError, ValueError):
        return None, None, None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # the caller compares the pin instead
    pin = None
    buf = b""
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw, ctx.wrap_socket(raw) as s:
            der = s.getpeercert(binary_form=True) or b""
            pin = hashlib.sha256(der).hexdigest()
            shown = f"[{host}]" if ":" in host else host
            s.sendall(f"GET {path} HTTP/1.1\r\nHost: {shown}\r\nAccept: application/json\r\n\r\n".encode())
            while len(buf) <= 65536:
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf += chunk
    except (OSError, ssl.SSLError, ValueError):
        return pin, None, None
    head, _, body = buf.partition(b"\r\n\r\n")
    m = re.match(rb"HTTP/1\.[01] (\d{3})", head)
    status = int(m.group(1)) if m else None
    try:
        doc = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        doc = None
    return pin, status, doc if isinstance(doc, dict) else None


def hello_probe(info: dict[str, Any], *, timeout: float = 2.0) -> dict[str, Any] | None:
    """GET /v1/phone/hello from the running link, checking it presents the certificate
    listen.json names. None when it does not answer or the pin differs."""
    pin, status, doc = link_get(info, timeout=timeout)
    if pin is None or pin != info.get("tls_sha256") or status != 200 or doc is None:
        return None
    return doc if doc.get("schema") == pl.HELLO_SCHEMA else None


def resolve_link_name(name: str) -> list[str]:
    """The IPv4 addresses a phone on this network would reach for ``name``: the address itself
    for an IP address, an mDNS answer for a ``.local`` name, else the system resolver. Empty when
    nothing answers. Tests replace this function."""
    text = str(name or "").strip().lower().rstrip(".")
    try:
        return [str(ipaddress.ip_address(text))]
    except ValueError:
        pass
    if not text:
        return []
    found: list[str] = []
    if text.endswith(".local"):
        with contextlib.suppress(OSError, ValueError):
            found += [a for a in pl.mdns_lookup(text) if _is_ipv4(a)]
    if not found:
        try:
            infos = socket.getaddrinfo(text, None, socket.AF_INET, socket.SOCK_STREAM)
        except (OSError, UnicodeError, ValueError):
            infos = []
        found += [str(i[4][0]) for i in infos if i and len(i) > 4 and i[4]]
    return sorted(set(found))


def _link_listener_uids(bind: str, port: int) -> list[int] | None:
    """The uids of every listening socket a connection to ``bind``:``port`` could reach (that
    address, or a wildcard on the port). None when this computer does not show it (/proc)."""
    try:
        Path("/proc/net/tcp").read_bytes()
    except OSError:
        return None
    want = {bind, f"::ffff:{bind}", "0.0.0.0", "::"}
    return [int(s["uid"]) for s in _proc_listeners(int(port)) if s["address"] in want]


#: What `phone pair` and go-live say when the phone link does not answer as itself.
NOT_ITSELF_SENTENCE = "The phone link is not answering as itself"
#: What `phone status`, `phone pair` and go-live say when the link answers as itself but does not
#: forward to the gate the command was asked about, or no gate answers where it forwards.
NO_GATE_SENTENCE = "The phone link is running, but a stop from a phone cannot reach the gate"


@dataclass
class LinkCheck:
    """The phone link as it is now. ``state`` is "on" (it answers as this cell's link, at the
    address it gives phones), "off" (nothing listens where listen.json says), "not_itself"
    (something answers there, but not as this cell's link) or "no_gate" (it answers as itself,
    but a stop from a phone cannot reach the gate asked about). ``problem`` says why it is not
    on. ``running`` holds the link's facts for "on" and "no_gate"."""

    state: str
    link: dict[str, Any] | None = None
    problem: str | None = None
    running: dict[str, Any] | None = None

    @property
    def on(self) -> bool:
        return self.state == "on"


def loopback_gate_port(url: Any) -> int | None:
    """The port of ``http://127.0.0.1:PORT`` (listen.json's ``gate_url``), or None for anything
    else."""
    m = re.fullmatch(r"http://127\.0\.0\.1:([0-9]{1,5})", str(url or ""))
    if m is None:
        return None
    port = int(m.group(1))
    return port if 1 <= port <= 65535 else None


def link_gate_problem(info: dict[str, Any], gate_port: int, *, timeout: float = 2.0) -> str | None:
    """Why a stop from a phone through this link cannot reach the gate on 127.0.0.1:``gate_port``:
    listen.json's ``gate_url`` (the gate the link forwards to) names another port or none, or no
    gate answers there. None when it can. GET only."""
    port = loopback_gate_port(info.get("gate_url"))
    if port is None:
        return "its listen.json does not say which gate on 127.0.0.1 it forwards to"
    if port != int(gate_port):
        return f"it forwards to 127.0.0.1:{port}, not to the gate on 127.0.0.1:{int(gate_port)}"
    health, _err = fetch_json(f"{pl.gate_url(port)}/v1/health", timeout=timeout)
    if health is None:
        return f"no gate answers at 127.0.0.1:{port}, where it forwards"
    return None


def check_link(state_dir: Path, *, timeout: float = 2.0, resolve: bool = True,
               expect: dict[str, Any] | None = None, gate_port: int | None = None) -> LinkCheck:
    """Is the phone link of this cell running, and is it what phones would reach?

    "on" only when all of these hold (SPEC-PAIRING 2.4, FIXLIST-gate-2 RS3-01 and RS4-08):

    * listen.json names an IP address and a port, and every listener a connection there could
      reach belongs to this user;
    * the certificate it presents, the pin in listen.json and the certificate file in the state
      folder are the same certificate;
    * it answers hello with the link's schema;
    * with ``resolve``, the address it gives phones reaches the address it listens on (an IP
      address equal to it, or a name that resolves to it). So "on" is said only after a hello to
      the address phones use.

    With ``expect`` (a link this command checked before), the address, port and pin must still
    be those. With ``gate_port``, the gate the link forwards to (listen.json's ``gate_url``) must
    be 127.0.0.1:``gate_port`` and a gate must answer there; otherwise the state is "no_gate"
    (FIXLIST-gate-3 N3). GET only; nothing is changed."""
    sdir = Path(state_dir)
    info = pl.read_listen_info(sdir)
    if info is None:
        return LinkCheck("off", problem="the phone link is off")
    bind = str(info.get("bind") or "")
    try:
        port = int(info.get("port"))
        bind = str(ipaddress.ip_address(bind))
        if not 1 <= port <= 65535:
            raise ValueError
    except (TypeError, ValueError):
        return LinkCheck("not_itself", problem="its listen.json does not name an address and a port")
    where = f"https://{_clean(bind)}:{port}"
    uids = globals()["_link_listener_uids"](bind, port)
    if uids is None:
        return LinkCheck("not_itself", problem=f"this computer does not show who listens at {where} (/proc/net/tcp)")
    if not uids:
        return LinkCheck("off", problem=f"the phone link does not answer at {where}")
    if any(u != os.getuid() for u in uids):
        return LinkCheck("not_itself", problem=f"{where} is held by another user, not this one")
    try:
        file_pin = pl.cert_pin(sdir / pl.CERT_NAME)
    except (OSError, ValueError):
        return LinkCheck("not_itself", problem="the certificate file in its folder cannot be read")
    if info.get("tls_sha256") != file_pin:
        return LinkCheck("not_itself", problem="its listen.json names another certificate than the one in its folder")
    pin, status, doc = link_get(info, timeout=timeout)
    if pin is None:
        return LinkCheck("not_itself", problem=f"what listens at {where} does not answer over TLS")
    if pin != file_pin:
        return LinkCheck("not_itself", problem=f"what answers at {where} presents another certificate than the "
                                               "phone link's own")
    if status != 200 or not isinstance(doc, dict) or doc.get("schema") != pl.HELLO_SCHEMA:
        return LinkCheck("not_itself", problem=f"what answers at {where} does not answer as the phone link")
    address = info.get("address")
    if not (isinstance(address, str) and address.strip()):
        return LinkCheck("not_itself", problem="its listen.json does not say which address phones are given")
    address = address.strip().lower()
    if expect is not None and (str(expect.get("bind")) != bind or int(expect.get("port") or 0) != port
                               or expect.get("tls_sha256") != pin
                               or str(expect.get("address") or "").lower() != address):
        return LinkCheck("not_itself", problem="the phone link now answers with another address or certificate")
    if resolve:
        reached = globals()["resolve_link_name"](address)
        if bind not in reached:
            if not reached:
                why = f"phones are given {_clean(address, 120)}, which does not resolve here"
            else:
                why = (f"phones are given {_clean(address, 120)}, which points to {_clean(', '.join(reached), 120)}, "
                       f"but the link listens on {bind}")
            return LinkCheck("not_itself", problem=why)
    link = {"address": address, "bind": bind, "port": port, "tls_sha256": pin, "listen_tls_sha256": file_pin,
            "pairing_open": bool(doc.get("pairing_open")), "camera": info.get("camera") is True}
    if gate_port is not None:
        problem = link_gate_problem(info, gate_port, timeout=timeout)
        if problem is not None:
            return LinkCheck("no_gate", problem=problem, running=link)
    return LinkCheck("on", link=link, running=link)


def running_link(state_dir: Path, *, timeout: float = 2.0) -> dict[str, Any] | None:
    """The phone link that is running now, when :func:`check_link` says it is on: listen.json's
    bind, port and address, and ``tls_sha256`` hashed from the certificate it presents (the
    same as listen.json's and the certificate file's). None otherwise."""
    return check_link(state_dir, timeout=timeout).link


def qr_address(link: dict[str, Any], *, host: str | None = None, ip: str | None = None) -> str:
    """The HOST the pairing QR carries (SPEC-PAIRING 2.4, 3.1): ``--ip`` forces an address,
    ``--host`` a name; else the address the link gives phones (``<hostname>.local`` when it
    answers by mDNS). A name that does not fit the link's alphabet falls back to the IPv4
    address the link listens on. The caller checks that the result reaches the link."""
    if ip:
        return pl.pick_address(ip=ip)  # type: ignore[return-value]
    for cand in (host, link.get("address")):
        if isinstance(cand, str) and cand and pl.link_host_ok(cand):
            return cand.lower()
    for cand in (link.get("bind"),):
        if isinstance(cand, str) and _is_ipv4(cand) and not cand.startswith(("0.", "127.")) and pl.link_host_ok(cand):
            return cand
    raise pl.LinkSetupError("the phone link has no address that fits a pairing code; pass --ip ADDRESS")


def _clean(text: Any, n: int = 64) -> str:
    return re.sub(r"[^\x20-\x7e]", "", str(text or ""))[:n]


#: A device record made by a gate older than 0.9.0: no key was confirmed for it at the robot.
OLD_RECORD = "0.8.0"
OLD_PHONE_LINE = ("A phone marked 0.8.0 was paired by an older gate. It keeps its reads and its HOLD button. To "
                  "approve from it, pair it again: robot-gate phone pair. If it is not a phone in use, remove it: "
                  "robot-gate phone remove and the id in its row above.")
OLD_PHONE_NOTE = ("A phone here was paired by a gate older than 0.9.0. It keeps its reads and its HOLD button. To "
                  "approve from it, pair it again now.")


def device_state(d: dict[str, Any]) -> str:
    """How the gate treats one device record of ``GET /v1/pair/devices``: ``removed``, ``waiting``
    (its match code was not typed yet), ``paired`` (a person confirmed its key at the robot), or
    ``0.8.0`` (made by an older gate, which recorded no key: the gate's checklist does not count
    it as paired). The same rule as step ``pair`` of ``GET /v1/ready`` for a caller with no bearer."""
    if d.get("revoked"):
        return "removed"
    if d.get("provisional") is True:
        return "waiting"
    fp = d.get("approver_fingerprint")
    return "paired" if isinstance(fp, str) and fp else OLD_RECORD


def gate_facts(gate_url: str) -> dict[str, Any]:
    """Public facts from the running gate: health, paired devices, approver count (GET only)."""
    health, herr = fetch_json(f"{gate_url}/v1/health")
    devices_doc, derr = fetch_json(f"{gate_url}/v1/pair/devices") if health else (None, herr)
    pending, perr = fetch_json(f"{gate_url}/v1/pending") if health else (None, herr)
    devices = []
    states: list[str] = []  # one per device, in the same order
    for d in (devices_doc or {}).get("devices") or []:
        if isinstance(d, dict):
            devices.append({
                "device_id": _clean(d.get("device_id")),
                "label": _clean(d.get("label")),
                "kind": _clean(d.get("kind"), 16),
                "issued_at_utc": _clean(d.get("issued_at_utc"), 32),
                "revoked": bool(d.get("revoked")),
            })
            states.append(device_state(d))
    phones = [s for d, s in zip(devices, states) if d["kind"] == "phone"]
    approvers = (pending or {}).get("approvers")
    return {
        "gate_url": gate_url,
        "gate_ok": bool(health and health.get("ok")),
        "gate_error": herr,
        "gate_version": _clean((health or {}).get("version"), 32) or None,
        "workspace": (health or {}).get("workspace"),
        "devices": devices,
        "devices_error": derr if health else None,
        "device_states": states,
        "phones_paired": phones.count("paired"),
        "phones_old": phones.count(OLD_RECORD),
        "approvers": approvers if isinstance(approvers, int) else None,
        "approvers_problem": _clean((pending or {}).get("approvers_problem"), 200) or None,
        "pending_error": perr if health else None,
    }


# --- Commands -------------------------------------------------------------------------------


def _emit(payload: dict[str, Any], lines: list[str], as_json: bool, out: TextIO) -> None:
    if as_json:
        out.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    else:
        out.write("\n".join(lines) + "\n")
    out.flush()


def _setup_fail(msg: str, as_json: bool, out: TextIO, *, next_step: str | None = None, code: int = 2,
                extra: dict[str, Any] | None = None) -> int:
    payload = {"ok": False, "error": msg, "next": next_step, **(extra or {})}
    lines = [f"robot-gate phone: {msg}"] + ([f"Next: {next_step}"] if next_step else [])
    _emit(payload, lines, as_json, out)
    return code


def _probe(args: Any) -> GateProbe:
    _url, port = resolve_gate_port(getattr(args, "gate_port", None))
    return probe_gate(port)


def cmd_serve(args: Any, out: TextIO | None = None) -> int:
    out = out or sys.stderr
    gate_uid = getattr(args, "gate_uid", None)
    try:
        if gate_uid is not None and (isinstance(gate_uid, bool) or not isinstance(gate_uid, int) or gate_uid < 0):
            raise pl.LinkSetupError(f"--gate-uid must be a user id, not {gate_uid!r}")
        _url, port = resolve_gate_port(getattr(args, "gate_port", None))
        gate = probe_gate(port, uid=gate_uid)
        person, model = _surfaces(args)
        # --port 0 means any free port (tests); it is never read as the default 8795.
        listen_port = getattr(args, "port", None)
        listen_port = pl.DEFAULT_PORT if listen_port is None else listen_port
        if listen_port != 0:
            pl.check_port(listen_port, what="--port")
    except pl.LinkSetupError as exc:
        out.write(f"robot-gate phone serve: {exc}\n")
        return 2
    cell = resolve_cell_dir(getattr(args, "dir", None), gate.trusted_health)
    sdir, bfile = getattr(args, "state_dir", None), getattr(args, "bearers_file", None)
    # A link run as its own walled-off user gets --state-dir and --bearers-file and needs nothing
    # else from the cell, which it may not be able to read.
    if not (sdir and bfile) and not (cell / "gate.yaml").is_file():
        out.write(f"robot-gate phone serve: {cell} is not a robot-gate cell (no gate.yaml). "
                  f"Run: robot-gate init --dir {cell}\n")
        return 2
    ws = (gate.trusted_health or {}).get("workspace")
    if isinstance(ws, str) and ws and not _same_dir(ws, cell):
        out.write(f"robot-gate phone serve: the gate on {gate.url} serves {ws}, not {cell}. "
                  "The link must use the running gate's cell.\n")
        return 2
    try:
        # The same address rule as phone on, in the same place (FIXLIST-gate-3 N3): phones are
        # never given an address that does not lead to the address the link listens on.
        host = pl.check_host_arg(getattr(args, "host", None))
        ip = pl.check_ip_arg(getattr(args, "ip", None))
        bind = getattr(args, "bind", None) or pl.DEFAULT_BIND
        lan_ip = pl.detect_lan_address() if bind == "lan" else None
        lan_problem = pl.find_lan_address()[1] if bind == "lan" and lan_ip is None else None
        advertised_problem = advertised_bind_problem(pl.resolve_bind_address(bind, lan_ip, lan_problem),
                                                     host=host, ip=ip)
        if advertised_problem:
            raise pl.LinkSetupError(advertised_problem)
    except pl.LinkSetupError as exc:
        out.write(f"robot-gate phone serve: {exc}\n")
        return 2
    if gate.health is None:
        out.write(f"robot-gate phone serve: no gate answers at {gate.url} yet; phones get 502 until it does.\n")
    try:
        loose = loose_secrets(cell, state_dir=Path(sdir).expanduser().resolve() if sdir else None)
    except OSError:
        loose = []
    for item in loose:  # serve only warns in this release; phone on refuses
        out.write(f"robot-gate phone serve: warning: {item.describe()[0].lower()}{item.describe()[1:]}. "
                  f"{'Close it' if item.fixable else 'Fix'}: {item.chmod_line()}\n")
    kw: dict[str, Any] = {}
    if person is not None:
        kw["person_surfaces"] = person
    if model is not None:
        kw["model_surfaces"] = model
    # Reported in the link's hello only. Whether a frame is served is decided on each request by
    # gate.yaml phone_link.camera: true, at the link and again at the gate.
    kw["camera"] = bool(getattr(args, "camera", False)) or camera_in_gate_yaml(cell)
    cfg = pl.Config(
        cell_dir=cell, state_dir=Path(sdir).expanduser().resolve() if sdir else None,
        bearers_file=Path(bfile).expanduser().resolve() if bfile else None,
        bind=getattr(args, "bind", None) or pl.DEFAULT_BIND, port=listen_port,
        upstream_port=gate.port, gate_uid=gate_uid, host_name=getattr(args, "host", None), ip=getattr(args, "ip", None),
        pose_names=tuple(getattr(args, "pose", None) or ()) or None, **kw,
    )
    return pl.run_link(cfg, out=out)


def _is_loopback(text: str) -> bool:
    low = str(text or "").strip().lower()
    if low == "localhost" or low.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(low).is_loopback
    except ValueError:
        return False


def advertised_bind_problem(bind_addr: str, *, host: str | None, ip: str | None) -> str | None:
    """Why phones would not reach a link that listens on ``bind_addr`` at the address it gives
    them, before anything is written (FIXLIST-gate-2 RS4-08); None when nothing is wrong.

    A loopback listener needs a loopback ``--ip`` or ``--host`` (only for tests on this
    computer); ``--ip`` must be the address the link listens on; ``--host`` must resolve to it."""
    if _is_loopback(bind_addr):
        if (ip and _is_loopback(ip)) or (host and _is_loopback(host)):
            return None
        return (f"the phone link would listen on {bind_addr}, which only this computer reaches, while phones would "
                "be given another address. Pass --bind with this computer's address on the robot's network")
    if ip and str(ipaddress.ip_address(ip)) != bind_addr:
        return (f"--ip {ip} is not the address the phone link listens on ({bind_addr}), so phones given it would not "
                "reach the link. Pass the same address to --bind and --ip")
    if host and not ip:
        reached = globals()["resolve_link_name"](host)
        if bind_addr not in reached:
            where = f"it resolves to {', '.join(reached)}" if reached else "it does not resolve here"
            return (f"--host {host} does not lead to {bind_addr}, where the phone link listens ({where}), so phones "
                    "given it would not reach the link")
    return None


def _wait_for_listen(pdir: Path, *, after: float, timeout_s: float) -> dict[str, Any] | None:
    deadline = time.monotonic() + timeout_s
    while True:
        info = pl.read_listen_info(pdir)
        if info is not None:
            try:
                if (pdir / pl.LISTEN_NAME).stat().st_mtime >= after:
                    return info
            except OSError:
                pass
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.2)


def cmd_on(args: Any, out: TextIO | None = None, *, wait_s: float = 10.0, stdin: TextIO | None = None,
           stdout: TextIO | None = None, ask: Callable[[str], str] | None = None) -> int:
    out = out or sys.stdout
    as_json = bool(getattr(args, "json", False))
    try:
        gate = _probe(args)
        person, model = _surfaces(args)
        port = pl.check_port(int(getattr(args, "port", None) or pl.DEFAULT_PORT), what="--port")
        host = pl.check_host_arg(getattr(args, "host", None))
        ip = pl.check_ip_arg(getattr(args, "ip", None))
    except pl.LinkSetupError as exc:
        return _setup_fail(str(exc), as_json, out)
    if gate.health is None or gate.listener == "other":
        return _setup_fail(f"no gate answers at {gate.url} ({gate.error}). The phone link stands in front of a "
                           "running gate; this command does not start one.", as_json, out,
                           next_step=f"{_start_gate(args, gate)}, then run robot-gate phone on",
                           code=1)
    cell = resolve_cell_dir(getattr(args, "dir", None), gate.trusted_health)
    ws = (gate.trusted_health or {}).get("workspace")  # only from a listener this user holds
    if isinstance(ws, str) and ws and not _same_dir(ws, cell):
        return _setup_fail(f"the gate on {gate.url} serves {ws}, not {cell}", as_json, out,
                           next_step=f"robot-gate phone on --dir {ws}")
    if not (cell / "gate.yaml").is_file():
        return _setup_fail(f"{cell} is not a robot-gate cell (no gate.yaml)", as_json, out,
                           next_step=f"robot-gate init --dir {cell}")
    sdir_arg, bfile_arg = getattr(args, "state_dir", None), getattr(args, "bearers_file", None)
    pdir = state_dir_for(cell, sdir_arg)
    if as_json:
        loose = loose_secrets(cell, state_dir=pdir)
        if loose:
            return _setup_fail("a secret folder or file of the cell is open to group or others", as_json, out,
                               next_step=loose[0].chmod_line(),
                               extra={"fix": [item.chmod_line() for item in loose]})
    elif not close_loose_secrets(cell, "robot-gate phone on", out, state_dir=pdir, stdin=stdin, stdout=stdout,
                                 ask=ask):
        return 2
    bind = getattr(args, "bind", None) or pl.DEFAULT_BIND
    lan_ip = pl.detect_lan_address() if bind == "lan" else None
    lan_problem = pl.find_lan_address()[1] if bind == "lan" and lan_ip is None else None
    try:
        bind_addr = pl.resolve_bind_address(bind, lan_ip, lan_problem)
        advertised_problem = advertised_bind_problem(bind_addr, host=host, ip=ip)
    except pl.LinkSetupError as exc:
        return _setup_fail(str(exc), as_json, out)
    if advertised_problem:
        return _setup_fail(advertised_problem, as_json, out,
                           next_step="robot-gate phone on --bind ADDRESS (this computer's address on the robot's network)")
    new_cert = bool(getattr(args, "new_certificate", False))
    had_cert = (pdir / pl.CERT_NAME).exists()
    prev_pin = (pl.read_listen_info(pdir) or {}).get("tls_sha256")
    try:
        names = [pl.mdns_name(), *(n for n in (host, ip, lan_ip, bind_addr) if n)]
        _cert, _key, pin, created = pl.ensure_link_cert(pdir, names=names, new=new_cert)
    except pl.LinkSetupError as exc:
        return _setup_fail(str(exc), as_json, out)
    except (OSError, ValueError) as exc:
        return _setup_fail(f"could not make the phone link's certificate in {pdir}: {exc}", as_json, out)
    # Phones paired before must pair again when a certificate replaced one they pinned.
    replaced = created and (had_cert or (isinstance(prev_pin, str) and prev_pin != pin))
    extra_dirs = dict(state_dir=pdir if sdir_arg else None,
                      bearers_file=bearers_file_for(cell, bfile_arg) if bfile_arg else None)
    # 0.10.0: the camera turns on by itself (gate.yaml phone_link.camera: true) when the gate has
    # a camera source and gate.yaml does not say false; --camera / --no-camera write true / false.
    # Never while the robot is armed or in full auto.
    camera_arg = getattr(args, "camera", None)
    cam_change = auto_camera(cell, gate.url, camera_arg)
    # The gate sends a phone a frame only when gate.yaml offers the camera (FIXLIST-091 C2), so
    # that alone decides what this says, as /v1/ready does; the flag cannot turn it on.
    camera_on = camera_in_gate_yaml(cell)
    # The link unit passes frames with --camera: on whenever gate.yaml offers the camera (unless
    # --no-camera); otherwise it keeps what the unit says now.
    if camera_arg is None:
        camera_flag = True if camera_on else unit_camera_flag()
    else:
        camera_flag = bool(camera_arg)
    extra_dirs["camera"] = camera_flag
    serve_line = " ".join(shlex.quote(a) for a in serve_argv(
        exe="robot-gate", cell=cell, gate_port=gate.port, port=port, bind=bind, host=host, ip=ip,
        surfaces=person, model_surfaces=model, **extra_dirs))

    if not user_manager_running():
        payload = {"ok": False, "link": "off", "reason": "no systemd user manager", "tls_sha256": pin,
                   "serve": serve_line, "camera": camera_on, "camera_change": cam_change.payload(), "next": serve_line}
        lines = ["This computer has no systemd user manager, so the phone link cannot run as a service here.",
                 "Run it yourself in a terminal and keep that terminal open:",
                 f"  {serve_line}",
                 *cam_change.lines,
                 _hold_line(cell),
                 f"Next: {serve_line}"]
        _emit(payload, lines, as_json, out)
        return 1

    try:
        exe = robot_gate_executable()
        exec_argv = serve_argv(exe=exe, cell=cell, gate_port=gate.port, port=port, bind=bind, host=host, ip=ip,
                               surfaces=person, model_surfaces=model, **extra_dirs)
        gate_unit = find_gate_unit(gate.port)
        text = render_unit(exec_argv=exec_argv, gate_unit=gate_unit, gate_port=gate.port, port=port)
    except pl.LinkSetupError as exc:
        return _setup_fail(str(exc), as_json, out)
    except ValueError as exc:
        return _setup_fail(str(exc), as_json, out)
    unit_path = user_unit_dir() / UNIT_NAME
    # Decide before the unit is written: a phone on that is refused here leaves the unit file as
    # it was and reloads nothing, so the file keeps naming the link that runs (phone off judges
    # the gates that file names, and a later restart of the link starts what it says).
    try:
        will_change = unit_path.read_text(encoding="utf-8") != text
    except (OSError, UnicodeDecodeError):
        will_change = True
    # A certificate made or replaced always restarts the link: a running link keeps presenting
    # the certificate it started with.
    must_start = will_change or created or not unit_active()
    if must_start:
        others = [h for h in port_holders(port, addresses={bind_addr}) if h.get("unit") != UNIT_NAME]
        if others:
            holder = describe_holder(others[0])
            nxt = (f"systemctl --user disable --now {others[0]['unit']}, then robot-gate phone on"
                   if others[0].get("unit") else f"stop {holder.split(' (')[0]}, then robot-gate phone on")
            return _setup_fail(f"port {port} is taken by {holder}, so the phone link cannot listen there. "
                               "Stop that process, or pass --port.", as_json, out, next_step=nxt, code=1)
    try:
        changed = write_unit_file(unit_path, text)
    except OSError as exc:
        return _setup_fail(f"could not write {unit_path}: {exc}", as_json, out)
    if changed:
        _svc("systemctl", "--user", "daemon-reload")
    must_start = must_start or changed
    steps = [("enable", _svc("systemctl", "--user", "enable", UNIT_NAME))]
    t0 = time.time() - 1.0
    if must_start:
        try:
            (pdir / pl.LISTEN_NAME).unlink()
        except OSError:
            pass
        steps.append(("restart", _svc("systemctl", "--user", "restart", UNIT_NAME)))
    failed = [(verb, r) for verb, r in steps if r.returncode != 0]
    if failed:
        verb, r = failed[0]
        why = _clean((r.stderr or r.stdout).strip().splitlines()[-1] if (r.stderr or r.stdout).strip() else "", 200)
        return _setup_fail(f"systemctl --user {verb} {UNIT_NAME} failed: {why}", as_json, out,
                           next_step=f"journalctl --user -u {UNIT_NAME} -n 50", code=1)
    info = _wait_for_listen(pdir, after=t0 if must_start else 0.0, timeout_s=wait_s)
    if info is None:
        others = [h for h in port_holders(port, addresses={bind_addr}) if h.get("unit") != UNIT_NAME]
        why = f"; port {port} is taken by {describe_holder(others[0])}" if others else ""
        return _setup_fail(f"the phone link did not report its address within {int(wait_s)} s{why}", as_json, out,
                           next_step=f"journalctl --user -u {UNIT_NAME} -n 50", code=1)
    # "On" only when a hello through the running link works and the gate is what listens on
    # 127.0.0.1. The pin shown is the one the running link presents.
    chk = check_link(pdir, gate_port=gate.port)
    live = chk.link
    problem = None
    if live is None:
        problem = (chk.problem if chk.state in ("not_itself", "no_gate") else
                   f"the phone link does not answer at https://{_clean(info.get('bind'))}:{_clean(info.get('port'), 8)}")
    else:
        problem = listener_problem(pl.gate_listener_state(gate.port, os.getuid()), gate.port)
    if problem is not None:
        nxt = f"journalctl --user -u {UNIT_NAME} -n 50"
        payload = {"ok": False, "link": "not working", "hold_reaches_gate": False, "error": problem,
                   "tls_sha256": (live or {}).get("tls_sha256"), "unit": str(unit_path), "next": nxt}
        _emit(payload, ["Phone link not working: HOLD from a phone cannot reach the gate.",
                        f"  Why: {problem}.", _hold_line(cell), f"Next: {nxt}"], as_json, out)
        return 1
    assert live is not None
    user = getpass.getuser()
    linger = linger_enabled(user)
    url = f"https://{info.get('address')}:{info.get('port')}"
    live_bind = str(live.get("bind") or "")
    iface = pl.interface_of(live_bind)
    payload = {
        "ok": True, "link": "on", "hold_reaches_gate": True, "address": info.get("address"),
        "port": info.get("port"), "url": url, "bind": live_bind, "interface": iface,
        "tls_sha256": live["tls_sha256"], "certificate_created": created, "certificate_replaced": replaced,
        "unit": str(unit_path), "unit_changed": changed, "gate_unit": gate_unit, "linger": linger,
        "camera": camera_on, "camera_change": cam_change.payload(), "next": "robot-gate phone pair",
    }
    cert_note = "  (new)" if created and not replaced else ""
    lines = [
        "Phone link on.",
        f"  Address:     {url}",
        f"  Interface:   {_clean(iface) or 'not found'} ({_clean(live_bind)})",
        f"  Certificate: {pl.grouped(str(live['tls_sha256']))}{cert_note}",
    ]
    if replaced:
        lines.append("  This is a new certificate: every phone must pair again (robot-gate phone pair).")
    lines.append(f"  Service:     {UNIT_NAME} (systemd user unit"
                 + (f", starts and stops with {gate_unit})" if gate_unit else ")"))
    lines += cam_change.lines
    if not camera_on and camera_flag and cam_change.action not in ("not_changed_armed", "not_changed_unknown", "failed"):
        lines.append("  Camera:      off: the gate sends a phone no frame until the cell's gate.yaml says "
                     "phone_link: camera: true (--camera alone does not turn it on)")
    lines += linger_lines("the phone link", user, linger)
    lines += [_hold_line(cell), "Next: robot-gate phone pair"]
    _emit(payload, lines, as_json, out)
    return 0


def _unit_gate_port() -> int | None:
    """The ``--gate-port`` in the link unit's ExecStart, or None."""
    try:
        argv = unit_exec_argv((user_unit_dir() / UNIT_NAME).read_text(encoding="utf-8")) or []
    except (OSError, UnicodeDecodeError):
        return None
    if "--gate-port" in argv[:-1]:
        try:
            return pl.check_port(int(argv[argv.index("--gate-port") + 1]), what="--gate-port")
        except (ValueError, pl.LinkSetupError):
            return None
    return None


def _listen_gate_port(pdir: Path | None) -> int | None:
    """listen.json's ``gate_url`` port in ``pdir`` (a 127.0.0.1 port only), or None."""
    if pdir is None:
        return None
    return loopback_gate_port((pl.read_listen_info(pdir) or {}).get("gate_url"))


def link_gate_candidates_for_off(pdir: Path | None, arg_port: Any) -> list[tuple[int, str]]:
    """Every port of a gate the phone link may forward to, which ``phone off`` judges before it
    turns the phones' HOLD path off (FIXLIST-gate-4 P1), each once, with where it was named
    (``"link"``, ``"folder"`` or ``"asked"``), in this order:

    1. listen.json's ``gate_url`` in the link unit's own state folder (``"link"``);
    2. the link unit's ``--gate-port`` (``"link"``);
    3. listen.json's ``gate_url`` in ``pdir``, the folder named by --dir or --state-dir (``"folder"``);
    4. the command's ``--gate-port`` when the person gave one (``"asked"``).

    The default port is a candidate only when 1 to 3 gave no port. The parser fills in the default
    when --gate-port is not typed, so the default value counts as not given. Raises
    pl.LinkSetupError for a bad ``--gate-port``."""
    _url, asked = resolve_gate_port(arg_port)
    given = arg_port is not None and asked != DEFAULT_GATE_PORT
    found: list[tuple[int, str]] = []
    for port, source in ((_listen_gate_port(link_dir_for_off(None, None)), "link"), (_unit_gate_port(), "link"),
                         (_listen_gate_port(pdir), "folder")):
        if port is not None and port not in [p for p, _s in found]:
            found.append((port, source))
    if (given or not found) and asked not in [p for p, _s in found]:
        found.append((asked, "asked"))
    return found


def link_gate_ports_for_off(pdir: Path | None, arg_port: Any) -> list[int]:
    """The ports of :func:`link_gate_candidates_for_off`, in its order."""
    return [port for port, _source in link_gate_candidates_for_off(pdir, arg_port)]


def _off_where_line(gate: GateProbe, source: str, asked: int, pdir: Path | None) -> list[str]:
    """The line under a refusal of ``phone off`` that says which gate made it refuse, when that is
    not the gate the person asked about. It names where the port came from: the running link, or
    the listen.json of the folder the person named (which the link may not forward to)."""
    if gate.port == asked or source == "asked":
        return []
    if source == "folder":
        return [f"  The listen.json in {pdir} names the gate on {gate.url}."]
    return [f"  The phone link forwards to the gate on {gate.url}."]


def link_gate_port_for_off(pdir: Path | None, arg_port: Any) -> int:
    """The first of :func:`link_gate_ports_for_off`: the gate the link most likely forwards to."""
    return link_gate_ports_for_off(pdir, arg_port)[0]


def _cell_for_off(arg_dir: str | None, pdir: Path | None) -> Path | None:
    """The cell ``phone off`` is about, for its words: --dir, else the cell whose own state folder
    ``pdir`` is. None when neither says."""
    if arg_dir:
        return resolve_cell_dir(arg_dir, None)
    if pdir is not None and (pdir.parent.parent / "ROBOT.md").is_file() and pl.phone_dir(pdir.parent.parent) == pdir:
        return pdir.parent.parent
    return None


def cmd_off(args: Any, out: TextIO | None = None) -> int:
    out = out or sys.stdout
    as_json = bool(getattr(args, "json", False))
    pdir = link_dir_for_off(getattr(args, "dir", None), getattr(args, "state_dir", None))
    cell = _cell_for_off(getattr(args, "dir", None), pdir)
    # Every gate the running link may forward to is judged (FIXLIST-gate-4 P1), not only the one
    # asked about and not only the folder being cleared. Go ahead only when every gate that listens
    # says it is disarmed and not in full auto, or when nothing listens on any of those ports. A
    # gate that does not say keeps the link on: phones keep their HOLD (RS4-04). With no gate
    # listening anywhere, a stop from a phone already reaches no gate, so turning the link off takes
    # nothing away (and phone off works on a dead cell). GET only.
    unknown: GateProbe | None = None
    unknown_source = "link"
    unknown_motion: tuple[bool | None, bool | None] = (None, None)
    try:
        _url, asked = resolve_gate_port(getattr(args, "gate_port", None))
        for port, source in link_gate_candidates_for_off(pdir, getattr(args, "gate_port", None)):
            gate = probe_gate(port)
            if gate.listener == "none":
                continue
            armed, full_auto = gate_motion(gate.url) if gate.health is not None else (None, None)
            where = _off_where_line(gate, source, asked, pdir)
            if armed or full_auto:
                payload = {"ok": False, "error": ARMED_SENTENCE, "armed": armed, "full_auto": full_auto,
                           "next": "robot-gate phone off (once the robot is disarmed)"}
                _emit(payload, [ARMED_SENTENCE, *where, "Next: robot-gate phone off (once the robot is disarmed)"],
                      as_json, out)
                return 1
            if (armed is None or full_auto is None) and unknown is None:
                unknown, unknown_source, unknown_motion = gate, source, (armed, full_auto)
    except pl.LinkSetupError as exc:
        return _setup_fail(str(exc), as_json, out)
    if unknown is not None:
        armed, full_auto = unknown_motion
        where = _off_where_line(unknown, unknown_source, asked, pdir)
        payload = {"ok": False, "error": OFF_UNKNOWN_SENTENCE, "armed": armed, "full_auto": full_auto,
                   "next": "robot-gate phone status, then robot-gate phone off again"}
        _emit(payload, [OFF_UNKNOWN_SENTENCE, *where,
                        "Next: robot-gate phone status, then robot-gate phone off again"], as_json, out)
        return 1
    if not user_manager_running():
        return _setup_fail("this computer has no systemd user manager. If you started the link with "
                           "robot-gate phone serve, press Ctrl-C in that terminal.", as_json, out)
    r = _svc("systemctl", "--user", "disable", "--now", UNIT_NAME)
    if r.returncode != 0:
        why = _clean((r.stderr or r.stdout).strip(), 200)
        return _setup_fail(f"systemctl --user disable --now {UNIT_NAME} failed: {why}", as_json, out, code=1)
    if pdir is not None:
        try:
            (pdir / pl.LISTEN_NAME).unlink()
        except OSError:
            pass
        pl.close_pairing_window(pdir)
    from .gate_state import emergency_words

    payload = {"ok": True, "link": "off", "certificate_kept": True, "next": "robot-gate phone on"}
    lines = ["Phone link off. Phones can no longer reach this robot, including their HOLD button.",
             f"{emergency_words(None if cell is None else _stop_facts(cell))} The gate itself was not touched and "
             "keeps running for this computer.",
             "The certificate is kept, so paired phones work again after robot-gate phone on.",
             "Next: robot-gate phone on (when phones should reach this robot again)"]
    _emit(payload, lines, as_json, out)
    return 0


def unit_exec_argv(text: str) -> list[str] | None:
    """The ExecStart argv of a unit ``render_unit`` wrote, or None."""
    for line in text.splitlines():
        if line.startswith("ExecStart="):
            try:
                parts = shlex.split(line[len("ExecStart="):])
            except ValueError:
                return None
            return [a.replace("$$", "$").replace("%%", "%") for a in parts]
    return None


def link_dir_for_off(arg_dir: str | None, arg_state_dir: str | None) -> Path | None:
    """The folder whose listen.json and pairing window ``phone off`` clears: from --dir and
    --state-dir when given, else from the link unit's own ExecStart (--dir, --state-dir). Never
    the current folder: None when neither says."""
    if arg_dir:
        return state_dir_for(resolve_cell_dir(arg_dir, None), arg_state_dir)
    if arg_state_dir:
        return state_dir_for(Path("."), arg_state_dir)
    try:
        argv = unit_exec_argv((user_unit_dir() / UNIT_NAME).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError):
        return None
    if not argv:
        return None
    found: dict[str, str] = {}
    for flag in ("--dir", "--state-dir"):
        if flag in argv[:-1]:
            found[flag] = argv[argv.index(flag) + 1]
    if "--state-dir" in found:
        return Path(found["--state-dir"]).expanduser().resolve()
    if "--dir" in found:
        return pl.phone_dir(Path(found["--dir"]).expanduser().resolve())
    return None


def link_state(cell: Path, state_dir: Path | None = None, *, gate_port: int | None = None) -> dict[str, Any]:
    """Whether the link is on, from the service manager, listen.json and a hello probe.

    "on" means a hello through the running link works and, with ``gate_port``, this user's gate
    is what listens on 127.0.0.1:``gate_port``. Otherwise "problem" says why HOLD from a phone
    cannot reach the gate."""
    pdir = state_dir if state_dir is not None else pl.phone_dir(cell)
    info = pl.read_listen_info(pdir)
    manager = user_manager_running()
    active = unit_active() if manager else None
    chk = check_link(pdir, gate_port=gate_port)
    hello = chk.running
    pin = (hello or {}).get("tls_sha256")
    if pin is None and (pdir / pl.CERT_NAME).exists():
        try:
            pin = pl.cert_pin(pdir / pl.CERT_NAME)
        except (OSError, ValueError):
            pin = None
    if hello is None:
        if info is None and not active:
            problem = "the phone link is off"
        elif chk.state == "not_itself":
            problem = f"{NOT_ITSELF_SENTENCE[0].lower()}{NOT_ITSELF_SENTENCE[1:]}: {chk.problem}"
        else:
            problem = chk.problem or "the phone link does not answer"
    elif chk.state == "no_gate":
        problem = f"{NO_GATE_SENTENCE}: {chk.problem}"
    elif gate_port is not None:
        problem = listener_problem(pl.gate_listener_state(gate_port, os.getuid()), gate_port)
    else:
        problem = None
    return {
        "on": hello is not None and problem is None,
        "running": hello is not None,
        "hold_reaches_gate": hello is not None and problem is None,
        "problem": problem,
        "service": UNIT_NAME if manager else None,
        "service_active": active,
        "address": hello.get("address") if hello else None,
        "port": hello.get("port") if hello else None,
        "tls_sha256": pin,
        "pairing_open": bool(hello.get("pairing_open")) if hello else None,
        # On only while a link runs and gate.yaml offers the camera: the gate sends a phone no
        # frame otherwise, whatever the link was started with (FIXLIST-091 C2).
        "camera": hello is not None and camera_in_gate_yaml(cell),
    }


def _device_lines(facts: dict[str, Any]) -> list[str]:
    """One row per device with how the gate treats it, then one line when a phone must pair again."""
    lines = []
    for d, state in zip(facts["devices"], facts["device_states"]):
        lines.append(f"  {d['device_id']}  {d['kind'] or '?':<7} {state:<8} {d['issued_at_utc'] or '-'}  \"{d['label']}\"")
    if facts["phones_old"]:
        lines.append(f"  {OLD_PHONE_LINE}")
    return lines


def _approver_line(facts: dict[str, Any]) -> str:
    return (f"Approvers pinned in ROBOT.md: {facts['approvers'] if facts['approvers'] is not None else 'unknown'}"
            + (f" ({facts['approvers_problem']})" if facts["approvers_problem"] else ""))


def _glance_next(g: dict[str, Any]) -> str:
    """The glance's one next step as the text after "Next: ": its command, else where and what."""
    from .glance import next_line

    return g["action"].get("command") or next_line(g).removeprefix("Next, ")


def cmd_status(args: Any, out: TextIO | None = None) -> int:
    out = out or sys.stdout
    as_json = bool(getattr(args, "json", False))
    try:
        gate = _probe(args)
    except pl.LinkSetupError as exc:
        return _setup_fail(str(exc), as_json, out)
    facts = gate_facts(gate.url) if gate.listener == "ok" else _untrusted_facts(gate)
    cell = resolve_cell_dir(getattr(args, "dir", None), {"workspace": facts["workspace"]})
    pdir = state_dir_for(cell, getattr(args, "state_dir", None))
    link = link_state(cell, pdir, gate_port=gate.port)
    no_gate = bool(link["running"] and str(link["problem"] or "").startswith(NO_GATE_SENTENCE))
    from . import gate_state

    state = gate_state.judge(cell, gate.port, gate)
    glance = state.glance() if state.hold is True or state.ready is not None else None
    if state.hold is True:  # a HOLD comes first, whatever else is wrong
        nxt = _glance_next(glance)
    elif not link["running"]:
        nxt = "robot-gate phone on"
    elif not facts["gate_ok"]:
        nxt = _start_gate(args, gate)
    elif no_gate:
        port_arg = "" if gate.port == DEFAULT_GATE_PORT else f" --gate-port {gate.port}"
        nxt = f"robot-gate phone on{port_arg} (so the phone link forwards to this gate)"
    elif not facts["phones_paired"] or not facts["approvers"]:
        nxt = "robot-gate phone pair"
    else:
        nxt = _glance_next(glance) if glance is not None else "robot-gate go-live"
    ok = link["on"] and facts["gate_ok"]
    payload = {"ok": ok, "cell": str(cell), "link": link, "gate": {k: facts[k] for k in (
        "gate_url", "gate_ok", "gate_error", "gate_version")}, "devices": facts["devices"],
        "phones_paired": facts["phones_paired"], "approvers": facts["approvers"],
        "approvers_problem": facts["approvers_problem"], "hold_latched": state.hold, "glance": glance, "next": nxt}
    lines = gate_state.opening_lines(glance, _clean(cell.name, 64) or None) if state.hold is True else []
    if link["on"]:
        lines.append("Phone link: on")
    elif link["running"]:
        lines.append("Phone link: running, but HOLD from a phone cannot reach the gate")
    else:
        lines.append("Phone link: off")
    if no_gate:
        lines.append(f"  {link['problem']}.")
    elif link["problem"]:
        lines.append(f"  HOLD from a phone cannot reach the gate: {link['problem']}.")
    if link["running"]:
        lines.append(f"  Address:     https://{link['address']}:{link['port']}")
    if link["tls_sha256"]:
        lines.append(f"  Certificate: {pl.grouped(link['tls_sha256'])}")
    if link["service"]:
        lines.append(f"  Service:     {UNIT_NAME} {'active' if link['service_active'] else 'not active'}")
    if link["running"]:
        lines.append(f"  Pairing:     {'open' if link['pairing_open'] else 'closed'}")
    lines.append(f"  Camera:      {'on' if link['camera'] else 'off'}")
    if facts["gate_ok"]:
        lines.append(f"Gate: {gate.url} (robot-gate {facts['gate_version'] or '?'}), cell {cell}")
    elif gate.health is not None and gate.listener != "ok":
        lines.append(f"Gate: something answers at {gate.url}, but {facts['gate_error']}")
    else:
        lines.append(f"Gate: no answer at {gate.url} ({facts['gate_error']})")
    lines.append(f"Phones paired: {facts['phones_paired']}")
    lines += _device_lines(facts)
    lines.append(_approver_line(facts))
    lines.append(f"Next: {nxt}")
    _emit(payload, lines, as_json, out)
    return 0 if ok else 1


def _untrusted_facts(gate: GateProbe) -> dict[str, Any]:
    """No facts: what answers on the gate port is not known to be this user's gate."""
    why = listener_problem(gate.listener, gate.port) if gate.health is not None else gate.error
    return {"gate_url": gate.url, "gate_ok": False, "gate_error": why, "gate_version": None, "workspace": None,
            "devices": [], "device_states": [], "devices_error": None, "phones_paired": 0, "phones_old": 0,
            "approvers": None, "approvers_problem": None, "pending_error": None}


def cmd_list(args: Any, out: TextIO | None = None) -> int:
    out = out or sys.stdout
    as_json = bool(getattr(args, "json", False))
    try:
        gate = _probe(args)
    except pl.LinkSetupError as exc:
        return _setup_fail(str(exc), as_json, out)
    facts = gate_facts(gate.url) if gate.listener == "ok" else _untrusted_facts(gate)
    if not facts["gate_ok"]:
        return _setup_fail(f"no gate answers at {gate.url} ({facts['gate_error']})", as_json, out,
                           next_step=_start_gate(args, gate),
                           code=1)
    need_pair = not facts["phones_paired"] or not facts["approvers"]
    payload = {"ok": True, "devices": facts["devices"], "phones_paired": facts["phones_paired"],
               "approvers": facts["approvers"], "approvers_problem": facts["approvers_problem"],
               "next": "robot-gate phone pair" if need_pair else None}
    devices = facts["devices"]
    lines = [f"Paired devices ({len(devices)}):" if devices else "Paired devices: none"]
    lines += _device_lines(facts)
    lines.append(_approver_line(facts))
    if need_pair:
        lines.append("Next: robot-gate phone pair")
    _emit(payload, lines, as_json, out)
    return 0


REMOVE_QUESTION_END = "This phone will only be able to send HOLD. Remove it anyway? [y/N] "


def _ask_line(question: str, stdin: TextIO | None, out: TextIO) -> str:
    out.write(question)
    out.flush()
    line = (stdin if stdin is not None else sys.stdin).readline()
    if not line:
        raise EOFError
    return line


def cmd_remove(args: Any, out: TextIO | None = None, *, stdin: TextIO | None = None,
               stdout: TextIO | None = None, env: dict[str, str] | None = None,
               read_token: Callable[[], str] | None = None, ask: Callable[[str], str] | None = None) -> int:
    """Revoke one phone's access (a person at the robot only).

    A device the gate already lists as removed is not removed again: the command says so. An
    approver's phone (or a device the gate does not describe) while the robot is armed or in
    full auto, or while the gate does not say, is removed only after a yes: that phone can then
    only send HOLD. The clear token is found the way ``phone pair`` finds it (every file the gate
    may have written, newest first), so nothing is typed in the normal case; it is asked once
    without echo only with ``--ask-token`` (``read_token`` replaces that prompt in tests,
    ``ask`` the yes/no question)."""
    out = out or sys.stdout
    refusal = person_only("robot-gate phone remove", stdin=stdin,
                          stdout=stdout if stdout is not None else out, env=env)
    if refusal:
        out.write(refusal + "\n")
        return 2
    globals()["limit_core_dumps"]()
    read_typed = read_token or _ask_clear_token
    token = ClearToken("", "none")
    try:
        url, port = resolve_gate_port(getattr(args, "gate_port", None))
        device_id = str(args.device_id or "")
        if not pl._DEVICE_ID.fullmatch(device_id):
            raise pl.ConsoleRequestFailed("that is not a device id (see robot-gate phone status)")
        pl.check_gate_listener(port, None)
        devs, _err = fetch_json(f"{url}/v1/pair/devices")
        listed = [d for d in ((devs or {}).get("devices") or []) if _device_doc(d) and d["device_id"] == device_id]
        rec = listed[0] if listed else None
        if rec is not None and rec.get("revoked"):
            out.write(f"{device_id} was already removed. It cannot reach the gate. Nothing was changed.\n")
            out.write("Next: robot-gate phone status\n")
            return 0
        approver = rec is None or (bool(rec.get("principal_id")) and rec.get("provisional") is not True)
        if approver:
            armed, full_auto = gate_motion(url)
            why = None
            if armed:
                why = "The robot is armed."
            elif full_auto:
                why = "Full auto is on."
            elif armed is None or full_auto is None:
                why = "The gate did not say whether the robot is armed or in full auto."
            if why:
                try:
                    answer = (ask or (lambda q: _ask_line(q, stdin, out)))(f"{why} {REMOVE_QUESTION_END}")
                except (EOFError, KeyboardInterrupt):
                    out.write("\nrobot-gate phone remove: stopped at the question.\nNothing was removed.\n")
                    return 1
                if answer.strip().lower() not in ("y", "yes"):
                    out.write("Nothing was removed.\n")
                    return 1
        if not getattr(args, "ask_token", False):
            value, status, why = find_clear_token(lambda tok: prove_clear_token(port, tok))
            if not value:
                if status is not None:
                    raise pl.ConsoleRequestFailed(f"the gate did not answer the token check (HTTP {status})")
                out.write(f"robot-gate phone remove: could not use the gate's clear token file: {why}.\n")
                out.write("\n".join(ln.strip() for ln in token_restart_lines(port)) + "\nNothing was removed.\n")
                return 2
            token.replace(value, "file")
            value = ""
            doc = revoke_device(port, str(args.device_id), clear_token=token.get())
            return _removed(out, doc, str(args.device_id))
        out.write("robot-gate phone remove: asking for the clear token, because --ask-token was given.\n")
        out.flush()
        try:
            typed = read_typed()
        except (EOFError, KeyboardInterrupt):
            out.write("\nrobot-gate phone remove: stopped at the prompt.\nNothing was removed.\n")
            return 1
        token.replace((typed or "").strip(), "typed")
        typed = ""
        doc = revoke_device(port, str(args.device_id), clear_token=token.get())
    except pl.LinkSetupError as exc:
        out.write(f"robot-gate phone remove: {exc}\n")
        return 2
    except pl.ConsoleRequestFailed as exc:
        out.write(f"robot-gate phone remove: {exc}\nNothing was removed.\n")
        return 1
    finally:
        token.clear()
    return _removed(out, doc, str(args.device_id))


def _removed(out: TextIO, doc: dict[str, Any], device_id: str) -> int:
    out.write(f"Removed {_clean(doc.get('device_id') or device_id)}. It can no longer reach the gate, "
              "through the phone link or directly.\n")
    out.write("It can still send HOLD: a stop needs no pairing.\n")
    out.write("Its approver key, if it had one, stays in ROBOT.md until you take it out and re-sign.\n")
    out.write("Next: robot-gate phone status\n")
    out.flush()
    return 0


# --- robot-gate phone pair (SPEC-PAIRING 3.4) -------------------------------------------------

PAIR_COMMAND = "robot-gate phone pair"
OK, BAD, NOTE = "[ok]", "[!!]", "[--]"
SCAN_LINE = ("Scan with the iPhone Camera, or in HearAura: Robot, Go live, Scan the robot's code. "
             "Needs HearAura 1.8.1.")
CODE_PROMPT = "Type the 6 digits your phone shows: "
TEXT_SCROLLBACK_LINE = ("--text prints the pairing link under the QR. The link stays in your terminal's scrollback if "
                        "it ignores the alternate screen. It stops working when this run ends.")
ALREADY_PINNED_LINE = ("This phone is already an approver. Type the 6 digits anyway, so the robot knows it is "
                       "your phone.")
NO_MATCH_LINE = ("The code did not match. Nothing was enrolled. If you did not mistype, another device used "
                 "the pairing QR.")
RESTARTED_LINE = "The robot restarted during pairing. Nothing was enrolled. Run robot-gate phone pair again."
ANOTHER_OPEN_LINE = "Another pairing is open at this robot."
ALREADY_PAIRED_QUESTION = "A phone is already paired. Pair this phone again, or another phone? [y/N] "
LINK_STOPPED_LINE = "The phone link stopped. Phones cannot reach this robot, including their HOLD button."
FULL_AUTO_SENTENCE = "Full auto is on. End it on the phone or press HOLD first."
MOTION_UNKNOWN_SENTENCE = "The gate did not say whether the robot is armed or in full auto, so this command does not pair now."
#: Said before the QR when the cell is above L0, and asked before a new key is enrolled (RS3-02).
DROPS_TO_L0_LINE = ("Enrolling a new phone re-signs ROBOT.md, which drops the cell to L0 and disarms it. The live "
                    "check and the E-stop statement must then be done again (robot-gate go-live).")
ENROLL_QUESTION = "Enroll this phone and drop the cell to L0? [y/N] "
#: Fresh codes offered after the first one runs out ("a few times").
FRESH_CODES = 3
#: How often the gate's device and enrollment lists are read while the QR is up.
POLL_S = 0.5
#: A device listed for this pairing with no enrollment beside it after this long is not a phone.
NO_ENROLLMENT_GRACE_S = 2.0
#: The link closed the window (the right code was forwarded) but no device appeared after this.
USED_GRACE_S = 3.0
#: The gate not answering for this long while the QR is up ends the run.
GATE_DOWN_S = 10.0
#: How often the link is checked again while the QR is up (RS3-06).
LINK_CHECK_S = 1.0
UPDATE_HEARAURA_LINE = ("A device used the pairing QR, but the robot did not let it in. Pairing needs HearAura 1.8.1 "
                        "or later, which shows a match code. Update HearAura on the phone.")
ERASE_PREVIOUS_LINE = "\x1b[1A\x1b[2K\r"


class PairFailed(Exception):
    """End the run with this exit code; the message was already printed."""

    def __init__(self, code: int = 1) -> None:
        super().__init__(code)
        self.code = code


class Stopped(KeyboardInterrupt):
    """The person stopped the run (q, Ctrl-C), or a signal did (SIGTERM, SIGHUP: a closed
    terminal or a dropped SSH session). Every cleanup step still runs (B3 red team H2)."""

    def __init__(self, why: str = "stopped") -> None:
        super().__init__(why)
        self.why = why


class _CodeTimeout(Exception):
    pass


class PairTerminal:
    """What `phone pair` needs from a terminal: write, read a line with a time limit, read a
    secret without echo, turn echo off while the QR is up, the window size and its colours.

    A closed terminal never stops the cleanup: writes after it fail are dropped."""

    def __init__(self, inp: Any, out: Any, env: dict[str, str]) -> None:
        self.inp = inp
        self.out = out
        self.env = env
        self.gone = False
        self.colors = pair_qr.color_mode(env)
        self._buf = b""

    # output
    def write(self, text: str) -> None:
        if self.gone:
            return
        try:
            self.out.write(text)
            self.out.flush()
        except (OSError, ValueError):
            self.gone = True

    def flush(self) -> None:
        pass

    def line(self, text: str = "") -> None:
        self.write(text + "\n")

    def size(self) -> tuple[int, int]:
        try:
            s = os.get_terminal_size(self.out.fileno())
            return s.columns, s.lines
        except (OSError, ValueError, AttributeError):
            s = shutil.get_terminal_size((80, 24))
            return s.columns, s.lines

    # input
    def _fd(self) -> int:
        return self.inp.fileno()

    def read_line(self, timeout: float | None) -> str | None:
        """A line the person typed (without the line end), or None when ``timeout`` seconds
        passed first. Raises EOFError when the input has ended (a closed terminal)."""
        deadline = None if timeout is None else time.monotonic() + max(0.0, timeout)
        while True:
            if b"\n" in self._buf:
                line, _, self._buf = self._buf.partition(b"\n")
                return line.decode("utf-8", "replace").rstrip("\r")
            wait = None if deadline is None else deadline - time.monotonic()
            if wait is not None and wait <= 0:
                return None
            try:
                ready, _, _ = select.select([self._fd()], [], [], wait)
            except (OSError, ValueError):
                raise EOFError from None
            if not ready:
                return None
            try:
                chunk = os.read(self._fd(), 1024)
            except OSError:
                raise EOFError from None
            if not chunk:
                if self._buf:
                    line, self._buf = self._buf, b""
                    return line.decode("utf-8", "replace")
                raise EOFError
            self._buf += chunk
            if len(self._buf) > 4096:
                self._buf = self._buf[-4096:]

    def ask(self, prompt: str) -> str:
        """A line, waiting as long as it takes. The end of input counts as no."""
        self.write(prompt)
        try:
            got = self.read_line(None)
        except EOFError:
            raise Stopped("the input ended") from None
        return got or ""

    def read_secret(self, prompt: str) -> str:
        self.write(prompt)
        try:
            with self.echo(False):
                got = self.read_line(None)
        except EOFError:
            raise Stopped("the input ended") from None
        self.line("")
        return got or ""

    @contextlib.contextmanager
    def echo(self, on: bool):
        """Turn the terminal's echo on or off inside; the old setting comes back on the way out."""
        try:
            import termios

            fd = self._fd()
            old = termios.tcgetattr(fd)
        except (ImportError, OSError, ValueError, AttributeError, Exception):  # noqa: BLE001 - not a terminal
            yield
            return
        new = list(old)
        new[3] = (new[3] | termios.ECHO) if on else (new[3] & ~termios.ECHO)
        try:
            termios.tcsetattr(fd, termios.TCSANOW, new)
        except (OSError, termios.error):
            pass
        try:
            yield
        finally:
            with contextlib.suppress(OSError, termios.error):
                termios.tcsetattr(fd, termios.TCSANOW, old)


def _above_l0(tier: Any) -> bool:
    """True for a trust tier above L0 (L1_..., L2_...); an unknown tier counts as above."""
    return not (isinstance(tier, str) and tier.startswith("L0"))


def _main_thread() -> bool:
    return threading.current_thread() is threading.main_thread()


def _signals(*names: str) -> list[Any]:
    return [getattr(signal, n) for n in names if hasattr(signal, n)]


@contextlib.contextmanager
def _signals_ignored():
    """Ctrl-C, Ctrl-\\, Ctrl-Z, SIGHUP, SIGTERM and SIGTTOU are ignored inside, so a second press
    cannot cut a revoke or the enrollment call short, and putting the terminal back never stops
    the process. Each call inside has its own time limit."""
    if not _main_thread():
        yield
        return
    old = {}
    for s in _signals("SIGINT", "SIGHUP", "SIGTERM", "SIGQUIT", "SIGTSTP", "SIGTTOU"):
        with contextlib.suppress(OSError, ValueError):
            old[s] = signal.signal(s, signal.SIG_IGN)
    try:
        yield
    finally:
        for s, h in old.items():
            with contextlib.suppress(OSError, ValueError):
                signal.signal(s, h)


def gate_identity(port: int) -> tuple[Any, ...] | None:
    """Something that changes when the gate on 127.0.0.1:``port`` restarts: the listening
    process and its start time, and the clear token file's stat. None when nothing is known."""
    from .device_auth import clear_token_paths

    parts: list[Any] = []
    socks = [s for s in _proc_listeners(port) if s["address"] in ("127.0.0.1", "0.0.0.0", "::", "::ffff:127.0.0.1")]
    pids = _pids_for_inodes({s["inode"] for s in socks}) if socks else {}
    for pid in sorted(set(pids.values())):
        try:
            text = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
            parts.append((pid, int(text.rsplit(")", 1)[1].split()[19])))
        except (OSError, ValueError, IndexError):
            parts.append((pid, None))
    for path in clear_token_paths():
        try:
            st = os.stat(path, follow_symlinks=False)
        except OSError:
            continue
        parts.append((str(path), st.st_ino, st.st_mtime_ns))
    return tuple(parts) if parts else None


def _device_doc(d: Any) -> dict[str, Any] | None:
    if not isinstance(d, dict) or not isinstance(d.get("device_id"), str) or not pl._DEVICE_ID.fullmatch(d["device_id"]):
        return None
    return d


class _PairRun:
    """One run of `robot-gate phone pair`: every pairing id it began, every device that used one
    of its codes, and whether a key was enrolled. :meth:`finish` runs however the run ends."""

    def __init__(self, args: Any, term: PairTerminal) -> None:
        self.args = args
        self.term = term
        self.port = DEFAULT_GATE_PORT
        self.cell: Path | None = None
        self.pdir: Path | None = None
        self.token: ClearToken | None = None
        self.token_changed = False
        self.ident: tuple[Any, ...] | None = None
        self.robot = "this robot"
        self.pairing_ids: list[str] = []
        self.devices_seen: set[str] = set()
        self.enrolled = False
        self.enrolled_device: str | None = None
        self.enrolled_pid: str | None = None
        self.screen = False
        self.resized = False
        self.said_end = False
        self.link: dict[str, Any] | None = None
        self.asked_drop = False

    # -- output --

    def mark(self, sign: str, text: str) -> None:
        self.term.line(f"{sign} {text}")

    def refuse(self, why: str, tail: str) -> PairFailed:
        """A refusal with what was not done. A sentence that ends in a command (no full stop)
        keeps its own line, so the command can be copied as it is."""
        if why.endswith("."):
            return self.fail(f"{why} {tail}", 1)
        return self.fail(why, 1, extra=[f"   {tail}"])

    def fail(self, text: str, code: int = 1, *, sign: str = BAD, extra: list[str] | None = None) -> PairFailed:
        self.leave_screen()
        self.mark(sign, text)
        for ln in extra or ():
            self.term.line(ln)
        self.said_end = True
        return PairFailed(code)

    def enter_screen(self) -> None:
        if not self.screen:
            self.term.write(pair_qr.ALT_SCREEN_ON + pair_qr.CURSOR_HIDE + pair_qr.CLEAR)
            self.screen = True

    def leave_screen(self) -> None:
        """Leave the alternate screen: the QR is gone from the window and from its scrollback."""
        if self.screen:
            self.screen = False
            self.term.write(pair_qr.RESET + pair_qr.CLEAR + pair_qr.ALT_SCREEN_OFF + pair_qr.CURSOR_SHOW)

    # -- the gate --

    def console(self, method: str, path: str, obj: dict[str, Any] | None, *,
                timeout: float = 8.0) -> tuple[int, dict[str, Any]]:
        """A console call on the loopback gate with the clear token, after the check that this
        user holds the port. On 401 with a token from a file, the files are tried again once (a
        restarted gate writes a new one). A typed token (--ask-token) is not asked again: the 401
        is returned."""
        assert self.token is not None
        pl.check_gate_listener(self.port, None)
        body = None if obj is None else json.dumps(obj, separators=(",", ":")).encode("utf-8")
        status, doc = pl.console_call(method, path, body, self.token.get(), self.port, timeout=timeout)
        if status != 401:
            return status, doc
        if self.token.source == "file" and not getattr(self.args, "ask_token", False):
            value, _status, _why = find_clear_token(lambda tok: prove_clear_token(self.port, tok))
            if not value or value == self.token.get():
                return status, doc
            self.token.replace(value, "file")
            value = ""
        else:
            return status, doc
        self.token_changed = True
        pl.check_gate_listener(self.port, None)
        return pl.console_call(method, path, body, self.token.get(), self.port, timeout=timeout)

    def gate_restarted(self) -> bool:
        if self.token_changed:
            return True
        now = gate_identity(self.port)
        if self.ident is None or now is None:
            return False
        return now != self.ident

    def get_json(self, path: str) -> dict[str, Any] | None:
        doc, _err = fetch_json(f"{pl.gate_url(self.port)}{path}")
        return doc

    def motion_state(self) -> tuple[str | None, str | None]:
        """(why pairing must not go on now, the cell's tier), from GET /v1/ready. Unknown counts
        as a reason: this command never guesses that the robot is still."""
        ready = self.get_json("/v1/ready")
        if ready is None or not isinstance(ready.get("mode"), str) or not isinstance(ready.get("full_auto"), bool):
            return MOTION_UNKNOWN_SENTENCE, None
        tier = ready.get("tier") if isinstance(ready.get("tier"), str) else None
        if manifest_invalid(ready):
            return MANIFEST_INVALID_SENTENCE.format(dir=shlex.quote(str(self.cell or "."))), tier
        if ready.get("mode") == "armed":
            return ARMED_SENTENCE, tier
        if ready.get("full_auto") is True:
            return FULL_AUTO_SENTENCE, tier
        return None, tier

    def ask_drop(self, tier: str | None) -> None:
        """Above L0, enrolling a new key drops the cell to L0: ask first."""
        self.asked_drop = True
        self.term.line(f"The cell is at {_clean(tier, 24)}. {DROPS_TO_L0_LINE}")
        answer = self.term.ask(ENROLL_QUESTION).strip().lower()
        if answer not in ("y", "yes"):
            raise self.fail(f"Nothing was enrolled. The cell stays at {_clean(tier, 24)}.", 1)

    # -- the token (step 3) --

    def get_token(self) -> None:
        """Every clear token file is tried, newest first, against the gate (RS3-05). A token is
        asked for only with --ask-token: nobody has another copy of the gate's token, so asking
        without it would only invite a guess."""
        if not getattr(self.args, "ask_token", False):
            value, status, why = find_clear_token(self.prove_token)
            if value:
                self.token = ClearToken(value, "file")
                value = ""
                self.mark(OK, "Read the gate's clear token from its file (not shown, not saved).")
                return
            if status is not None:
                raise self.fail(f"The gate did not answer the token check (HTTP {status}). Nothing was started.", 1)
            raise self.fail(f"Could not use the gate's clear token file: {why}. Nothing was started.", 2,
                            extra=token_restart_lines(self.port))
        self.mark(NOTE, "Asking for the clear token, because --ask-token was given.")
        typed = self.term.read_secret("Type the gate's clear token once (not shown): ").strip()
        if not _TOKEN_TEXT.fullmatch(typed or ""):
            raise self.fail("No usable clear token was typed. Nothing was started.", 2)
        self.token = ClearToken(typed, "typed")
        typed = ""
        status = self.prove_token(self.token.get())
        if status != 200:
            raise self.fail("The gate did not accept that clear token. Nothing was started.", 2)
        self.mark(OK, "The gate accepted the clear token (not shown, not saved).")

    def prove_token(self, token: str) -> int:
        """GET /v1/console/tls with ``token``: a console route with no side effect."""
        try:
            return prove_clear_token(self.port, token)
        except pl.ConsoleRequestFailed as exc:
            raise self.fail(f"The token check did not reach the gate: {_clean(exc, 200)}. Nothing was started.", 1) from None

    # -- the steps --

    def main(self) -> int:
        t, args = self.term, self.args
        try:
            pl.check_host_arg(getattr(args, "host", None))
            ip = pl.check_ip_arg(getattr(args, "ip", None))
            if ip is not None and (not _is_ipv4(ip) or _is_loopback(ip) or ip.startswith("0.")):
                raise pl.LinkSetupError(
                    f"--ip takes this computer's IPv4 address on the robot's network, such as 192.168.1.20, "
                    f"not {ip}. The pairing QR carries no IPv6 address, and a loopback address points a phone "
                    "at itself. Nothing was started")
            _url, self.port = resolve_gate_port(getattr(args, "gate_port", None))
            gate = probe_gate(self.port)
        except pl.LinkSetupError as exc:
            raise self.fail(f"{str(exc).rstrip('.')}.", 2) from None
        arg_dir = getattr(args, "dir", None)
        if gate.listener == "other":
            raise self.fail(f"127.0.0.1:{self.port} is held by another user, so the clear token is not sent there. "
                            "Nothing was started.", 2, extra=[separate_user_line()])
        if gate.health is None:
            from .gate_state import start_step

            raise self.fail(f"The gate is not running. Start it: {start_step(arg_dir, port=self.port)}", 2)
        problem = version_problem(gate.trusted_health)
        if problem:
            raise self.fail(problem, 2)
        cell = resolve_cell_dir(arg_dir, gate.trusted_health)
        ws = (gate.trusted_health or {}).get("workspace")
        if isinstance(ws, str) and ws and not _same_dir(ws, cell):
            raise self.fail(f"The gate on {gate.url} serves {_clean(ws, 200)}, not {cell}. Run this again with "
                            f"--dir {shlex.quote(ws)}.", 2)
        self.cell = cell
        self.pdir = state_dir_for(cell, getattr(args, "state_dir", None))
        # Step 1: one pairing at a time (S15).
        if pl.read_pairing_window(self.pdir) is not None:
            raise self.fail(ANOTHER_OPEN_LINE, 1, extra=[
                "   It closes when that pairing ends, and by itself within 2 minutes. Then run this again."])
        self.ident = gate_identity(self.port)

        # Step 2: preflight.
        self.mark(OK, f"The gate answers at {gate.url} (robot-gate {__version__}), cell {cell}.")
        pending = self.get_json("/v1/pending")
        if pending is None or pending.get("available") is not True:
            raise self.fail("Approvals are not available at this gate (the rcan package is not installed). "
                            'Install it: uv tool install --reinstall "robot-gate[robot]", then restart the gate.', 2)
        self.mark(OK, "Approvals are available (rcan is installed).")
        name = _clean(pending.get("cell_id"), 64)
        if name:
            self.robot = name
        # Pairing never disarms a robot by surprise (RS3-02).
        why, tier = self.motion_state()
        if why:
            raise self.refuse(why, "Nothing was started.")
        if _above_l0(tier):
            self.mark(NOTE, f"The cell is at {_clean(tier, 24)}. {DROPS_TO_L0_LINE}")
        if not close_loose_secrets(cell, PAIR_COMMAND, t, state_dir=self.pdir, stdin=t.inp, stdout=t.out,  # type: ignore[arg-type]
                                   ask=t.ask):
            self.said_end = True
            raise PairFailed(2)
        self.mark(OK, "The cell's secret folders and files are closed to other users.")
        link = self.ensure_link()
        self.link = link
        self.mark(OK, f"The phone link is on: https://{link['address']}:{link['port']}.")
        host = self.qr_host(link)
        port = int(link["port"])
        self.mark(OK, f"The pairing QR gives phones the address {host}:{port}.")
        if getattr(args, "text", False):
            self.mark(NOTE, TEXT_SCROLLBACK_LINE)

        # A phone already paired: ask before anything changes. A record made by an older gate is
        # not one (go-live asks for a pairing then), so it gets a note and no question.
        devices = (self.get_json("/v1/pair/devices") or {}).get("devices") or []
        phones = [device_state(d) for d in devices if _device_doc(d) and d.get("kind") == "phone"]
        if "paired" in phones:
            answer = t.ask(ALREADY_PAIRED_QUESTION).strip().lower()
            if answer not in ("y", "yes"):
                t.line("Nothing was changed.")
                t.line("Next: robot-gate go-live")
                self.said_end = True
                return 0
        elif OLD_RECORD in phones:
            self.mark(NOTE, OLD_PHONE_NOTE)

        # Step 3: the clear token.
        self.get_token()

        # Step 4 and 5: the QR, then wait for a phone.
        found = None
        n = pair_qr.modules(pair_qr.make_qr(_sample_link(host, port)))
        for round_no in range(FRESH_CODES + 1):
            self.wait_for_room(n)
            if round_no:
                # Before each fresh code: the same link, still answering as itself.
                chk = check_link(self.pdir, expect=self.link, resolve=False)
                if not chk.on:
                    raise self.not_itself(chk.problem, during=True) if chk.state == "not_itself" \
                        else self.link_stopped(chk.problem)
            pid, plink, expires_at_ms = self.begin(host, port, link["tls_sha256"])
            outcome = self.show_and_wait(pid, plink, expires_at_ms)
            plink = ""
            pl.close_pairing_window(self.pdir, pairing_id=pid)
            if outcome[0] == "phone":
                found = outcome
                break
            self.leave_screen()
            kind = outcome[0]
            if kind == "restarted":
                raise self.fail(RESTARTED_LINE)
            if kind == "replaced":
                raise self.fail("Another pairing started at this robot, so this one stopped. Nothing was enrolled.")
            if kind == "gate_down":
                raise self.fail("The gate stopped answering during pairing. Nothing was enrolled.", 1,
                                extra=["   Check the gate (robot-gate phone status), then run robot-gate phone pair again."])
            if kind == "link_stopped":
                raise self.link_stopped(outcome[1])
            if kind == "not_itself":
                raise self.not_itself(outcome[1], during=True)
            if kind == "no_enrollment":
                raise self.fail("A device used the pairing QR without an approver key. HearAura always sends one, so "
                                "it was not your phone. Nothing was enrolled.")
            if kind == "unknown_device":
                raise self.fail("A device used the pairing QR, but the gate did not answer clearly in time, so this "
                                "command cannot tell whether it was your phone. Nothing was enrolled.", 1,
                                extra=["   Check the gate (robot-gate phone status), then run robot-gate phone pair "
                                       "again."])
            if kind == "window_gone":
                self.mark(BAD, "The phone link was turned off or restarted during pairing, so this pairing QR no "
                               "longer works. Nothing was enrolled.")
            elif kind == "used":
                status, code = outcome[1], outcome[2]
                if code == "MATCH_CODE_CLIENT_REQUIRED":
                    self.mark(BAD, UPDATE_HEARAURA_LINE)
                elif status is None or status == 200:
                    self.mark(BAD, "A device used the pairing QR, but the gate does not list it. Nothing was enrolled.")
                else:
                    why = _clean(code, 40) or f"HTTP {status}"
                    self.mark(BAD, f"A device used the pairing QR, but the robot refused its request ({why}). "
                                   "Nothing was enrolled.")
                self.mark(NOTE, "If your phone did not scan this code, another device used it.")
            else:
                self.mark(NOTE, "The pairing QR ran out and no phone paired with it. It no longer works.")
            left = FRESH_CODES - round_no
            if not left:
                raise self.fail("No phone paired. Run robot-gate phone pair again when the phone is ready.")
            answer = t.ask(f"Press Enter for a fresh code ({left} left), or type q and Enter to stop: ")
            if answer.strip().lower() in ("q", "quit", "stop", "n", "no"):
                raise Stopped("q")
        assert found is not None
        self.leave_screen()  # the QR is gone before anything else is asked
        _kind, dev, enrollment = found
        label = _clean(dev.get("label"), 64) or "a phone with no name"
        self.mark(OK, f"A phone connected: {label}.")

        # Step 6 and 7: the match code, then enroll.
        return self.confirm_and_enroll(dev, enrollment)

    def not_itself(self, problem: str | None, *, during: bool = False) -> PairFailed:
        """The phone link does not answer as itself: no QR is shown (or the one shown is gone)."""
        tail = "Nothing was enrolled." if during else "No pairing QR was shown. Nothing was started."
        return self.fail(f"{NOT_ITSELF_SENTENCE}: {_clean(problem, 240) or 'it did not pass the checks'}. {tail}", 1,
                         extra=["   Check it with robot-gate phone status. robot-gate phone on --new-certificate "
                                "starts it again with a fresh certificate."])

    def link_stopped(self, problem: str | None) -> PairFailed:
        """The phone link stopped while this run used it (RS3-06): say so, and what it means for HOLD."""
        why = f" ({_clean(problem, 200)})" if problem else ""
        first, rest = LINK_STOPPED_LINE.split(". ", 1)
        return self.fail(f"{first}{why}. {rest} Nothing was enrolled.", 1,
                         extra=["   Run robot-gate phone status, then robot-gate phone pair again."])

    def no_gate(self, problem: str | None) -> PairFailed:
        """The link answers as itself, but a stop from a phone would not reach this gate: no QR."""
        return self.fail(f"{NO_GATE_SENTENCE}: {_clean(problem, 240) or 'it did not pass the checks'}. No pairing "
                         "QR was shown. Nothing was started.", 1,
                         extra=["   Check it with robot-gate phone status."])

    def ensure_link(self) -> dict[str, Any]:
        assert self.pdir is not None and self.cell is not None
        # 0.10.0: the camera turns on by itself (see auto_camera); pairing refused an armed robot
        # already, and auto_camera asks the gate again right before it writes.
        camera_arg = getattr(self.args, "camera", None)
        cam = auto_camera(self.cell, f"http://127.0.0.1:{self.port}", camera_arg)
        for ln in cam.lines:
            self.mark(OK if cam.camera_on and cam.action in ("turned_on", "kept") else NOTE, ln.strip())
        chk = check_link(self.pdir, gate_port=self.port)
        if chk.state == "not_itself":
            raise self.not_itself(chk.problem)
        if chk.state == "no_gate":
            raise self.no_gate(chk.problem)
        if chk.link is not None:
            # A running link passes frames only with --camera: start it again when that must change.
            want_flag = camera_in_gate_yaml(self.cell) if camera_arg is None else bool(camera_arg)
            if want_flag == unit_camera_flag() or (camera_arg is None and not want_flag):
                return chk.link
            if not (user_unit_dir() / UNIT_NAME).is_file():
                # Not this user's link service (phone serve in a terminal): never restarted here.
                self.mark(NOTE, "The running phone link was not started by robot-gate phone on, so it is left as it "
                          "is. Start it with --camera to pass camera frames." if want_flag
                          else "The running phone link was not started by robot-gate phone on, so it is left as it is.")
                return chk.link
            self.mark(NOTE, "The phone link starts again so it can pass camera frames." if want_flag
                      else "The phone link starts again without camera frames.")
        else:
            self.mark(NOTE, "The phone link is off. Turning it on now.")
        buf = _Lines()
        on_args = SimpleArgs(self.args, json=False, new_certificate=False)
        rc = globals()["cmd_on"](on_args, buf, stdin=self.term.inp, stdout=self.term.out, ask=self.term.ask)
        for ln in buf.lines():
            if not ln.startswith("Next:"):
                self.term.line(f"   {ln}")
        if rc != 0:
            raise self.fail("The phone link did not start, so no phone can reach this robot. Nothing was started.",
                            2 if rc == 2 else 1)
        chk = check_link(self.pdir, gate_port=self.port)
        if chk.state == "not_itself":
            raise self.not_itself(chk.problem)
        if chk.state == "no_gate":
            raise self.no_gate(chk.problem)
        if chk.link is None:
            raise self.fail("The phone link does not answer on its address. Nothing was started.", 1,
                            extra=[f"   See: journalctl --user -u {UNIT_NAME} -n 50"])
        return chk.link

    def qr_host(self, link: dict[str, Any]) -> str:
        """The address the QR gives phones. It must lead to the address the link listens on,
        which the link check already proved for the link's own address."""
        args = self.args
        try:
            host = qr_address(link, host=getattr(args, "host", None), ip=getattr(args, "ip", None))
        except pl.LinkSetupError as exc:
            raise self.fail(f"{exc}.", 2) from None
        low = host.lower()
        port = int(link["port"])
        bind = str(link.get("bind") or "")
        if len(_sample_link(low, port)) > pairing.PAIRING_LINK_MAX_LEN and not _is_ipv4(low):
            if not (_is_ipv4(bind) and not bind.startswith(("127.", "0."))):
                raise self.fail(f"The name {host} makes the pairing link longer than {pairing.PAIRING_LINK_MAX_LEN} "
                                "characters, and the phone link does not listen on an IPv4 address of the robot's "
                                "network. Pass --ip ADDRESS.", 2)
            self.mark(NOTE, f"The name {host} makes the pairing link too long, so the QR gives the address {bind}.")
            low = bind
        if _is_loopback(low) or low.startswith("0."):
            raise self.fail(f"The phone link gives phones the address {host}, which points a phone at itself. "
                            "Pass --ip ADDRESS or --host NAME with this computer's address on the robot's network.", 2)
        if low != str(link.get("address") or "").lower():
            reached = globals()["resolve_link_name"](low)
            if bind not in reached:
                where = f"it leads to {', '.join(reached)}" if reached else "it does not resolve here"
                raise self.fail(f"The address {host} does not lead to the phone link, which listens on {bind} "
                                f"({where}). No pairing QR was shown. Nothing was started.", 2)
        return low

    def wait_for_room(self, n: int) -> None:
        """Check the window size before a code is made, and say exactly what is needed."""
        while True:
            cols, rows = self.term.size()
            extra = self._extra_rows(cols)
            if pair_qr.fit_border(n, cols, rows, extra) is not None:
                return
            need_c, need_r = pair_qr.needed(n, self._extra_rows(max(cols, n + 2 * pair_qr.QUIET_MIN)))
            self.mark(NOTE, f"The window is too small for the pairing QR: it needs at least {need_c} columns and "
                            f"{need_r} rows, and it has {cols} columns and {rows} rows.")
            answer = self.term.ask("   Make it bigger or zoom out (Ctrl and minus), then press Enter. "
                                   "q and Enter stops: ")
            if answer.strip().lower() in ("q", "quit", "stop"):
                raise Stopped("q")

    def _extra_rows(self, cols: int) -> int:
        n = pair_qr.wrapped_rows(SCAN_LINE, cols) + 1  # the line under the QR, then the countdown
        if getattr(self.args, "text", False):
            n += pair_qr.wrapped_rows("x" * 160, cols)
        return n

    def begin(self, host: str, port: int, tls_sha256: str) -> tuple[str, str, int]:
        """Step 4: pair/begin at the gate, then the link's pairing window."""
        from . import pairing as pg

        assert self.pdir is not None
        try:
            status, doc = self.console("POST", "/v1/pair/begin", {
                "gate_url": f"https://{host}:{port}", "tls_sha256": tls_sha256, "require_match_code": True})
        except pl.ConsoleRequestFailed as exc:
            raise self.fail(f"The gate did not start a pairing: {_clean(exc, 200)}.") from None
        if status == 401:
            raise self.fail("The gate did not accept the clear token any more. Nothing was started.", 2)
        if status != 200:
            plain_words = code_sentence(doc.get("code"), self.cell)
            if plain_words:
                raise self.refuse(plain_words, "Nothing was started.")
            raise self.fail(f"The gate did not start a pairing (HTTP {status} {_clean(doc.get('code'), 40)}).")
        pid = doc.get("pairing_id")
        plink = doc.get("link")
        expires = doc.get("expires_at_ms")
        code = (doc.get("qr") or {}).get("one_time_code") if isinstance(doc.get("qr"), dict) else None
        secret = doc.get("secret")
        doc.clear()
        if not (isinstance(pid, str) and pl._DEVICE_ID.fullmatch(pid)):
            raise self.fail("The gate's pairing reply had no pairing id. Nothing was shown.")
        self.pairing_ids.append(pid)
        if not isinstance(plink, str) or not plink:
            raise self.fail("The gate made no pairing link for this address, so there is no QR to show. "
                            "Pass --ip ADDRESS to use this computer's LAN address.", 2)
        try:
            _prefix, rest = pair_qr.split_link(plink)
            parts = rest.split("/")
            ok = (len(parts) == 5 and parts[0] == pg.PAIRING_LINK_VERSION
                  and parts[1] == f"{host.upper()}:{port}" and parts[3] == pg.tls_pin_text(tls_sha256)
                  and isinstance(secret, str) and parts[2] == secret
                  and isinstance(code, str) and pg.derive_one_time_code(base64_b32(secret)) == code)
        except ValueError:
            ok = False
        secret = ""
        if not ok or not isinstance(expires, int) or isinstance(expires, bool):
            raise self.fail("The gate's pairing link does not carry this phone link's address and certificate. "
                            "Nothing was shown.")
        pl.write_pairing_window(self.pdir, pairing_id=pid, expires_at_ms=expires,
                                code_sha256=pg.one_time_code_sha256(code))
        code = ""
        # The QR is drawn only once this cell's own link says, through its own certificate, that
        # it holds the window (RS3-01).
        chk = check_link(self.pdir, expect=self.link, resolve=False)
        if not chk.on or chk.link is None or chk.link.get("pairing_open") is not True:
            pl.close_pairing_window(self.pdir, pairing_id=pid)
            if not chk.on:
                raise self.not_itself(chk.problem) if chk.state == "not_itself" else self.link_stopped(chk.problem)
            raise self.fail("The phone link did not open the pairing window, so a phone could not pair through it. "
                            "No pairing QR was shown. Nothing was enrolled.", 1,
                            extra=["   Check it with robot-gate phone status, then run robot-gate phone pair again."])
        return pid, plink, expires

    def show_and_wait(self, pid: str, plink: str, expires_at_ms: int) -> tuple[Any, ...]:
        """Draw the QR in the alternate screen with a countdown, and wait for the device whose
        record carries ``pid``. Returns ("phone", device, enrollment) or why not."""
        qr = globals()["make_pairing_qr"](plink)
        n = pair_qr.modules(qr)
        t = self.term
        self.enter_screen()
        state: dict[str, Any] = {"closed_at": None, "down_since": None, "no_enr_since": None}
        last_left = None
        next_poll = 0.0
        self.resized = True
        with t.echo(False):
            while True:
                left = int(expires_at_ms / 1000 - time.time())
                if self.resized:
                    self.resized = False
                    self.draw(qr, n, plink, max(left, 0))
                    last_left = left
                elif left != last_left and left >= 0:
                    t.write("\r\x1b[2K" + self._countdown(left, t.size()[0]))
                    last_left = left
                if time.monotonic() >= next_poll:
                    next_poll = time.monotonic() + POLL_S
                    got = self.poll(pid, expires_at_ms, state)
                    if got is not None:
                        return got
                if left < 0:
                    got = self.poll(pid, expires_at_ms, state, final=True)
                    return got if got is not None else ("expired",)
                try:
                    line = t.read_line(min(POLL_S, 1.0))
                except EOFError:
                    raise Stopped("the input ended") from None
                if line is not None and line.strip().lower() in ("q", "quit", "stop"):
                    raise Stopped("q")

    def _countdown(self, left: int, cols: int) -> str:
        m, s = divmod(max(left, 0), 60)
        long = f"This code works for {m}:{s:02d} more. q and Enter stops."
        return long if len(long) <= cols else f"{m}:{s:02d} left. q and Enter stops."

    def draw(self, qr: Any, n: int, plink: str, left: int) -> None:
        t = self.term
        cols, rows = t.size()
        extra = self._extra_rows(cols)
        q = pair_qr.fit_border(n, cols, rows, extra)
        t.write(pair_qr.RESET + pair_qr.CLEAR)
        if q is None:
            need_c, need_r = pair_qr.needed(n, self._extra_rows(max(cols, n + 2 * pair_qr.QUIET_MIN)))
            msg = (f"The window is too small for the pairing QR: it needs at least {need_c} columns and {need_r} "
                   f"rows, and it has {cols} columns and {rows} rows. Make it bigger or zoom out; the code comes "
                   "back by itself.")
            for ln in pair_qr.wrap(msg, cols):
                t.line(ln)
        else:
            for ln in pair_qr.render(pair_qr.matrix(qr, q), t.colors):
                t.line(ln)
            for ln in pair_qr.wrap(SCAN_LINE, cols):
                t.line(ln)
            if getattr(self.args, "text", False):
                for ln in pair_qr.wrap(plink, cols):
                    t.line(ln)
        t.write(self._countdown(left, cols))

    def poll(self, pid: str, expires_at_ms: int, state: dict[str, Any], *, final: bool = False) -> tuple[Any, ...] | None:
        """One look at the gate's device and enrollment lists, at the link, and at the link's
        window. A read that fails is "unknown" and never counts as evidence (RS3-03)."""
        assert self.pdir is not None
        now = time.monotonic()
        # The link, once a second: is it still this cell's own link, the same one as at the start?
        if now >= state.get("link_next", 0.0) or final:
            state["link_next"] = now + LINK_CHECK_S
            chk = check_link(self.pdir, expect=self.link, resolve=False)
            if chk.on:
                state["link_bad"] = 0
            else:
                state["link_bad"] = state.get("link_bad", 0) + 1
                if chk.state == "not_itself" and chk.problem and "another address or certificate" in chk.problem:
                    return ("not_itself", chk.problem)
                if state["link_bad"] >= 2 or final:
                    return ("link_stopped", chk.problem) if chk.state == "off" else ("not_itself", chk.problem)
        devs = self.get_json("/v1/pair/devices")
        if devs is None:
            if state["down_since"] is None:
                state["down_since"] = now
            if now - state["down_since"] >= GATE_DOWN_S or final:
                return ("restarted",) if self.gate_restarted() else ("gate_down",)
            return None
        state["down_since"] = None
        mine = [d for d in (devs.get("devices") or []) if _device_doc(d) and d.get("pairing_id") == pid]
        for d in mine:
            self.devices_seen.add(d["device_id"])
        live = [d for d in mine if not d.get("revoked")]
        if live:
            dev = live[0]
            enr_doc = self.get_json("/v1/pair/enrollments")
            if enr_doc is None:
                return ("unknown_device",) if final and state.get("no_enr_reads", 0) < 2 else None
            enrs = enr_doc.get("enrollments") or []
            entry = next((e for e in enrs if isinstance(e, dict) and e.get("pairing_id") == pid
                          and e.get("device_id") == dev["device_id"]), None)
            if entry is not None and entry.get("match_code_supported") is not False:
                return ("phone", dev, entry)
            # A good read that lists the device without its enrollment.
            state["no_enr_reads"] = state.get("no_enr_reads", 0) + 1
            if state["no_enr_since"] is None:
                state["no_enr_since"] = now
            if state["no_enr_reads"] >= 2 and (now - state["no_enr_since"] >= NO_ENROLLMENT_GRACE_S or final):
                return ("no_enrollment",)
            if final:
                return ("unknown_device",)
            return None
        if mine:
            return ("restarted",) if self.gate_restarted() else ("replaced",)
        window = pl.read_pairing_window(self.pdir)
        if window is not None and window.get("pairing_id") != pid:
            return ("replaced",)
        if window is None and (time.time() * 1000 < expires_at_ms - 1000 or final):
            # The window is gone before its time. Only the link's own record says a code went
            # to the gate; without it the link was turned off or restarted (RS3-06, V-01).
            fwd = pl.read_pair_forwarded(self.pdir, pid)
            if fwd is None:
                if time.time() * 1000 >= expires_at_ms - 1000:
                    return None  # it ran out by itself
                chk = check_link(self.pdir, expect=self.link, resolve=False)
                if chk.on:
                    return ("window_gone",)
                return ("not_itself", chk.problem) if chk.state == "not_itself" else ("link_stopped", chk.problem)
            if state["closed_at"] is None:
                state["closed_at"] = now
            if fwd["status"] is not None and fwd["status"] != 200:
                return ("restarted",) if self.gate_restarted() else ("used", fwd["status"], fwd["code"])
            # Forwarded, and the gate let it in (or has not answered yet): wait for the device.
            if now - state["closed_at"] >= USED_GRACE_S + (pl.Config.upstream_timeout if fwd["status"] is None else 0) \
                    or final:
                return ("restarted",) if self.gate_restarted() else ("used", fwd["status"], fwd["code"])
        return None

    def ask_code(self, deadline: float) -> str:
        t = self.term
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise _CodeTimeout
            t.write(CODE_PROMPT)
            try:
                line = t.read_line(remaining)
            except EOFError:
                raise Stopped("the input ended") from None
            if line is None:
                t.line("")
                raise _CodeTimeout
            # The typed digits do not stay on the screen (B3 red team F2b). They are useless
            # after this run anyway: each pairing has its own nonce.
            t.write(ERASE_PREVIOUS_LINE)
            if line.strip().lower() in ("q", "quit", "stop"):
                raise Stopped("q")
            digits = re.sub(r"\s", "", line)
            if re.fullmatch(r"[0-9]{6}", digits):
                return digits
            self.mark(BAD, "That is not 6 digits. Nothing was sent and no try was used.")

    def confirm_and_enroll(self, dev: dict[str, Any], enrollment: dict[str, Any]) -> int:
        t = self.term
        dev_id = dev["device_id"]
        pid = enrollment["pairing_id"]
        if enrollment.get("already_pinned") is True:
            t.line(ALREADY_PINNED_LINE)
        try:
            ttl = float(enrollment.get("expires_in_s") or 600)
        except (TypeError, ValueError):
            ttl = 600.0
        deadline = time.monotonic() + max(5.0, min(ttl, 600.0) - 2.0)
        pinned = enrollment.get("already_pinned") is True
        if not pinned:
            why, tier = self.motion_state()
            if why:
                raise self.refuse(why, "Nothing was enrolled.")
            if _above_l0(tier):
                self.ask_drop(tier)
        while True:
            try:
                code = self.ask_code(deadline)
            except _CodeTimeout:
                raise self.fail("No code was typed in time. Nothing was enrolled.") from None
            # Right before the enroll call, after the last prompt: the robot may have been armed
            # or put in full auto meanwhile. Read again after the drop question too, and for a key
            # already pinned as well: armed, full auto or no clear answer sends nothing.
            while True:
                why, tier = self.motion_state()
                if why:
                    code = ""
                    raise self.refuse(why, "Nothing was enrolled.")
                if not pinned and _above_l0(tier) and not self.asked_drop:
                    self.ask_drop(tier)
                    continue
                break
            try:
                with _signals_ignored():
                    status, doc = self.console("POST", "/v1/approvers/enroll", {
                        "pairing_id": pid, "match_code": code, "tier": "commission", "operator": "phone pair"},
                        timeout=15.0)
                    # Read inside the block: a stop that lands right after the reply cannot make
                    # the last sentence say "Nothing was enrolled" (RS3-07).
                    if status == 200 and doc.get("enrolled") is True:
                        self.enrolled = True
                        self.enrolled_device = dev_id
                        self.enrolled_pid = pid
            except pl.ConsoleRequestFailed as exc:
                raise self.fail(f"The gate did not answer the enrollment ({_clean(exc, 120)}), so this command "
                                "cannot tell whether it took the code. No more codes are sent, and this run's "
                                "device is removed.", extra=["   Run robot-gate phone status, then robot-gate phone pair again."]) from None
            code = ""
            err = _clean(doc.get("code"), 40)
            if self.enrolled:
                break
            if status == 409 and err == "MATCH_CODE_MISMATCH":
                left = doc.get("attempts_left")
                if isinstance(left, int) and not isinstance(left, bool) and left > 0:
                    self.mark(BAD, f"That code does not match. {left} {'try' if left == 1 else 'tries'} left.")
                    continue
                raise self.fail(NO_MATCH_LINE)
            if status == 409 and err == "ENROLLMENT_LOCKED":
                raise self.fail(NO_MATCH_LINE)
            if status == 404:
                if self.gate_restarted():
                    raise self.fail(RESTARTED_LINE)
                raise self.fail("The robot no longer holds this pairing: it ran out or was cancelled. Nothing was "
                                "enrolled. Run robot-gate phone pair again.")
            if status == 401:
                raise self.fail("The gate did not accept the clear token any more. Nothing was enrolled.", 1,
                                extra=["   Run robot-gate phone pair again."])
            plain_words = code_sentence(err, self.cell)
            if plain_words:
                raise self.refuse(plain_words, "Nothing was enrolled.")
            why = _clean(doc.get("reason") or doc.get("detail") or err or f"HTTP {status}", 200)
            raise self.fail(f"The robot did not enroll this phone: {why}. Nothing was enrolled.")

        # Step 7: confirm with GETs that the gate now treats this device as a full approver's, and
        # that its signed approver list holds this pairing's principal with this key (RS3-15).
        already = doc.get("already_pinned") is True
        devs = (self.get_json("/v1/pair/devices") or {}).get("devices") or []
        rec = next((d for d in devs if _device_doc(d) and d["device_id"] == dev_id), None)
        pend = self.get_json("/v1/pending") or {}
        full = rec is not None and not rec.get("revoked") and rec.get("provisional") is False and bool(rec.get("principal_id"))
        if not (full and self.approver_listed(doc, enrollment)):
            raise self.fail("The gate answered that the phone was enrolled, but its device list or approver list "
                            "does not show it yet.", 1, extra=["   Run robot-gate phone status to see what the gate holds."])
        if already:
            self.mark(OK, "Enrolled. This phone can approve again.")
        else:
            tier = str(doc.get("trust_level") or pend.get("trust_tier") or "")
            mode = str(doc.get("mode") or "")
            if tier.startswith("L0") and mode != "armed":
                where = "The cell is at L0, disarmed."
            else:
                where = f"The cell is at {_clean(tier, 24) or 'an unknown level'}, {'armed' if mode == 'armed' else 'disarmed'}."
            self.mark(OK, f"Enrolled. This phone can approve on {self.robot}. {where}")
        self.say_if_link_down()
        t.line(_hold_line(self.cell))
        t.line("Next: robot-gate go-live")
        self.said_end = True
        return 0

    def say_if_link_down(self) -> None:
        """After a good enrollment, check the phone link once (GET only). When phones cannot reach
        the robot through it, say so. The device just enrolled is kept."""
        if self.pdir is None:
            return
        try:
            chk = check_link(self.pdir, gate_port=self.port)
        except Exception:  # noqa: BLE001 - a check after the enrollment never undoes it
            return
        if chk.on:
            return
        if chk.state == "off":
            self.mark(BAD, LINK_STOPPED_LINE)
        elif chk.state == "no_gate":
            self.mark(BAD, f"{NO_GATE_SENTENCE}: {_clean(chk.problem, 240)}. Phones cannot use their HOLD button "
                           "on this robot through it.")
        else:
            self.mark(BAD, f"{NOT_ITSELF_SENTENCE}: {_clean(chk.problem, 240)}. Phones may not reach this robot, "
                           "including their HOLD button.")
        self.term.line("   Check it with robot-gate phone status.")

    def approver_listed(self, reply: dict[str, Any], enrollment: dict[str, Any]) -> bool:
        """True when GET /v1/ready's approver list (read from the signed ROBOT.md) holds the
        principal the gate enrolled, with the first 8 characters of this enrollment's key
        fingerprint."""
        principal = reply.get("principal_id") or enrollment.get("principal_id")
        fp = str(reply.get("fingerprint") or enrollment.get("fingerprint") or "").lower()
        if not isinstance(principal, str) or not principal or len(fp) < 8:
            return False
        short = f"{fp[0:4]} {fp[4:8]}"
        ready = self.get_json("/v1/ready") or {}
        approvers = ready.get("approvers") if isinstance(ready.get("approvers"), dict) else {}
        listed = approvers.get("list") if isinstance(approvers.get("list"), list) else []
        return any(isinstance(a, dict) and a.get("principal_id") == principal
                   and str(a.get("fingerprint_short") or "").lower() == short for a in listed)

    # -- the end, however it comes --

    def finish(self, why: str | None) -> None:
        """Leave the alternate screen, close this run's pairing windows, and revoke every device
        that used one of this run's codes and was not enrolled. Runs on every way out."""
        with _signals_ignored():
            self.leave_screen()
            if why is not None and not self.said_end:
                self.term.line("")
                if self.enrolled:
                    self.mark(NOTE, f"{why} The phone was enrolled before that. Run robot-gate phone status.")
                else:
                    self.mark(NOTE, f"{why} Nothing was enrolled.")
            if self.pdir is not None:
                for pid in self.pairing_ids:
                    with contextlib.suppress(OSError, ValueError):
                        pl.close_pairing_window(self.pdir, pairing_id=pid)
            try:
                cancel_revoked = self._cancel_sessions()
            except Exception:  # noqa: BLE001 - the revoke below still runs, and its result is read back
                cancel_revoked = set()
            try:
                revoked, failed, unproven = self._sweep(cancel_revoked)
            except Exception as exc:  # noqa: BLE001 - say what is left instead of stopping here
                revoked, unproven = [], []
                failed = [(d, type(exc).__name__) for d in sorted(self.devices_seen - {self.enrolled_device or ""})]
            if revoked:
                ids = ", ".join(revoked)
                if len(revoked) == 1:
                    self.mark(OK, f"The device that used this run's pairing QR ({ids}) can no longer reach the robot.")
                else:
                    self.mark(OK, f"The devices that used this run's pairing QR ({ids}) can no longer reach the robot.")
            for dev, reason in failed:
                self.mark(BAD, f"The gate still trusts {dev}: the revoke did not go through ({reason}).")
                self.term.line(f"   When the gate answers, run: robot-gate phone remove {dev}")
            for dev in unproven:
                self.mark(BAD, f"The gate answered that {dev} was revoked, but its device list did not show it, so this "
                               "command cannot say that the device is shut out.")
                self.term.line(f"   When the gate answers, run: robot-gate phone remove {dev}")
            if self.token is not None:
                self.token.clear()

    def _cancel_sessions(self) -> set[str]:
        """End this run's pairing sessions at the gate too (POST /v1/pair/cancel), so a code
        from this run's QR stops working everywhere, not only at the phone link. The gate also
        revokes the provisional device of each session it ends; their ids are returned. A 404
        means this gate has no such route: the window is closed, the session runs out by itself
        within 2 minutes, and :meth:`_sweep` revokes the device."""
        gone: set[str] = set()
        if not self.pairing_ids or self.token is None or not self.token.get():
            return gone
        for pid in self.pairing_ids:
            if pid == self.enrolled_pid:
                continue
            try:
                status, doc = self.console("POST", "/v1/pair/cancel", {"pairing_id": pid}, timeout=5.0)
            except pl.ConsoleRequestFailed as exc:
                self.mark(NOTE, f"The gate did not end this run's pairing session ({_clean(exc, 120)}). It ends by "
                                "itself within 2 minutes.")
                continue
            if status == 200:
                listed = doc.get("revoked") if isinstance(doc.get("revoked"), list) else []
                gone.update(d for d in listed if isinstance(d, str) and pl._DEVICE_ID.fullmatch(d))
            elif status != 404:
                self.mark(NOTE, f"The gate did not end this run's pairing session (HTTP {status} "
                                f"{_clean(doc.get('code'), 40)}). It ends by itself within 2 minutes.".replace(" )", ")"))
        return gone

    def _run_devices(self) -> dict[str, dict[str, Any]] | None:
        """This run's devices in the gate's device list (by id), or None when the list cannot be
        read."""
        devs = self.get_json("/v1/pair/devices")
        if devs is None or not isinstance(devs.get("devices"), list):
            return None
        return {d["device_id"]: d for d in devs["devices"]
                if _device_doc(d) and d.get("pairing_id") in self.pairing_ids}

    def _sweep(self, cancel_revoked: set[str]) -> tuple[list[str], list[tuple[str, str]], list[str]]:
        """Revoke every device that used one of this run's codes and was not enrolled, then read
        the gate's device list back. Returns (shown revoked by the list, not revoked with why,
        revoked by the gate's answer but not shown by a list read). A device is reported shut
        out only when a read of the gate's device list shows it revoked."""
        if not self.pairing_ids or self.token is None or not self.token.get():
            return [], [], []
        mine = self._run_devices()
        targets = set(self.devices_seen) | set(cancel_revoked) | set(mine or {})
        targets.discard(self.enrolled_device or "")
        answered = set(cancel_revoked)  # the gate answered that these are revoked
        why_not: dict[str, str] = {}
        unknown: set[str] = set()
        for dev in sorted(targets):
            if mine is not None and mine.get(dev, {}).get("revoked") is True:
                continue
            try:
                status, doc = self.console("POST", "/v1/pair/revoke",
                                           {"device_id": dev, "reason": "phone_pair_not_enrolled"}, timeout=5.0)
            except pl.ConsoleRequestFailed as exc:
                why_not[dev] = _clean(exc, 120)
                continue
            if status == 200:
                answered.add(dev)
            elif status == 404:
                unknown.add(dev)  # the gate does not know this device, so its bearer reaches nothing
            else:
                why_not[dev] = f"HTTP {status} {_clean(doc.get('code'), 40)}".strip()
        shown = {d for d, rec in (mine or {}).items() if rec.get("revoked") is True}
        if targets - shown - unknown:
            again = self._run_devices()  # the proof is the gate's own list, read after every call
            if again is not None:
                mine = again
                shown = {d for d, rec in mine.items() if rec.get("revoked") is True}
        revoked = sorted(targets & shown)
        failed: list[tuple[str, str]] = []
        unproven: list[str] = []
        for dev in sorted(targets - shown):
            if dev in why_not and dev not in answered:
                failed.append((dev, why_not[dev]))
            elif dev in answered:
                unproven.append(dev)
            elif dev in unknown and (mine is None or dev not in mine):
                continue
            else:
                failed.append((dev, "the gate's device list still shows it"))
        return revoked, failed, unproven


class SimpleArgs:
    """A copy of an argparse namespace with some members changed."""

    def __init__(self, base: Any, **changes: Any) -> None:
        self.__dict__.update(getattr(base, "__dict__", {}))
        self.__dict__.update(changes)

    def __getattr__(self, name: str) -> Any:
        return None


class _Lines:
    """A text stream that keeps what is written, for output shown indented."""

    def __init__(self) -> None:
        self.text = ""

    def write(self, s: str) -> int:
        self.text += s
        return len(s)

    def flush(self) -> None:
        pass

    def lines(self) -> list[str]:
        return [ln for ln in self.text.splitlines() if ln.strip()]


def base64_b32(text: str) -> bytes:
    import base64

    return base64.b32decode(text + "=" * (-len(text) % 8))


def _is_ipv4(text: str) -> bool:
    try:
        return ipaddress.ip_address(text).version == 4
    except ValueError:
        return False


def _sample_link(host: str, port: int) -> str:
    """A link of the same length as the real one for this address (for the window size check
    before a code exists). It holds no secret."""
    filler = "A" * 26
    return f"{pair_qr.PREFIX}2/{host.upper()}:{port}/{filler}/{filler}/{filler}"


def make_pairing_qr(link: str) -> Any:
    """The QR for a pairing link (tests watch this one call)."""
    return pair_qr.make_qr(link)


@contextlib.contextmanager
def _pair_signals(run: _PairRun):
    """While inside: SIGTERM, SIGHUP and SIGQUIT (Ctrl-\\) stop the run like Ctrl-C, so every
    cleanup step runs; Ctrl-Z (SIGTSTP) and SIGTTOU are ignored, so the run is never left stopped
    with the QR up and the window open (RS3-04); a window size change asks for a redraw."""
    if not _main_thread():
        yield
        return

    def stop(signum: int, _frame: Any) -> None:
        for s in _signals("SIGHUP", "SIGTERM", "SIGQUIT"):
            with contextlib.suppress(OSError, ValueError):
                signal.signal(s, signal.SIG_IGN)  # one is enough; the cleanup must not be cut short
        # A hung-up terminal makes the writes fail, and PairTerminal then drops them; a SIGHUP
        # sent by hand leaves the terminal working, so the screen is still put back.
        names = {getattr(signal, "SIGHUP", None): "SIGHUP", getattr(signal, "SIGQUIT", None): "SIGQUIT"}
        raise Stopped(names.get(signum, "SIGTERM"))

    def winch(_signum: int, _frame: Any) -> None:
        run.resized = True

    old: dict[int, Any] = {}
    handlers = [(s, stop) for s in _signals("SIGHUP", "SIGTERM", "SIGQUIT")]
    handlers += [(s, signal.SIG_IGN) for s in _signals("SIGTSTP", "SIGTTOU")]
    handlers += [(s, winch) for s in _signals("SIGWINCH")]
    for s, h in handlers:
        with contextlib.suppress(OSError, ValueError, AttributeError):
            old[s] = signal.signal(s, h)
    try:
        yield
    finally:
        for s, h in old.items():
            with contextlib.suppress(OSError, ValueError):
                signal.signal(s, h)


_STOP_WORDS = {
    "q": "Stopped.",
    "SIGTERM": "Stopped by SIGTERM.",
    "SIGHUP": "Stopped: the terminal hung up (SIGHUP).",
    "SIGQUIT": "Stopped by Ctrl-\\ (SIGQUIT).",
    "the input ended": "Stopped: the input ended.",
}


def cmd_pair(args: Any, out: TextIO | None = None, *, stdin: Any = None, stdout: Any = None,
             env: dict[str, str] | None = None, term: PairTerminal | None = None) -> int:
    """`robot-gate phone pair`: pair a phone and make it an approver (SPEC-PAIRING 3.4).

    A person at the robot only. The clear token is read by this process, proved with
    ``GET /v1/console/tls`` before anything is drawn, and never printed, logged, put in argv
    or in the environment. However the run ends (enrolled, three wrong codes, q, Ctrl-C,
    SIGTERM, SIGHUP, a closed terminal, a timeout, a gate restart, an error), it leaves the
    alternate screen, closes the link's pairing window, and revokes every device that used one
    of its codes and was not enrolled."""
    env = dict(os.environ) if env is None else env
    if term is None:
        term = PairTerminal(stdin if stdin is not None else sys.stdin,
                            stdout if stdout is not None else (out if out is not None else sys.stdout), env)
    refusal = person_only(PAIR_COMMAND, stdin=term.inp, stdout=term.out, env=env)
    if refusal:
        term.line(refusal)
        return 2
    globals()["limit_core_dumps"]()
    run = _PairRun(args, term)
    why: str | None = None
    with _pair_signals(run):
        try:
            return run.main()
        except PairFailed as exc:
            return exc.code
        except Stopped as exc:
            why = _STOP_WORDS.get(exc.why, "Stopped.")
            return 1
        except KeyboardInterrupt:
            why = "Stopped (Ctrl-C)."
            return 1
        except Exception as exc:  # noqa: BLE001 - every way out runs the cleanup below
            why = f"{PAIR_COMMAND} stopped on an unexpected error ({type(exc).__name__})."
            return 1
        finally:
            run.finish(why)
