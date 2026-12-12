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

import getpass
import hashlib
import json
import os
import re
import shlex
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, TextIO

from . import __version__
from . import phone_link as pl
from .device_auth import DEVICE_BEARERS_REL

UNIT_NAME = "robot-gate-phone.service"
#: The gate's own user unit, written by `robot-gate install-systemd --user-unit`.
GATE_UNIT_NAME = "robot-gate.service"
DEFAULT_GATE_PORT = pl.DEFAULT_UPSTREAM_PORT
HOLD_LINE = "Software HOLD (0 PL/SIL). Use the red E-stop for emergencies."
ARMED_SENTENCE = "The robot is armed. Disarm it or press HOLD first."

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
    return _svc("systemctl", "--user", "is-active", unit).stdout.strip() == "active"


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


def fetch_json(url: str, *, timeout: float = 2.5) -> tuple[dict[str, Any] | None, str | None]:
    """GET ``url`` and parse a JSON object; (data, None) or (None, why)."""
    req = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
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


def gate_motion(gate_url: str) -> tuple[bool | None, bool | None]:
    """(armed, full_auto) as the running gate reports them; None where it does not answer.

    Reads GET /v1/ready when the gate has it, else GET /v1/health (mode) and
    GET /v1/autonomy/full-auto. GET only."""
    ready, _err = fetch_json(f"{gate_url}/v1/ready")
    if ready is not None and isinstance(ready.get("mode"), str):
        return ready.get("mode") == "armed", ready.get("full_auto") is True
    health, _err = fetch_json(f"{gate_url}/v1/health")
    armed = None if health is None else health.get("mode") == "armed"
    fa_doc, _err = fetch_json(f"{gate_url}/v1/autonomy/full-auto")
    full_auto = None if fa_doc is None else fa_doc.get("full_auto_on") is True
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


def robot_gate_executable() -> str:
    """The absolute path of the installed ``robot-gate`` command for a unit's ExecStart
    (``shutil.which``). Raises pl.LinkSetupError when it is missing or lives in uv's cache."""
    found = shutil.which("robot-gate")
    if not found:
        raise pl.LinkSetupError(
            "robot-gate is not on this computer's PATH, so a service could not start it. "
            'Install it with: uv tool install "robot-gate[robot]"'
        )
    path = Path(found).absolute()
    if in_uv_cache(path):
        raise pl.LinkSetupError(UV_CACHE_SENTENCE)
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
               state_dir: Path | None = None, bearers_file: Path | None = None) -> list[str]:
    """``robot-gate phone serve ...`` as a list; ``exe`` is the robot-gate command itself."""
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
    return argv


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
                "output), so it was not run.")
    marker = problem.split(":", 1)[1]
    return (f"{command} is a step for a person at the robot and this looks like an AI agent session "
            f"({marker} is set), so it was not run.")


# --- Secret folders and files ---------------------------------------------------------------


@dataclass(frozen=True)
class LooseSecret:
    path: Path
    kind: str  # "folder" or "file"
    mode: int
    forbidden: int  # the mode bits that must go

    @property
    def target_mode(self) -> int:
        return self.mode & ~self.forbidden

    def chmod_line(self) -> str:
        how = "go-w" if self.forbidden == 0o022 else ("700" if self.kind == "folder" else "600")
        return f"chmod {how} {shlex.quote(str(self.path))}"


def _gate_config(cell: Path) -> Any:
    try:
        from .gate import GateConfig

        return GateConfig.load(Path(cell) / "gate.yaml")
    except Exception:  # noqa: BLE001 - no or bad gate.yaml: the default folders are still checked
        return None


def loose_secrets(cell: Path, *, state_dir: Path | None = None) -> list[LooseSecret]:
    """Every secret folder and file of the cell that group or others can reach: the gate's
    (``secret_modes.loose_secret_paths``) and the phone link's own folder and key."""
    from .secret_modes import loose_secret_paths

    cell = Path(cell)
    out: list[LooseSecret] = []
    seen: set[Path] = set()
    for lp in loose_secret_paths(cell, _gate_config(cell)):
        if lp.kind == "file":
            forbidden = 0o077
        else:
            forbidden = 0o077 if lp.fix.startswith("chmod 700") else 0o022
        if lp.path not in seen:
            seen.add(lp.path)
            out.append(LooseSecret(lp.path, lp.kind, lp.mode, forbidden))
    sdir = state_dir if state_dir is not None else pl.phone_dir(cell)
    for path, kind in ((sdir, "folder"), (sdir / pl.KEY_NAME, "file")):
        if path in seen:
            continue
        try:
            st = path.lstat()
        except OSError:
            continue
        if kind == "folder" and not stat.S_ISDIR(st.st_mode):
            continue
        if kind == "file" and not stat.S_ISREG(st.st_mode):
            continue
        mode = stat.S_IMODE(st.st_mode)
        if mode & 0o077:
            seen.add(path)
            out.append(LooseSecret(path, kind, mode, 0o077))
    return out


def close_loose_secrets(cell: Path, command: str, out: TextIO, *, state_dir: Path | None = None,
                        stdin: TextIO | None = None, stdout: TextIO | None = None,
                        ask: Callable[[str], str] | None = None) -> bool:
    """Refuse while a secret folder or file of the cell is open to group or others.

    With a terminal it offers to close each one ("Close it now? [Y/n]"); closing only ever takes
    bits away (the group and other bits, or group and other write on ``.robot-gate``). Without a
    terminal, or when the person says no, it prints the exact chmod line. True when nothing is
    left open."""
    loose = loose_secrets(cell, state_dir=state_dir)
    if not loose:
        return True
    tty = _is_tty(stdin if stdin is not None else sys.stdin) and _is_tty(stdout if stdout is not None else out)
    ask = ask or input
    left: list[LooseSecret] = []
    for item in loose:
        out.write(f"{command}: the secret {item.kind} {item.path} is open to group or others "
                  f"(mode {item.mode:04o}).\n")
        out.flush()
        if tty:
            answer = (ask("Close it now? [Y/n] ") or "").strip().lower()
            if answer in ("", "y", "yes"):
                try:
                    os.chmod(item.path, item.target_mode)
                except OSError as exc:
                    out.write(f"Could not change it ({type(exc).__name__}).\n")
                    left.append(item)
                    continue
                out.write(f"Closed: {item.path} is now mode {item.target_mode:04o}.\n")
                continue
        left.append(item)
    if left:
        out.write("Close " + ("it" if len(left) == 1 else "them") + " first, then run this again:\n")
        for item in left:
            out.write(f"  {item.chmod_line()}\n")
        out.flush()
        return False
    return True


# --- Clear token use ------------------------------------------------------------------------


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


def running_link(state_dir: Path, *, timeout: float = 2.0) -> dict[str, Any] | None:
    """The phone link that is running now: listen.json's bind, port and address, and
    ``tls_sha256`` hashed from the certificate it presents (SPEC-PAIRING 2.4: the QR's TLS comes
    from the running link, not from listen.json). None when it does not answer hello."""
    info = pl.read_listen_info(state_dir)
    if info is None:
        return None
    pin, status, doc = link_get(info, timeout=timeout)
    if pin is None or status != 200 or not isinstance(doc, dict) or doc.get("schema") != pl.HELLO_SCHEMA:
        return None
    return {"address": info.get("address"), "bind": info.get("bind"), "port": info.get("port"),
            "tls_sha256": pin, "listen_tls_sha256": info.get("tls_sha256"),
            "pairing_open": bool(doc.get("pairing_open"))}


def qr_address(link: dict[str, Any], *, host: str | None = None, ip: str | None = None,
               lan_ip: str | None = None) -> str:
    """The HOST the pairing QR carries (SPEC-PAIRING 2.4, 3.1): ``--ip`` forces an address,
    ``--host`` a name; else the address the link gives phones (``<hostname>.local`` when it
    answers by mDNS). A name that does not fit the link's alphabet falls back to the IPv4
    address the link listens on (or ``lan_ip``)."""
    if ip:
        return pl.pick_address(ip=ip)  # type: ignore[return-value]
    for cand in (host, link.get("address")):
        if isinstance(cand, str) and cand and pl.link_host_ok(cand):
            return cand.lower()
    for cand in (link.get("bind"), lan_ip):
        if isinstance(cand, str) and cand not in ("0.0.0.0", "127.0.0.1") and pl.link_host_ok(cand):
            return cand
    raise pl.LinkSetupError("the phone link has no address that fits a pairing code; pass --ip ADDRESS")


def _clean(text: Any, n: int = 64) -> str:
    return re.sub(r"[^\x20-\x7e]", "", str(text or ""))[:n]


def gate_facts(gate_url: str) -> dict[str, Any]:
    """Public facts from the running gate: health, paired devices, approver count (GET only)."""
    health, herr = fetch_json(f"{gate_url}/v1/health")
    devices_doc, derr = fetch_json(f"{gate_url}/v1/pair/devices") if health else (None, herr)
    pending, perr = fetch_json(f"{gate_url}/v1/pending") if health else (None, herr)
    devices = []
    for d in (devices_doc or {}).get("devices") or []:
        if isinstance(d, dict):
            devices.append({
                "device_id": _clean(d.get("device_id")),
                "label": _clean(d.get("label")),
                "kind": _clean(d.get("kind"), 16),
                "issued_at_utc": _clean(d.get("issued_at_utc"), 32),
                "revoked": bool(d.get("revoked")),
            })
    approvers = (pending or {}).get("approvers")
    return {
        "gate_url": gate_url,
        "gate_ok": bool(health and health.get("ok")),
        "gate_error": herr,
        "gate_version": _clean((health or {}).get("version"), 32) or None,
        "workspace": (health or {}).get("workspace"),
        "devices": devices,
        "devices_error": derr if health else None,
        "phones_paired": sum(1 for d in devices if d["kind"] == "phone" and not d["revoked"]),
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
    if gate.health is None:
        out.write(f"robot-gate phone serve: no gate answers at {gate.url} yet; phones get 502 until it does.\n")
    try:
        loose = loose_secrets(cell, state_dir=Path(sdir).expanduser().resolve() if sdir else None)
    except OSError:
        loose = []
    for item in loose:  # serve only warns in this release; phone on refuses
        out.write(f"robot-gate phone serve: warning: the secret {item.kind} {item.path} is open to group or "
                  f"others. Close it: {item.chmod_line()}\n")
    kw: dict[str, Any] = {}
    if person is not None:
        kw["person_surfaces"] = person
    if model is not None:
        kw["model_surfaces"] = model
    cfg = pl.Config(
        cell_dir=cell, state_dir=Path(sdir).expanduser().resolve() if sdir else None,
        bearers_file=Path(bfile).expanduser().resolve() if bfile else None,
        bind=getattr(args, "bind", None) or pl.DEFAULT_BIND, port=int(getattr(args, "port", None) or pl.DEFAULT_PORT),
        upstream_port=gate.port, gate_uid=gate_uid, host_name=getattr(args, "host", None), ip=getattr(args, "ip", None),
        pose_names=tuple(getattr(args, "pose", None) or ()) or None, **kw,
    )
    return pl.run_link(cfg, out=out)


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
    except pl.LinkSetupError as exc:
        return _setup_fail(str(exc), as_json, out)
    if gate.health is None or gate.listener == "other":
        return _setup_fail(f"no gate answers at {gate.url} ({gate.error}). The phone link stands in front of a "
                           "running gate; this command does not start one.", as_json, out,
                           next_step="start the gate (robot-gate install-systemd --user-unit --dir <cell> --now), "
                                     "then run robot-gate phone on",
                           code=1)
    cell = resolve_cell_dir(getattr(args, "dir", None), gate.trusted_health)
    ws = gate.health.get("workspace")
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
    except pl.LinkSetupError as exc:
        return _setup_fail(str(exc), as_json, out)
    host, ip = getattr(args, "host", None), getattr(args, "ip", None)
    new_cert = bool(getattr(args, "new_certificate", False))
    had_cert = (pdir / pl.CERT_NAME).exists()
    try:
        names = [pl.mdns_name(), *(n for n in (host, ip, lan_ip, bind_addr) if n)]
        _cert, _key, pin, created = pl.ensure_link_cert(pdir, names=names, new=new_cert)
    except pl.LinkSetupError as exc:
        return _setup_fail(str(exc), as_json, out)
    except (OSError, ValueError) as exc:
        return _setup_fail(f"could not make the phone link's certificate in {pdir}: {exc}", as_json, out)
    replaced = created and had_cert
    extra_dirs = dict(state_dir=pdir if sdir_arg else None,
                      bearers_file=bearers_file_for(cell, bfile_arg) if bfile_arg else None)
    serve_line = " ".join(shlex.quote(a) for a in serve_argv(
        exe="robot-gate", cell=cell, gate_port=gate.port, port=port, bind=bind, host=host, ip=ip,
        surfaces=person, model_surfaces=model, **extra_dirs))

    if not user_manager_running():
        payload = {"ok": False, "link": "off", "reason": "no systemd user manager", "tls_sha256": pin,
                   "serve": serve_line, "next": serve_line}
        lines = ["This computer has no systemd user manager, so the phone link cannot run as a service here.",
                 "Run it yourself in a terminal and keep that terminal open:",
                 f"  {serve_line}",
                 HOLD_LINE,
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
    try:
        changed = write_unit_file(unit_path, text)
    except OSError as exc:
        return _setup_fail(f"could not write {unit_path}: {exc}", as_json, out)
    if changed:
        _svc("systemctl", "--user", "daemon-reload")
    must_start = changed or replaced or not unit_active()
    if must_start:
        others = [h for h in port_holders(port, addresses={bind_addr}) if h.get("unit") != UNIT_NAME]
        if others:
            holder = describe_holder(others[0])
            nxt = (f"systemctl --user disable --now {others[0]['unit']}, then robot-gate phone on"
                   if others[0].get("unit") else f"stop {holder.split(' (')[0]}, then robot-gate phone on")
            return _setup_fail(f"port {port} is taken by {holder}, so the phone link cannot listen there. "
                               "Stop that process, or pass --port.", as_json, out, next_step=nxt, code=1)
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
    user = getpass.getuser()
    linger = linger_enabled(user)
    url = f"https://{info.get('address')}:{info.get('port')}"
    payload = {
        "ok": True, "link": "on", "address": info.get("address"), "port": info.get("port"), "url": url,
        "bind": info.get("bind"), "tls_sha256": info.get("tls_sha256"), "certificate_created": created,
        "certificate_replaced": replaced, "unit": str(unit_path), "unit_changed": changed, "gate_unit": gate_unit,
        "linger": linger, "next": "robot-gate phone pair",
    }
    cert_note = "  (new)" if created and not replaced else ""
    lines = [
        "Phone link on.",
        f"  Address:     {url}",
        f"  Certificate: {pl.grouped(str(info.get('tls_sha256')))}{cert_note}",
    ]
    if replaced:
        lines.append("  This is a new certificate: every phone must pair again (robot-gate phone pair).")
    lines.append(f"  Service:     {UNIT_NAME} (systemd user unit"
                 + (f", starts and stops with {gate_unit})" if gate_unit else ")"))
    lines += linger_lines("the phone link", user, linger)
    lines += [HOLD_LINE, "Next: robot-gate phone pair"]
    _emit(payload, lines, as_json, out)
    return 0


def cmd_off(args: Any, out: TextIO | None = None) -> int:
    out = out or sys.stdout
    as_json = bool(getattr(args, "json", False))
    try:
        gate = _probe(args)
    except pl.LinkSetupError as exc:
        return _setup_fail(str(exc), as_json, out)
    if gate.health is not None:
        armed, full_auto = gate_motion(gate.url)
        if armed or full_auto:
            payload = {"ok": False, "error": ARMED_SENTENCE, "armed": armed, "full_auto": full_auto,
                       "next": "robot-gate phone off (once the robot is disarmed)"}
            _emit(payload, [ARMED_SENTENCE, "Next: robot-gate phone off (once the robot is disarmed)"], as_json, out)
            return 1
    if not user_manager_running():
        return _setup_fail("this computer has no systemd user manager. If you started the link with "
                           "robot-gate phone serve, press Ctrl-C in that terminal.", as_json, out)
    r = _svc("systemctl", "--user", "disable", "--now", UNIT_NAME)
    if r.returncode != 0:
        why = _clean((r.stderr or r.stdout).strip(), 200)
        return _setup_fail(f"systemctl --user disable --now {UNIT_NAME} failed: {why}", as_json, out, code=1)
    cell = resolve_cell_dir(getattr(args, "dir", None), gate.trusted_health)
    pdir = state_dir_for(cell, getattr(args, "state_dir", None))
    try:
        (pdir / pl.LISTEN_NAME).unlink()
    except OSError:
        pass
    pl.close_pairing_window(pdir)
    payload = {"ok": True, "link": "off", "certificate_kept": True, "next": "robot-gate phone on"}
    lines = ["Phone link off. Phones can no longer reach this robot, including their HOLD button.",
             "Use the red E-stop for emergencies. The gate itself was not touched and keeps running for this computer.",
             "The certificate is kept, so paired phones work again after robot-gate phone on.",
             "Next: robot-gate phone on (when phones should reach this robot again)"]
    _emit(payload, lines, as_json, out)
    return 0


def link_state(cell: Path, state_dir: Path | None = None) -> dict[str, Any]:
    """Whether the link is on, from the service manager, listen.json and a hello probe."""
    pdir = state_dir if state_dir is not None else pl.phone_dir(cell)
    info = pl.read_listen_info(pdir)
    manager = user_manager_running()
    active = unit_active() if manager else None
    hello = hello_probe(info) if info else None
    pin = (info or {}).get("tls_sha256")
    if pin is None and (pdir / pl.CERT_NAME).exists():
        try:
            pin = pl.cert_pin(pdir / pl.CERT_NAME)
        except (OSError, ValueError):
            pin = None
    return {
        "on": hello is not None,
        "service": UNIT_NAME if manager else None,
        "service_active": active,
        "address": (info or {}).get("address") if hello else None,
        "port": (info or {}).get("port") if hello else None,
        "tls_sha256": pin,
        "pairing_open": bool(hello.get("pairing_open")) if hello else None,
    }


def _device_lines(devices: list[dict[str, Any]]) -> list[str]:
    lines = []
    for d in devices:
        state = "removed" if d["revoked"] else "paired"
        lines.append(f"  {d['device_id']}  {d['kind'] or '?':<7} {state:<8} {d['issued_at_utc'] or '-'}  \"{d['label']}\"")
    return lines


def _approver_line(facts: dict[str, Any]) -> str:
    return (f"Approvers pinned in ROBOT.md: {facts['approvers'] if facts['approvers'] is not None else 'unknown'}"
            + (f" ({facts['approvers_problem']})" if facts["approvers_problem"] else ""))


def cmd_status(args: Any, out: TextIO | None = None) -> int:
    out = out or sys.stdout
    as_json = bool(getattr(args, "json", False))
    try:
        gate = _probe(args)
    except pl.LinkSetupError as exc:
        return _setup_fail(str(exc), as_json, out)
    facts = gate_facts(gate.url)
    if gate.listener != "ok":
        facts["workspace"] = None
    cell = resolve_cell_dir(getattr(args, "dir", None), {"workspace": facts["workspace"]})
    pdir = state_dir_for(cell, getattr(args, "state_dir", None))
    link = link_state(cell, pdir)
    if not link["on"]:
        nxt = "robot-gate phone on"
    elif not facts["gate_ok"]:
        nxt = "start the gate (robot-gate install-systemd --user-unit --dir <cell> --now)"
    elif not facts["phones_paired"] or not facts["approvers"]:
        nxt = "robot-gate phone pair"
    else:
        nxt = "robot-gate go-live"
    ok = link["on"] and facts["gate_ok"]
    payload = {"ok": ok, "cell": str(cell), "link": link, "gate": {k: facts[k] for k in (
        "gate_url", "gate_ok", "gate_error", "gate_version")}, "devices": facts["devices"],
        "phones_paired": facts["phones_paired"], "approvers": facts["approvers"],
        "approvers_problem": facts["approvers_problem"], "next": nxt}
    lines = [f"Phone link: {'on' if link['on'] else 'off'}"]
    if link["on"]:
        lines.append(f"  Address:     https://{link['address']}:{link['port']}")
    if link["tls_sha256"]:
        lines.append(f"  Certificate: {pl.grouped(link['tls_sha256'])}")
    if link["service"]:
        lines.append(f"  Service:     {UNIT_NAME} {'active' if link['service_active'] else 'not active'}")
    if link["on"]:
        lines.append(f"  Pairing:     {'open' if link['pairing_open'] else 'closed'}")
    if facts["gate_ok"]:
        lines.append(f"Gate: {gate.url} (robot-gate {facts['gate_version'] or '?'}), cell {cell}")
    else:
        lines.append(f"Gate: no answer at {gate.url} ({facts['gate_error']})")
    lines.append(f"Phones paired: {facts['phones_paired']}")
    lines += _device_lines(facts["devices"])
    lines.append(_approver_line(facts))
    lines.append(f"Next: {nxt}")
    _emit(payload, lines, as_json, out)
    return 0 if ok else 1


def cmd_list(args: Any, out: TextIO | None = None) -> int:
    out = out or sys.stdout
    as_json = bool(getattr(args, "json", False))
    try:
        gate = _probe(args)
    except pl.LinkSetupError as exc:
        return _setup_fail(str(exc), as_json, out)
    facts = gate_facts(gate.url)
    if not facts["gate_ok"]:
        return _setup_fail(f"no gate answers at {gate.url} ({facts['gate_error']})", as_json, out,
                           next_step="start the gate (robot-gate install-systemd --user-unit --dir <cell> --now)",
                           code=1)
    need_pair = not facts["phones_paired"] or not facts["approvers"]
    payload = {"ok": True, "devices": facts["devices"], "phones_paired": facts["phones_paired"],
               "approvers": facts["approvers"], "approvers_problem": facts["approvers_problem"],
               "next": "robot-gate phone pair" if need_pair else None}
    devices = facts["devices"]
    lines = [f"Paired devices ({len(devices)}):" if devices else "Paired devices: none"]
    lines += _device_lines(devices)
    lines.append(_approver_line(facts))
    if need_pair:
        lines.append("Next: robot-gate phone pair")
    _emit(payload, lines, as_json, out)
    return 0


def cmd_remove(args: Any, out: TextIO | None = None, *, stdin: TextIO | None = None,
               stdout: TextIO | None = None, env: dict[str, str] | None = None,
               read_token: Callable[[], str] | None = None) -> int:
    out = out or sys.stdout
    refusal = person_only("robot-gate phone remove", stdin=stdin,
                          stdout=stdout if stdout is not None else out, env=env)
    if refusal:
        out.write(refusal + "\n")
        return 2
    try:
        _url, port = resolve_gate_port(getattr(args, "gate_port", None))
        doc = revoke_device(port, str(args.device_id), read_token=read_token)
    except pl.LinkSetupError as exc:
        out.write(f"robot-gate phone remove: {exc}\n")
        return 2
    except pl.ConsoleRequestFailed as exc:
        out.write(f"robot-gate phone remove: {exc}\nNothing was removed.\n")
        return 1
    out.write(f"Removed {_clean(doc.get('device_id') or args.device_id)}. It can no longer reach the gate, "
              "through the phone link or directly. It can still send HOLD.\n")
    out.write("If it was an approver, its key stays pinned in ROBOT.md until you take it out and re-sign.\n")
    out.write("Next: robot-gate phone status\n")
    return 0
