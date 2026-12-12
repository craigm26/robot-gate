"""`robot-gate phone ...`: turn the phone link on and off, show it, list and remove phones.

The handlers in ``cli.py`` are thin; the logic is here. Every systemctl and loginctl call goes
through :func:`run_service_tool`, which tests replace, and which refuses any command that would
start, stop, restart, enable or disable a unit other than the phone link's own. So these
commands never start, stop or restart the gate, and never start a second gate.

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
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, TextIO

from . import phone_link as pl

UNIT_NAME = "robot-gate-phone.service"
HOLD_LINE = "Software HOLD (0 PL/SIL). Use the red E-stop for emergencies."

#: Environment markers set by AI agent sessions (Claude Code, Gemini CLI, Antigravity). Not a
#: security boundary: it keeps person-only commands out of agent sessions by accident.
AGENT_MARKERS = ("CLAUDECODE", "AI_AGENT", "GEMINI_CLI", "_AGY_CMD", "ANTIGRAVITY_CONVERSATION_ID")
AGENT_MARKER_PREFIXES = ("CLAUDE_CODE_",)

#: systemctl verbs that change nothing.
_READ_ONLY_VERBS = frozenset({"is-active", "is-enabled", "is-system-running", "show", "status", "cat"})
#: systemctl verbs that change a unit: allowed only on the phone link's own unit.
_UNIT_VERBS = frozenset({"enable", "disable", "start", "stop", "restart", "reset-failed"})


# --- The one place that runs systemctl and loginctl ---------------------------------------


@dataclass
class ToolResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""


def check_service_argv(argv: list[str]) -> None:
    """Raise ValueError unless ``argv`` is a systemctl or loginctl call these commands may make."""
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
    units = [a for a in argv[3:] if not a.startswith("-")]
    if verb == "daemon-reload":
        if units:
            raise ValueError("systemctl daemon-reload takes no unit")
        return
    if verb in _READ_ONLY_VERBS:
        return
    if verb in _UNIT_VERBS:
        if not units or any(u != UNIT_NAME for u in units):
            raise ValueError(f"systemctl {verb}: only {UNIT_NAME} may be changed")
        return
    raise ValueError(f"systemctl {verb}: not used by robot-gate phone")


def run_service_tool(argv: list[str], *, timeout: float = 30.0) -> ToolResult:
    """Run systemctl or loginctl. Tests replace this function; no test may call the real one."""
    check_service_argv(argv)
    exe = shutil.which(argv[0])
    if exe is None:
        return ToolResult(127, "", f"{argv[0]} not found")
    try:
        p = subprocess.run([exe, *argv[1:]], capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return ToolResult(126, "", f"{argv[0]}: {type(exc).__name__}")
    return ToolResult(p.returncode, p.stdout, p.stderr)


def _svc(*args: str) -> ToolResult:
    # Looked up at call time, so a test that replaces run_service_tool replaces every call.
    return globals()["run_service_tool"](list(args))


def user_manager_running() -> bool:
    r = _svc("systemctl", "--user", "is-system-running")
    return r.stdout.strip() in ("running", "degraded", "starting", "initializing", "maintenance")


def unit_active() -> bool:
    return _svc("systemctl", "--user", "is-active", UNIT_NAME).stdout.strip() == "active"


def linger_enabled(user: str) -> bool | None:
    r = _svc("loginctl", "show-user", user, "--property=Linger", "--value")
    v = r.stdout.strip().lower()
    return True if v == "yes" else False if v == "no" else None


# --- Talking to the gate (GET only) ---------------------------------------------------------


def resolve_gate_url(arg: str | None) -> tuple[str, int]:
    """(``http://127.0.0.1:PORT``, PORT) from ``--gate``, else GRAFT_CELL_URL, else the default.
    Raises pl.LinkSetupError for anything but a loopback http URL."""
    raw = (arg or os.environ.get("GRAFT_CELL_URL") or pl.DEFAULT_GATE_URL).strip()
    port = pl.gate_port_from_url(raw)
    return f"http://{pl.UPSTREAM_HOST}:{port}", port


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


def resolve_cell_dir(arg_dir: str | None, health: dict[str, Any] | None) -> Path:
    """``--dir`` if given; else the running gate's workspace (GET /v1/health); else ``.``."""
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


# --- Finding the gate's own unit ------------------------------------------------------------


def _listening_inodes(port: int) -> set[str]:
    want = {f"{pl._proc_hex4('127.0.0.1')}:{port:04X}", f"{pl._proc_hex4('0.0.0.0')}:{port:04X}"}
    want |= {f"{pl._proc_hex6(a)}:{port:04X}" for a in ("::", "::ffff:127.0.0.1", "::ffff:0.0.0.0")}
    out: set[str] = set()
    for name in ("tcp", "tcp6"):
        try:
            text = Path("/proc/net", name).read_text(encoding="ascii")
        except OSError:
            continue
        for line in text.splitlines()[1:]:
            f = line.split()
            if len(f) > 9 and f[3] == "0A" and f[1].upper() in want:
                out.add(f[9])
    return out


def find_gate_unit(port: int, *, proc: Path = Path("/proc")) -> str | None:
    """The systemd user unit that runs the process listening on 127.0.0.1:``port``, or None.

    Reads /proc only (the socket's inode, the owning process, its cgroup). Only units of this
    user's own manager count: a system unit cannot be ordered against a user unit.
    """
    inodes = _listening_inodes(port)
    if not inodes:
        return None
    targets = {f"socket:[{i}]" for i in inodes}
    uid = os.getuid()
    for pid_dir in proc.iterdir():
        if not pid_dir.name.isdigit():
            continue
        try:
            if pid_dir.stat().st_uid != uid:
                continue
            fds = list((pid_dir / "fd").iterdir())
        except OSError:
            continue
        hit = False
        for fd in fds:
            try:
                if os.readlink(fd) in targets:
                    hit = True
                    break
            except OSError:
                continue
        if not hit:
            continue
        try:
            cgroup = (pid_dir / "cgroup").read_text(encoding="utf-8")
        except OSError:
            return None
        return unit_from_cgroup(cgroup)
    return None


def unit_from_cgroup(text: str) -> str | None:
    """``x.service`` from a /proc/<pid>/cgroup line under ``user@<uid>.service``, else None."""
    for line in text.splitlines():
        path = line.split(":", 2)[-1]
        m = re.search(r"/user@\d+\.service/(?:[^/]+\.slice/)*([A-Za-z0-9:_.\\@-]+\.service)(?:/|$)", path)
        if m and m.group(1) != UNIT_NAME:
            return m.group(1)
    return None


# --- The unit -------------------------------------------------------------------------------


def user_unit_dir() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "systemd" / "user"


def service_python() -> str:
    """This robot-gate's own interpreter, as an absolute path. For a ``uv tool`` install that is
    the tool's own environment (``.../uv/tools/robot-gate/bin/python``); the link is not resolved,
    so the environment is kept."""
    return str(Path(sys.executable).absolute())


def _unit_quote(arg: str) -> str:
    if any(c in arg for c in "\n\r\0"):
        raise ValueError("a path or name in the unit has a line break")
    arg = arg.replace("%", "%%").replace("$", "$$")
    if re.fullmatch(r"[A-Za-z0-9_@%+=:,./-]+", arg):
        return arg
    return '"' + arg.replace("\\", "\\\\").replace('"', '\\"') + '"'


def serve_argv(*, cell: Path, gate_url: str, port: int, bind: str, host: str | None, ip: str | None,
               surfaces: tuple[str, ...] = (), model_surfaces: tuple[str, ...] = (),
               python: str | None = None) -> list[str]:
    argv = [python or service_python(), "-I", "-m", "robot_gate.cli", "phone", "serve", "--dir", str(cell),
            "--gate", gate_url, "--port", str(int(port)), "--bind", bind]
    if host:
        argv += ["--host", host]
    if ip:
        argv += ["--ip", ip]
    for name in surfaces:
        argv += ["--surface", name]
    for name in model_surfaces:
        argv += ["--model-surface", name]
    return argv


def _surfaces(args: Any) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """--surface and --model-surface, checked: lower-case names an app gives for itself."""
    person = tuple(getattr(args, "surface", None) or ())
    model = tuple(getattr(args, "model_surface", None) or ())
    for name in (*person, *model):
        if not pl._SURFACE.fullmatch(name) or name == pl.LINK_PROPOSER:
            raise pl.LinkSetupError(f"not a surface name: {name!r} (lower-case letters, digits and '-')")
    return person, model


#: Sandbox options from the stopgap's user unit, known to start under a user manager. Mount
#: namespace options (ProtectSystem, ProtectHome, PrivateTmp) are left out: in a user unit they
#: depend on unprivileged user namespaces. AF_NETLINK stays allowed; the LAN address is found
#: with a route lookup that needs no capabilities (the `ip` tool exits inside the sandbox).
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
    """The systemd user unit text for the phone link."""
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


# --- Person-only commands -------------------------------------------------------------------


def person_problem(*, stdin: TextIO | None = None, stdout: TextIO | None = None,
                   env: dict[str, str] | None = None) -> str | None:
    """Why this is not a person at a terminal, or None. Not a security boundary: an agent with a
    shell can fake a terminal. It keeps person-only steps out of agent sessions by accident."""
    stdin = stdin if stdin is not None else sys.stdin
    stdout = stdout if stdout is not None else sys.stdout
    env = env if env is not None else dict(os.environ)
    try:
        tty = bool(stdin and stdin.isatty()) and bool(stdout and stdout.isatty())
    except (AttributeError, ValueError):
        tty = False
    if not tty:
        return "it needs a person at a terminal (standard input and output must be a terminal)"
    for k in env:
        if k in AGENT_MARKERS or any(k.startswith(p) for p in AGENT_MARKER_PREFIXES):
            return "it is a person's step, and this looks like an AI agent session"
    return None


def _ask_clear_token() -> str:
    return getpass.getpass("Clear token (not shown): ")


def revoke_device(gate_url: str, device_id: str, *, clear_token: str | None = None,
                  read_token: Callable[[], str] | None = None, gate_uid: int | None = None) -> dict[str, Any]:
    """Ask the gate to revoke ``device_id`` (POST /v1/pair/revoke on loopback, with the clear token).

    The gate writes the revoke to its bearer store before it answers, so the phone link refuses
    the device on its next request. The token is used only in this call: never printed, logged,
    put in argv or in the environment, and only sent after the gate's user is seen holding the
    port. Today the token comes from ``clear_token`` or ``read_token`` (default: asked without
    echo); the pairing stage adds the shared locator so a person does not type it.
    """
    if not pl._DEVICE_ID.fullmatch(device_id or ""):
        raise pl.ConsoleRequestFailed("that is not a device id (see robot-gate phone list)")
    _url, port = resolve_gate_url(gate_url)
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


# --- Reading the link's state ---------------------------------------------------------------


def hello_probe(info: dict[str, Any], *, timeout: float = 2.0) -> dict[str, Any] | None:
    """Ask the running link for GET /v1/phone/hello on the address it is bound to, and check its
    certificate is the pinned one. None when it does not answer or the pin differs."""
    host = str(info.get("bind") or "")
    if host in ("0.0.0.0", "::", ""):
        host = "127.0.0.1"
    try:
        port = int(info.get("port"))
    except (TypeError, ValueError):
        return None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # checked below against the pin instead
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw, ctx.wrap_socket(raw) as s:
            der = s.getpeercert(binary_form=True) or b""
            if hashlib.sha256(der).hexdigest() != info.get("tls_sha256"):
                return None
            s.sendall(f"GET /v1/phone/hello HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\n\r\n".encode())
            buf = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf += chunk
                if len(buf) > 65536:
                    break
    except (OSError, ssl.SSLError, ValueError):
        return None
    head, _, body = buf.partition(b"\r\n\r\n")
    if not head.startswith(b"HTTP/1.1 200"):
        return None
    try:
        doc = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    return doc if isinstance(doc, dict) and doc.get("schema") == pl.HELLO_SCHEMA else None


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


def _setup_fail(msg: str, as_json: bool, out: TextIO, *, next_step: str | None = None, code: int = 2) -> int:
    payload = {"ok": False, "error": msg, "next": next_step}
    lines = [f"robot-gate phone: {msg}"] + ([f"Next: {next_step}"] if next_step else [])
    _emit(payload, lines, as_json, out)
    return code


def cmd_serve(args: Any, out: TextIO | None = None) -> int:
    out = out or sys.stderr
    try:
        gate_url, gate_port = resolve_gate_url(getattr(args, "gate", None))
    except pl.LinkSetupError as exc:
        out.write(f"robot-gate phone serve: {exc}\n")
        return 2
    health, _err = fetch_json(f"{gate_url}/v1/health")
    cell = resolve_cell_dir(getattr(args, "dir", None), health)
    if not (cell / "gate.yaml").is_file():
        out.write(f"robot-gate phone serve: {cell} is not a robot-gate cell (no gate.yaml). "
                  f"Run: robot-gate init --dir {cell}\n")
        return 2
    ws = (health or {}).get("workspace")
    if isinstance(ws, str) and ws and not _same_dir(ws, cell):
        out.write(f"robot-gate phone serve: the gate on {gate_url} serves {ws}, not {cell}. "
                  "The link must use the running gate's cell.\n")
        return 2
    if health is None:
        out.write(f"robot-gate phone serve: no gate answers at {gate_url} yet; phones get 502 until it does.\n")
    try:
        person, model = _surfaces(args)
    except pl.LinkSetupError as exc:
        out.write(f"robot-gate phone serve: {exc}\n")
        return 2
    cfg = pl.Config(
        person_surfaces=person, model_surfaces=model,
        cell_dir=cell, bind=getattr(args, "bind", None) or pl.DEFAULT_BIND, port=int(getattr(args, "port", pl.DEFAULT_PORT)),
        upstream_port=gate_port, host_name=getattr(args, "host", None), ip=getattr(args, "ip", None),
        pose_names=tuple(getattr(args, "pose", None) or ()) or None,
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


def cmd_on(args: Any, out: TextIO | None = None, *, wait_s: float = 10.0) -> int:
    out = out or sys.stdout
    as_json = bool(getattr(args, "json", False))
    try:
        gate_url, gate_port = resolve_gate_url(getattr(args, "gate", None))
    except pl.LinkSetupError as exc:
        return _setup_fail(str(exc), as_json, out)
    health, herr = fetch_json(f"{gate_url}/v1/health")
    if health is None:
        return _setup_fail(f"no gate answers at {gate_url} ({herr}). The phone link stands in front of a "
                           "running gate; this command does not start one.", as_json, out,
                           next_step="start the gate (robot-gate serve --dir <cell>), then run robot-gate phone on",
                           code=1)
    cell = resolve_cell_dir(getattr(args, "dir", None), health)
    ws = health.get("workspace")
    if isinstance(ws, str) and ws and not _same_dir(ws, cell):
        return _setup_fail(f"the gate on {gate_url} serves {ws}, not {cell}", as_json, out,
                           next_step=f"robot-gate phone on --dir {ws}")
    if not (cell / "gate.yaml").is_file():
        return _setup_fail(f"{cell} is not a robot-gate cell (no gate.yaml)", as_json, out,
                           next_step=f"robot-gate init --dir {cell}")
    port = int(getattr(args, "port", None) or pl.DEFAULT_PORT)
    bind = getattr(args, "bind", None) or pl.DEFAULT_BIND
    try:
        person, model = _surfaces(args)
    except pl.LinkSetupError as exc:
        return _setup_fail(str(exc), as_json, out)
    host, ip = getattr(args, "host", None), getattr(args, "ip", None)
    pdir = pl.phone_dir(cell)
    lan_ip = pl.detect_lan_address()
    try:
        names = [pl.mdns_name(), *(n for n in (host, ip, lan_ip) if n)]
        _cert, _key, pin, created = pl.ensure_link_cert(pdir, names=names)
    except (OSError, ValueError) as exc:
        return _setup_fail(f"could not make the phone link's certificate in {pdir}: {exc}", as_json, out)
    exec_argv = serve_argv(cell=cell, gate_url=gate_url, port=port, bind=bind, host=host, ip=ip,
                           surfaces=person, model_surfaces=model)
    serve_line = " ".join(_shell_quote(a) for a in ["robot-gate", *exec_argv[4:]])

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

    gate_unit = find_gate_unit(gate_port)
    try:
        text = render_unit(exec_argv=exec_argv, gate_unit=gate_unit, gate_port=gate_port, port=port)
    except ValueError as exc:
        return _setup_fail(str(exc), as_json, out)
    unit_path = user_unit_dir() / UNIT_NAME
    try:
        old = unit_path.read_text(encoding="utf-8") if unit_path.exists() else None
    except OSError:
        old = None
    changed = old != text
    if changed:
        try:
            unit_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = unit_path.with_name(f".{UNIT_NAME}.tmp-{os.getpid()}")
            tmp.write_text(text, encoding="utf-8")
            os.chmod(tmp, 0o644)
            os.replace(tmp, unit_path)
        except OSError as exc:
            return _setup_fail(f"could not write {unit_path}: {exc}", as_json, out)
        _svc("systemctl", "--user", "daemon-reload")
    steps = [("enable", _svc("systemctl", "--user", "enable", UNIT_NAME))]
    t0 = time.time() - 1.0
    started = False
    if changed or not unit_active():
        with_listen = pdir / pl.LISTEN_NAME
        try:
            with_listen.unlink()
        except OSError:
            pass
        steps.append(("restart", _svc("systemctl", "--user", "restart", UNIT_NAME)))
        started = True
    failed = [(verb, r) for verb, r in steps if r.returncode != 0]
    if failed:
        verb, r = failed[0]
        why = _clean((r.stderr or r.stdout).strip().splitlines()[-1] if (r.stderr or r.stdout).strip() else "", 200)
        return _setup_fail(f"systemctl --user {verb} {UNIT_NAME} failed: {why}", as_json, out,
                           next_step=f"journalctl --user -u {UNIT_NAME} -n 50", code=1)
    info = _wait_for_listen(pdir, after=t0 if started else 0.0, timeout_s=wait_s)
    if info is None:
        return _setup_fail(f"the phone link did not report its address within {int(wait_s)} s", as_json, out,
                           next_step=f"journalctl --user -u {UNIT_NAME} -n 50", code=1)
    user = getpass.getuser()
    linger = linger_enabled(user)
    url = f"https://{info.get('address')}:{info.get('port')}"
    payload = {
        "ok": True, "link": "on", "address": info.get("address"), "port": info.get("port"), "url": url,
        "bind": info.get("bind"), "tls_sha256": info.get("tls_sha256"), "certificate_created": created,
        "unit": str(unit_path), "unit_changed": changed, "gate_unit": gate_unit, "linger": linger,
        "next": "robot-gate phone pair",
    }
    lines = [
        "Phone link on.",
        f"  Address:     {url}",
        f"  Certificate: {pl.grouped(str(info.get('tls_sha256')))}" + ("  (new: phones pair again)" if created else ""),
        f"  Service:     {UNIT_NAME} (systemd user unit"
        + (f", starts and stops with {gate_unit})" if gate_unit else ")"),
    ]
    if linger is False:
        lines += ["  Linger is off: the phone link stops when you log out and does not start at boot.",
                  f"  To keep it running, type: loginctl enable-linger {user}"]
    lines += [HOLD_LINE, "Next: robot-gate phone pair"]
    _emit(payload, lines, as_json, out)
    return 0


def cmd_off(args: Any, out: TextIO | None = None) -> int:
    out = out or sys.stdout
    as_json = bool(getattr(args, "json", False))
    if not user_manager_running():
        return _setup_fail("this computer has no systemd user manager. If you started the link with "
                           "robot-gate phone serve, press Ctrl-C in that terminal.", as_json, out)
    r = _svc("systemctl", "--user", "disable", "--now", UNIT_NAME)
    if r.returncode != 0:
        why = _clean((r.stderr or r.stdout).strip(), 200)
        return _setup_fail(f"systemctl --user disable --now {UNIT_NAME} failed: {why}", as_json, out, code=1)
    try:
        gate_url, _port = resolve_gate_url(getattr(args, "gate", None))
        health, _e = fetch_json(f"{gate_url}/v1/health")
    except pl.LinkSetupError:
        health = None
    cell = resolve_cell_dir(getattr(args, "dir", None), health)
    try:
        (pl.phone_dir(cell) / pl.LISTEN_NAME).unlink()
    except OSError:
        pass
    pl.close_pairing_window(pl.phone_dir(cell))
    payload = {"ok": True, "link": "off", "next": "robot-gate phone on"}
    lines = ["Phone link off. Phones can no longer reach this robot, including their HOLD button.",
             "Use the red E-stop for emergencies. The gate itself was not touched and keeps running for this computer.",
             "Next: robot-gate phone on (when phones should reach this robot again)"]
    _emit(payload, lines, as_json, out)
    return 0


def link_state(cell: Path) -> dict[str, Any]:
    """Whether the link is on, from the service manager, listen.json and a hello probe."""
    pdir = pl.phone_dir(cell)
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
        "link_version": hello.get("version") if hello else None,
    }


def cmd_status(args: Any, out: TextIO | None = None) -> int:
    out = out or sys.stdout
    as_json = bool(getattr(args, "json", False))
    try:
        gate_url, _port = resolve_gate_url(getattr(args, "gate", None))
    except pl.LinkSetupError as exc:
        return _setup_fail(str(exc), as_json, out)
    facts = gate_facts(gate_url)
    cell = resolve_cell_dir(getattr(args, "dir", None), {"workspace": facts["workspace"]})
    link = link_state(cell)
    if not link["on"]:
        nxt = "robot-gate phone on"
    elif not facts["gate_ok"]:
        nxt = "start the gate (robot-gate serve --dir <cell>)"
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
        lines.append(f"Gate: {gate_url} (robot-gate {facts['gate_version'] or '?'}), cell {cell}")
    else:
        lines.append(f"Gate: no answer at {gate_url} ({facts['gate_error']})")
    lines.append(f"Phones paired: {facts['phones_paired']}" + _device_summary(facts["devices"]))
    lines.append(f"Approvers pinned: {facts['approvers'] if facts['approvers'] is not None else 'unknown'}"
                 + (f" ({facts['approvers_problem']})" if facts["approvers_problem"] else ""))
    lines.append(f"Next: {nxt}")
    _emit(payload, lines, as_json, out)
    return 0 if ok else 1


def _device_summary(devices: list[dict[str, Any]]) -> str:
    live = [d for d in devices if d["kind"] == "phone" and not d["revoked"]]
    if not live:
        return ""
    shown = ", ".join(f'{d["device_id"]} "{d["label"]}"' for d in live[:3])
    return f" ({shown}{', ...' if len(live) > 3 else ''})"


def cmd_list(args: Any, out: TextIO | None = None) -> int:
    out = out or sys.stdout
    as_json = bool(getattr(args, "json", False))
    try:
        gate_url, _port = resolve_gate_url(getattr(args, "gate", None))
    except pl.LinkSetupError as exc:
        return _setup_fail(str(exc), as_json, out)
    facts = gate_facts(gate_url)
    if not facts["gate_ok"]:
        return _setup_fail(f"no gate answers at {gate_url} ({facts['gate_error']})", as_json, out,
                           next_step="start the gate (robot-gate serve --dir <cell>)", code=1)
    need_pair = not facts["phones_paired"] or not facts["approvers"]
    payload = {"ok": True, "devices": facts["devices"], "phones_paired": facts["phones_paired"],
               "approvers": facts["approvers"], "approvers_problem": facts["approvers_problem"],
               "next": "robot-gate phone pair" if need_pair else None}
    devices = facts["devices"]
    lines = [f"Paired devices ({len(devices)}):" if devices else "Paired devices: none"]
    for d in devices:
        state = "removed" if d["revoked"] else "paired"
        lines.append(f"  {d['device_id']}  {d['kind'] or '?':<7} {state:<8} {d['issued_at_utc'] or '-'}  \"{d['label']}\"")
    lines.append(f"Approvers pinned in ROBOT.md: {facts['approvers'] if facts['approvers'] is not None else 'unknown'}"
                 + (f" ({facts['approvers_problem']})" if facts["approvers_problem"] else ""))
    if need_pair:
        lines.append("Next: robot-gate phone pair")
    _emit(payload, lines, as_json, out)
    return 0


def cmd_remove(args: Any, out: TextIO | None = None, *, stdin: TextIO | None = None,
               stdout: TextIO | None = None, env: dict[str, str] | None = None,
               read_token: Callable[[], str] | None = None) -> int:
    out = out or sys.stdout
    problem = person_problem(stdin=stdin, stdout=stdout if stdout is not None else out, env=env)
    if problem:
        out.write(f"robot-gate phone remove: refused: {problem}. Run it yourself in a terminal at the robot.\n")
        return 2
    try:
        gate_url, _port = resolve_gate_url(getattr(args, "gate", None))
        doc = revoke_device(gate_url, str(args.device_id), read_token=read_token)
    except pl.LinkSetupError as exc:
        out.write(f"robot-gate phone remove: {exc}\n")
        return 2
    except pl.ConsoleRequestFailed as exc:
        out.write(f"robot-gate phone remove: {exc}\nNothing was removed.\n")
        return 1
    out.write(f"Removed {_clean(doc.get('device_id') or args.device_id)}. It can no longer reach the gate, "
              "through the phone link or directly.\n")
    out.write("If it was an approver, its key stays pinned in ROBOT.md until you take it out and re-sign.\n")
    out.write("Next: robot-gate phone list\n")
    return 0


def _shell_quote(arg: str) -> str:
    import shlex

    return shlex.quote(arg)
