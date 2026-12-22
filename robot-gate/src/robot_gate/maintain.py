"""Cell setup, one-screen status, and repeatable in-place upgrades.

Three operator commands that tie the robot-gate lifecycle together without changing any
gate decision, trust tier, or hardware boundary (software only, 0 PL/SIL):

- ``robot-gate status``  : read-only, one-screen view of cell integrity, running gate,
  service unit, stop means, change check, serial port, cameras, phone link, and the
  single next command. Runs anywhere (offline, online, or inside an AI agent session).
- ``robot-gate setup``   : idempotent 6-stage cell setup (signed init, serial port pin,
  stop means, baseline change record, user service, and go-live handoff). ``--check``
  and ``--json`` are read-only; mutating runs require a person at the robot terminal.
- ``robot-gate upgrade`` : repeatable in-place upgrade that replaces hand-written shell
  scripts (auto-detects the cell's systemd user unit, refuses while armed, flags a
  latched HOLD up front, stops the unit, runs ``uv tool install``, tightens secret
  permissions, restarts the unit, waits for ``/v1/health``, and checks the phone link).
  Mutating runs require a person at the robot terminal.

Security invariants:
- Never weakens ``phone_cli.check_service_argv`` (upgrade uses its own allowlist
  ``check_upgrade_argv`` for the validated cell unit only).
- Never reads or prints private keys, bearer tokens, or ``graft-clear.token``.
- Never energizes motors, clears HOLD, or overrides ``ROBOT.md`` bounds.
"""

from __future__ import annotations

import getpass
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import time
from argparse import Namespace
from pathlib import Path
from typing import Any, Callable, TextIO

from . import __version__
from . import bringup
from . import changes as chg_mod
from . import gate_state
from . import gate_yaml_edit as gye
from . import glance as glance_mod
from . import golive
from . import phone_cli as pc
from . import phone_link as pl
from . import serial_port as sp_mod
from . import stop_means as sm_mod
from .audit import verify_audit_chain
from .gate import GateConfig, resolve_key_file, run_gate_check, serving_gate_info
from .manifest import load_manifest, verify_manifest_signature

SOFTWARE_NOTICE = "Software only (0 PL/SIL); never replaces the stop means declared in ROBOT.md."

UNIT_NAME_RE = re.compile(r"^[A-Za-z0-9_.@-]+\.service$")
VERSION_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)*(?:[a-zA-Z0-9.+-]*)?$")
EXTRAS_RE = re.compile(r"^[A-Za-z0-9_,-]+$")
PACKAGE_SPEC_RE = re.compile(r"^robot-gate(?:\[[A-Za-z0-9_,-]+\])?(?:==[0-9A-Za-z.+-]+)?$")


# --- Systemd unit discovery & upgrade command allowlist -------------------------------------


def validate_unit_name(name: str) -> str:
    """Validate and normalize a systemd user unit filename (always ending in ``.service``)."""
    cleaned = str(name or "").strip()
    if not cleaned:
        raise ValueError("service unit name cannot be empty")
    if not cleaned.endswith(".service"):
        cleaned += ".service"
    if "/" in cleaned or "\\" in cleaned or ".." in cleaned or not UNIT_NAME_RE.fullmatch(cleaned):
        raise ValueError(f"invalid systemd unit name: {name!r}")
    return cleaned


def _expand_systemd_home(arg: str) -> str:
    """Expand systemd's ``%h`` specifier (user home directory) in a unit's ExecStart token."""
    home = str(Path.home())
    if arg == "%h":
        return home
    if arg.startswith("%h/"):
        return home + arg[2:]
    return arg


def parse_gate_unit(text: str) -> dict[str, Any] | None:
    """Parse a systemd unit file for ``robot-gate serve --dir ...``. Returns None otherwise."""
    argv = pc.unit_exec_argv(text)
    if not argv or len(argv) < 2:
        return None
    exe = _expand_systemd_home(argv[0])
    exe_name = Path(exe).name.lower()
    if "robot-gate" not in exe_name and "python" not in exe_name:
        return None

    serve_idx: int | None = None
    for idx, tok in enumerate(argv[1:], start=1):
        if tok == "serve":
            if idx > 1 and argv[idx - 1] == "phone":
                return None
            serve_idx = idx
            break
    if serve_idx is None:
        return None

    cell_raw: str | None = None
    port = pc.DEFAULT_GATE_PORT
    host = "127.0.0.1"
    i = serve_idx + 1
    while i < len(argv):
        tok = argv[i]
        if tok == "--dir" and i + 1 < len(argv):
            cell_raw = _expand_systemd_home(argv[i + 1])
            i += 2
            continue
        if tok.startswith("--dir="):
            cell_raw = _expand_systemd_home(tok.split("=", 1)[1])
            i += 1
            continue
        if tok == "--port" and i + 1 < len(argv):
            try:
                port = int(argv[i + 1])
            except ValueError:
                pass
            i += 2
            continue
        if tok.startswith("--port="):
            try:
                port = int(tok.split("=", 1)[1])
            except ValueError:
                pass
            i += 1
            continue
        if tok == "--host" and i + 1 < len(argv):
            host = argv[i + 1]
            i += 2
            continue
        if tok.startswith("--host="):
            host = tok.split("=", 1)[1]
            i += 1
            continue
        i += 1

    if not cell_raw:
        return None
    try:
        cell_dir = str(Path(cell_raw).expanduser().resolve())
    except OSError:
        cell_dir = cell_raw
    return {"dir": cell_dir, "port": port, "host": host, "exe": exe}


def find_gate_unit_for_cell(cell: Path, *, unit_dir: Path | None = None) -> dict[str, Any] | None:
    """Find the systemd user unit serving ``cell`` (handles both ``robot-gate.service`` and
    custom unit names such as ``bob-robot-gate-serve.service``)."""
    base = unit_dir if unit_dir is not None else pc.user_unit_dir()
    if not base.is_dir():
        return None
    target = cell.expanduser().resolve()
    matches: list[dict[str, Any]] = []
    try:
        candidates = sorted(base.glob("*.service"))
    except OSError:
        return None
    for path in candidates:
        try:
            st = path.lstat()
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        try:
            parsed = parse_gate_unit(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError):
            continue
        if parsed is None:
            continue
        if pc._same_dir(parsed["dir"], target):
            matches.append({"unit": path.name, "path": str(path), **parsed})
    if not matches:
        return None
    for item in matches:
        if item["unit"] == pc.GATE_UNIT_NAME:
            return item
    return matches[0]


def _valid_local_source_spec(spec: str) -> bool:
    """True when ``spec`` is ``<dir>`` or ``<dir>[extras]`` for an existing directory with pyproject.toml."""
    base = spec
    if "[" in spec:
        if not spec.endswith("]"):
            return False
        base, extras_part = spec[:-1].rsplit("[", 1)
        if not extras_part or not EXTRAS_RE.fullmatch(extras_part):
            return False
    p = Path(base)
    return p.is_dir() and (p / "pyproject.toml").is_file()


def check_upgrade_argv(argv: list[str], *, unit: str | None = None) -> None:
    """Strict command allowlist for ``robot-gate upgrade`` only.

    Raises ``ValueError`` for any command, option, or unit outside the narrow upgrade flow.
    """
    if not argv:
        raise ValueError("empty command")
    tool = argv[0]
    if tool == "systemctl":
        if len(argv) < 3 or argv[1] != "--user":
            raise ValueError("systemctl: only --user is allowed")
        verb = argv[2]
        if verb == "daemon-reload" and len(argv) == 3:
            return
        if verb in ("stop", "start", "is-active") and len(argv) == 4:
            if not unit:
                raise ValueError("systemctl: no validated unit configured")
            want = validate_unit_name(unit)
            if argv[3] != want:
                raise ValueError(f"systemctl {verb}: only {want} may be targeted")
            return
        raise ValueError(f"systemctl {verb}: not allowed by robot-gate upgrade")

    if tool == "uv":
        if len(argv) < 5 or argv[1:4] != ["tool", "install", "--force"]:
            raise ValueError("uv: only `uv tool install --force [--refresh] <spec>` is allowed")
        rest = argv[4:]
        if rest and rest[0] == "--refresh":
            rest = rest[1:]
        if len(rest) != 1:
            raise ValueError("uv tool install: exactly one package spec is required")
        spec = rest[0]
        if PACKAGE_SPEC_RE.fullmatch(spec) or _valid_local_source_spec(spec):
            return
        raise ValueError(f"uv tool install: unsupported package spec {spec!r}")

    if Path(tool).name == "robot-gate":
        if argv[1:] == ["--version"]:
            return
        if (
            len(argv) == 7
            and argv[1:4] == ["phone", "on", "--dir"]
            and argv[5] == "--gate-port"
            and argv[6].isdigit()
            and 1 <= int(argv[6]) <= 65535
        ):
            return
        raise ValueError("robot-gate: only --version or `phone on --dir DIR --gate-port N` is allowed")

    raise ValueError(f"{tool}: not allowed by robot-gate upgrade")


def run_maintain_tool(argv: list[str], *, unit: str | None = None, timeout: float = 180.0) -> pc.ToolResult:
    """Execute one allowlisted upgrade command. Tests replace this function."""
    check_upgrade_argv(argv, unit=unit)
    exe = argv[0] if os.path.isabs(argv[0]) else shutil.which(argv[0])
    if not exe:
        return pc.ToolResult(127, "", f"{argv[0]} not found")
    try:
        proc = subprocess.run(
            [exe, *argv[1:]],
            capture_output=True,
            text=True,
            timeout=timeout,
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return pc.ToolResult(126, "", f"{argv[0]}: {type(exc).__name__}")
    return pc.ToolResult(proc.returncode, proc.stdout, proc.stderr)


def _mtool(argv: list[str], *, unit: str | None = None, timeout: float = 180.0) -> pc.ToolResult:
    return globals()["run_maintain_tool"](argv, unit=unit, timeout=timeout)


_DEFAULT_MAINTAIN_TOOL = run_maintain_tool


def _tighten_cell_secrets(cell: Path, *, state_dir: Path | None = None) -> tuple[list[str], list[str]]:
    """Remove group/other permission bits from loose secret dirs/files of ``cell``.

    Never loosens permissions, never follows symlinks, never modifies another user's files.
    Returns ``(fixed_paths, remaining_problems)``.
    """
    fixed: list[str] = []
    remaining: list[str] = []
    for item in pc.loose_secrets(cell, state_dir=state_dir):
        if not item.fixable:
            remaining.append(item.describe())
            continue
        try:
            mode = pc._close_one(item)
            if mode & item.forbidden:
                remaining.append(f"{item.path} kept mode {mode:04o} ({item.chmod_line()})")
            else:
                fixed.append(f"{item.path} -> {mode:04o}")
        except OSError as exc:
            remaining.append(f"{item.path}: {exc}")
    return fixed, remaining


_cell_flag = gate_state.cell_flag


def _probe_cell_gate(gate_port: int) -> tuple[pc.GateProbe | None, str | None]:
    try:
        return pc.probe_gate(gate_port), None
    except pl.LinkSetupError as exc:
        return None, str(exc)


def _manifest_stop_means_declared(md_text: str, data: dict[str, Any]) -> tuple[bool, sm_mod.StopMeans, list[str], str]:
    """Inspect ROBOT.md stop_means and estop devices without mutating anything."""
    sm = sm_mod.from_manifest_data(data)
    devices = golive.estop_devices_in(md_text)
    real_ids = [
        str(d.get("id") or "")
        for d in devices
        if isinstance(d, dict) and d.get("id") and not golive._is_placeholder(d.get("location"))
    ]
    if sm.present:
        declared = sm.usable and (not sm.hardwired or bool(real_ids))
    else:
        declared = bool(real_ids)
    sentence = sm_mod.record_sentence(sm, real_ids if real_ids else None)
    return declared, sm, real_ids, sentence


def _current_user() -> str:
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001
        return os.environ.get("USER") or "robot"


# --- 1. robot-gate status -------------------------------------------------------------------


live_hold = gate_state.live_hold


def _local_problems(
    cell: Path, *, cell_exists: bool, cfg_error: str | None, manifest: dict[str, Any], audit: dict[str, Any],
    loose: list[dict[str, Any]], version: str | None, gate_problem: dict[str, Any] | None, known: dict[str, Any],
) -> list[dict[str, Any]]:
    """What only this computer can see, in the order to fix it, each in the glance shape."""
    flag = _cell_flag(cell)
    out: list[dict[str, Any]] = []

    def add(code: str, short: str, reason: str, text: str, command: str) -> None:
        out.append(glance_mod.local(code, short, reason, text, command=command, ready=known))

    if not cell_exists:
        # One of the two files is there: the cell was started and not finished.
        add("not_set_up", "Set up this cell", "This cell is not complete: ROBOT.md or gate.yaml is missing.",
            "Finish the setup.", f"robot-gate setup {flag}")
        return out
    if cfg_error is not None:
        add("config_error", "Fix gate.yaml", "The gate cannot read gate.yaml.",
            "Fix gate.yaml. This command says what is wrong.", f"robot-gate verify {flag}")
    if not manifest["valid"]:
        why = str(manifest.get("error") or "")
        sign = f"robot-gate sign {flag}"
        if manifest["status"] == "error":
            add("manifest_unreadable", "Fix ROBOT.md", "The gate cannot read ROBOT.md.",
                "Undo or fix the last edit to ROBOT.md. Then sign it.", f"robot-gate verify {flag}")
        elif manifest["status"] == "missing_key":
            add("manifest_key_missing", "The ROBOT.md key is gone", "The key that checks ROBOT.md is missing.",
                "Put the key file back. If it is lost, sign ROBOT.md again.", sign)
        elif "signature absent" in why:
            add("manifest_unsigned", "Sign ROBOT.md", "ROBOT.md is not signed.", "Check ROBOT.md. Then sign it.", sign)
        elif "does not match expected" in why:
            add("manifest_other_key", "Sign ROBOT.md again", "ROBOT.md was signed with another key.",
                "Check who changed ROBOT.md. Then sign it.", sign)
        else:
            add("manifest_invalid", "Sign ROBOT.md again", "ROBOT.md changed after it was signed.",
                "Check the change to ROBOT.md. Then sign it.", sign)
    if not audit["valid"]:
        add("audit_broken", "Check the audit log", "The audit log is damaged.",
            "Check the audit log. This command says where.", f"robot-gate verify-audit {flag}")
    if loose:
        add("loose_secrets", "Close a private file", "Other users of this computer can open a private file.",
            "Close it.", str(loose[0]["fix"]))
    if version is not None:
        add("version_mismatch", "Upgrade the gate", f"The gate runs {version}, but this command is {__version__}.",
            "Upgrade the gate, or restart it.", f"robot-gate upgrade {flag}")
    if gate_problem is not None:
        out.append(gate_problem)
    return out


def collect_status(
    arg_dir: str | None = None,
    *,
    gate_port: int = pc.DEFAULT_GATE_PORT,
    state_dir: str | None = None,
    unit_dir: Path | None = None,
    strict: bool = False,
) -> dict[str, Any]:
    """Gather a complete, read-only status snapshot of a robot cell."""
    port = pl.check_port(gate_port, what="--gate-port")
    probe, probe_err = _probe_cell_gate(port)
    trusted_health = probe.trusted_health if probe is not None else None
    cell = pc.resolve_cell_dir(arg_dir, trusted_health)
    pdir = pc.state_dir_for(cell, state_dir)

    gate_yaml_path = cell / "gate.yaml"
    manifest_path = cell / "ROBOT.md"
    cell_exists = gate_yaml_path.is_file() and manifest_path.is_file()

    # Check if the discovered systemd unit uses a different port when --gate-port was default
    unit_info = find_gate_unit_for_cell(cell, unit_dir=unit_dir)
    if unit_info is not None and gate_port == pc.DEFAULT_GATE_PORT and unit_info["port"] != port:
        port = unit_info["port"]
        probe, probe_err = _probe_cell_gate(port)
        trusted_health = probe.trusted_health if probe is not None else None

    user_mgr = pc.user_manager_running()
    unit_state_str = pc.unit_state(unit_info["unit"]) if (unit_info and user_mgr) else None
    linger = pc.linger_enabled(_current_user()) if user_mgr else None

    # Live gate facts (only if the running gate actually serves THIS cell)
    state = gate_state.judge(cell, port, probe)
    gate_for_this_cell = state.answered
    other_cell_running = state.other_cell
    ready_doc = state.ready
    devices_doc: dict[str, Any] | None = None
    if gate_for_this_cell and probe is not None:
        devices_doc, _ = pc.fetch_json(f"{probe.url}/v1/pair/devices")

    gate_version = (trusted_health or {}).get("version") if gate_for_this_cell else None
    version_mismatch = bool(gate_version and str(gate_version) != __version__)

    # Cell config, manifest, signature, audit, secrets, changes, hardware
    cfg: GateConfig | None = None
    cfg_error: str | None = None
    gate_yaml_text = ""
    if gate_yaml_path.is_file():
        try:
            gate_yaml_text = gate_yaml_path.read_text(encoding="utf-8")
            cfg = GateConfig.load(gate_yaml_path)
        except Exception as exc:  # noqa: BLE001
            cfg_error = str(exc)

    manifest_info: dict[str, Any] = {
        "present": manifest_path.is_file(),
        "valid": False,
        "status": "missing",
        "profile": None,
        "error": None,
    }
    stop_info: dict[str, Any] = {
        "declared": False,
        "kind": sm_mod.DEFAULT_KIND,
        "usable": False,
        "device_ids": [],
        "sentence": "No stop means declared yet.",
        "problem": None,
    }
    embodiment = cfg.embodiment if cfg is not None else None

    if manifest_path.is_file():
        try:
            md_text = manifest_path.read_text(encoding="utf-8")
            parsed_md = load_manifest(manifest_path)
            if not embodiment and parsed_md.embodiments:
                embodiment = next(iter(parsed_md.embodiments))
            declared, sm, real_ids, sentence = _manifest_stop_means_declared(md_text, parsed_md.data)
            stop_info = {
                "declared": declared,
                "kind": sm.kind,
                "usable": sm.usable,
                "device_ids": real_ids,
                "sentence": sentence,
                "problem": sm.problem,
                "decided_by": sm.decided_by,
            }
            if cfg is not None and not cfg.require_signed_manifest:
                manifest_info.update({"valid": True, "status": "unsigned_allowed"})
            else:
                pub_rel = cfg.public_key_path if cfg is not None else ".robot-gate/keys/robot_gate.pub.json"
                pub_path = resolve_key_file(cell / pub_rel) if pub_rel else None
                if pub_path is None or not pub_path.is_file():
                    manifest_info.update({
                        "valid": False,
                        "status": "missing_key",
                        "error": f"public key not found ({pub_rel})",
                    })
                else:
                    vr = verify_manifest_signature(
                        manifest_path,
                        pub_path,
                        expected_kid=cfg.signing_kid if cfg is not None else None,
                    )
                    manifest_info.update({
                        "valid": bool(vr.valid),
                        "status": "signed_valid" if vr.valid else "invalid",
                        "profile": vr.profile or "ed25519",
                        "error": vr.reason if not vr.valid else None,
                    })
        except Exception as exc:  # noqa: BLE001
            manifest_info.update({"valid": False, "status": "error", "error": str(exc)})

    # Audit chain
    audit_path = cell / (cfg.audit_path if cfg is not None else ".robot-gate/audit_log.jsonl")
    if audit_path.is_file():
        a_res = verify_audit_chain(audit_path)
        audit_info = {
            "present": True,
            "valid": bool(a_res.valid),
            "entries": int(a_res.record_count),
            "error": a_res.error if not a_res.valid else None,
        }
    else:
        audit_info = {"present": False, "valid": True, "entries": 0, "error": None}

    # Loose secrets
    loose_items = pc.loose_secrets(cell, state_dir=pdir) if cell.is_dir() else []
    loose_info = [
        {
            "path": str(item.path),
            "kind": item.kind,
            "mode": f"{item.mode:04o}",
            "fixable": item.fixable,
            "fix": item.chmod_line(),
            "description": item.describe(),
        }
        for item in loose_items
    ]

    # Change check
    change_info: dict[str, Any] = {
        "enforced": bool(cfg.hold_motion_on_open_changes) if cfg is not None else False,
        "ok_to_run": True,
        "latest_seq": None,
        "latest_verdict": None,
        "unrecorded_count": 0,
        "reason": "cell not initialized",
    }
    if cell_exists and cfg is not None:
        try:
            st = chg_mod.status(cell, cfg)
            change_info.update({
                "ok_to_run": bool(st.get("ok_to_run")),
                "latest_seq": st.get("latest_seq"),
                "latest_verdict": st.get("latest_verdict"),
                "unrecorded_count": len(st.get("unrecorded_changes") or []),
                "reason": str(st.get("reason") or ""),
            })
        except Exception as exc:  # noqa: BLE001
            change_info.update({"ok_to_run": False, "reason": f"change check error: {exc}"})

    # Serial port & cameras
    serial_choice = sp_mod.choose_servo_port(cfg.serial_port if cfg is not None else None)
    cameras = sorted(cfg.cameras.keys()) if (cfg is not None and isinstance(cfg.cameras, dict)) else []
    phone_camera = gye.camera_value(gate_yaml_text) if gate_yaml_text else None
    hardware_info = {
        "serial_port": serial_choice.port,
        "serial_source": serial_choice.source_word,
        "serial_pinned": bool(cfg is not None and cfg.serial_port),
        "serial_candidates": serial_choice.candidates,
        "cameras": cameras,
        "phone_camera": phone_camera,
    }

    # Phone link & paired phones
    link_info = pc.link_state(cell, state_dir=pdir, gate_port=port) if cell.is_dir() else {"on": False}
    paired_counts = {"paired": 0, "waiting": 0, "old": 0, "removed": 0}
    if isinstance(devices_doc, dict):
        for dev in devices_doc.get("devices") or []:
            if not isinstance(dev, dict):
                continue
            ds = pc.device_state(dev)
            if ds == "paired":
                paired_counts["paired"] += 1
            elif ds == "waiting":
                paired_counts["waiting"] += 1
            elif ds == pc.OLD_RECORD:
                paired_counts["old"] += 1
            elif ds == "removed":
                paired_counts["removed"] += 1

    # What the gate says about itself. /v1/ready names the tier ``tier`` and the HOLD
    # ``hold_latched``; /v1/health names the HOLD ``estop_latched``. What it does not say is
    # None, and no line here may turn that into "clear" or "L0".
    live = ready_doc if isinstance(ready_doc, dict) else {}
    health = trusted_health if gate_for_this_cell and isinstance(trusted_health, dict) else {}
    mode = live.get("mode") or health.get("mode")
    tier = live.get("tier") if isinstance(live.get("tier"), str) else None
    hold_latched = live_hold(live, health)
    change_blocked = golive.change_hold_blocks(live) or (change_info["enforced"] and not change_info["ok_to_run"])
    ready_flag = live.get("next") == "ready" and live.get("blocked_by") is None
    hold_plain = bringup.ready_plain(live).get("hold") if live and hold_latched else None

    # The stop line still names this cell's own stop means when the gate says nothing.
    known = live or {"stop_means": {**stop_info, "declared_in_robot_md": stop_info["declared"]},
                     "estop": {"declared": bool(stop_info["declared"])}}
    said = state.glance(known=known, unit_dir=unit_dir)
    not_answered = None if gate_for_this_cell else said
    more: list[str] = []
    if not cell_exists and not gate_yaml_path.exists() and not manifest_path.exists():
        cells = [c for c in gate_state.known_cells(unit_dir=unit_dir, port=port, workspace=other_cell_running)
                 if not pc._same_dir(c["dir"], cell)]
        not_here, more = gate_state.not_a_cell(cell, cells, known=known)
        problems, said, first = [not_here], None, False
    else:
        # A HOLD, and motors that are on without a good check, come before anything about files.
        first = said["status"] == glance_mod.HOLD or said["code"] == "motors_on"
        problems = _local_problems(
            cell, cell_exists=cell_exists, cfg_error=cfg_error, manifest=manifest_info, audit=audit_info,
            loose=loose_info, version=str(gate_version) if version_mismatch else None,
            gate_problem=None if first else not_answered, known=known)
        if not_answered is not None and not first:
            said = None  # it is in the list, after what is wrong with the files
    if said is not None:
        if said["code"] == "change_hold" and change_info["latest_verdict"] == "review" and change_info["latest_seq"]:
            said["action"] = {
                **said["action"], "text": f"Check change record {change_info['latest_seq']}. Then a person confirms it.",
                "command": f"robot-gate change confirm {change_info['latest_seq']} {_cell_flag(cell)} --by NAME"}
    ordered = [said, *problems] if first else [*problems, said]
    shown, *rest = [g for g in ordered if g is not None]
    also = [f"{g['reason']} {g['action']['text']}" for g in rest if g["status"] != glance_mod.GREEN] + more
    if gate_for_this_cell and link_info.get("on") is not True and paired_counts["paired"]:
        also.append("The phone link is off, so no phone can reach this robot. Turn it on: robot-gate phone on.")
    if linger is False and unit_info is not None:
        also.append("The gate stops when you log out. See robot-gate status --details.")

    integrity_ok = cell_exists and cfg_error is None and manifest_info["valid"] and audit_info["valid"] and not loose_info
    # A running gate has to say that no HOLD is on; a HOLD saved in the cell folder still counts.
    hold_ok = hold_latched is False or (not gate_for_this_cell and state.saved is None)
    blockers_ok = not version_mismatch and hold_ok and not change_blocked and other_cell_running is None
    ok = integrity_ok and blockers_ok and (not strict or (gate_for_this_cell and ready_flag))

    return {
        "ok": ok,
        "strict": strict,
        "cell": str(cell),
        # The one status, reason and next step every screen shows (robot_gate.glance).
        "glance": shown,
        "also": also,
        "exists": cell_exists,
        "embodiment": embodiment,
        "cli_version": __version__,
        "gate": {
            "running": gate_for_this_cell,
            "port": port,
            "url": pl.gate_url(port),
            "version": gate_version,
            "version_mismatch": version_mismatch,
            "listener": probe.listener if probe is not None else "error",
            "error": probe_err or (probe.error if (probe is not None and not gate_for_this_cell) else None),
            "other_cell": other_cell_running,
            "mode": mode,
            "trust_level": tier,
            "hold_latched": hold_latched,
            "hold_plain": hold_plain,
            # The HOLD saved in the cell folder, when the gate did not answer.
            "hold_saved": state.saved,
            # answered, slow, stopped, other_cell, other_user, not_shown or unreadable.
            "answer": state.answer,
            "ready": ready_flag,
            "status_plain": (said if gate_for_this_cell and said is not None else not_answered or shown)["reason"],
        },
        "service": {
            "unit": unit_info["unit"] if unit_info is not None else None,
            "unit_path": unit_info["path"] if unit_info is not None else None,
            "state": unit_state_str,
            "user_manager": user_mgr,
            "linger": linger,
        },
        "integrity": {
            "ok": integrity_ok,
            "config_error": cfg_error,
            "manifest": manifest_info,
            "audit": audit_info,
            "loose_secrets": loose_info,
        },
        "stop_means": stop_info,
        "changes": {**change_info, "blocked": change_blocked},
        "hardware": hardware_info,
        "phone": {
            "on": bool(link_info.get("on")),
            "address": link_info.get("address"),
            "port": link_info.get("port"),
            "camera": link_info.get("camera"),
            "problem": link_info.get("problem"),
            "devices": paired_counts,
        },
        "next": {"title": shown["action"]["text"], "command": shown["action"]["command"] or ""},
        "safety_notice": SOFTWARE_NOTICE,
    }


def format_status_lines(doc: dict[str, Any], *, details: bool = False) -> list[str]:
    """:func:`collect_status` for a terminal: the glance first (status, reason, next step, trust,
    stop means), then what else needs a look. ``details`` adds every fact, one line each."""
    lines = glance_mod.terminal_lines(doc["glance"], name=Path(doc["cell"]).name or None)
    lines.extend(f"  Also: {text}" for text in doc["also"])
    if not details:
        lines.append(f"  Details: robot-gate status --details {_cell_flag(Path(doc['cell']))}")
        return lines
    emb = doc.get("embodiment") or "not set up"
    lines += ["", f"Cell: {doc['cell']} ({emb})"]

    gate = doc["gate"]
    svc = doc["service"]
    if gate["running"]:
        unit_part = f" ({svc['unit']}: {svc['state'] or 'installed'})" if svc.get("unit") else ""
        ver_note = f" [CLI is {doc['cli_version']}]" if gate["version_mismatch"] else ""
        lines.append(f"  Gate      : running {gate['version'] or 'unknown'} on 127.0.0.1:{gate['port']}{unit_part}{ver_note}")
        hold_word = {True: "HOLD latched", False: "HOLD clear"}.get(gate["hold_latched"], "HOLD not known")
        mode_word = gate["mode"] or "mode not known"
        trust_word = gate["trust_level"] or "trust level not known"
        lines.append(f"  State     : {trust_word} ({mode_word}) | {hold_word} | {gate['status_plain']}")
    elif gate.get("other_cell"):
        lines.append(f"  Gate      : port {gate['port']} serves another cell ({gate['other_cell']})")
    else:
        unit_part = f" ({svc['unit']}: {svc['state'] or 'inactive'})" if svc.get("unit") else ""
        word = {gate_state.STOPPED: "not running", gate_state.SLOW: "no answer in time"}.get(gate["answer"], "not known")
        lines.append(f"  Gate      : {word} on 127.0.0.1:{gate['port']}{unit_part}")

    if not doc["exists"]:
        lines.append("  Integrity : not initialized (ROBOT.md or gate.yaml missing)")
    else:
        integ = doc["integrity"]
        m = integ["manifest"]
        m_txt = f"ROBOT.md signed ({m['profile']})" if m["status"] == "signed_valid" else (
            "ROBOT.md unsigned" if m["status"] == "unsigned_allowed" else f"ROBOT.md INVALID ({m['error'] or m['status']})"
        )
        a = integ["audit"]
        a_txt = (
            f"audit ok ({a['entries']} entries)" if (a["present"] and a["valid"]) else (
                "audit empty" if not a["present"] else f"audit BROKEN ({a['error']})"
            )
        )
        s_txt = "secrets ok" if not integ["loose_secrets"] else f"{len(integ['loose_secrets'])} loose secret(s)"
        lines.append(f"  Integrity : {m_txt} | {a_txt} | {s_txt}")

        sm = doc["stop_means"]
        flag = _cell_flag(Path(doc["cell"]))
        lines.append(f"  Stop means: [ok] {str(sm['sentence']).removeprefix('Stop means: ')}" if sm["declared"] else
                     f"  Stop means: cannot be used ({sm['problem']}). Set it again: robot-gate stop-means set {flag}"
                     if sm["problem"] else f"  Stop means: not declared yet. Run: robot-gate stop-means set {flag}")

        ch = doc["changes"]
        if ch["latest_seq"] is None:
            ch_txt = "no baseline yet"
        elif ch["unrecorded_count"]:
            ch_txt = f"#{ch['latest_seq']} ({ch['unrecorded_count']} unrecorded change(s))"
        else:
            ch_txt = f"#{ch['latest_seq']} {ch['latest_verdict']}"
        if ch["enforced"]:
            ch_txt += " (blocking motion)" if ch["blocked"] else " (enforced, ok)"
        lines.append(f"  Changes   : {ch_txt}")

        hw = doc["hardware"]
        cam_txt = ", ".join(hw["cameras"]) if hw["cameras"] else "none configured"
        lines.append(f"  Hardware  : serial {hw['serial_port']} ({hw['serial_source']}) | cameras: {cam_txt}")

        ph = doc["phone"]
        if ph["on"]:
            cam_on = "camera on" if ph.get("camera") else "camera off"
            paired_n = ph["devices"]["paired"]
            lines.append(
                f"  Phone link: on (https://{ph['address']}:{ph['port']}, {paired_n} paired phone(s), {cam_on})"
            )
        else:
            lines.append("  Phone link: off")

    if svc.get("linger") is False:
        lines.extend(pc.linger_lines("the cell service", _current_user(), False))

    lines.append(f"  Notice    : {doc['safety_notice']}")
    return lines


def cmd_status(
    args: Any,
    out: TextIO | None = None,
    *,
    unit_dir: Path | None = None,
) -> int:
    """``robot-gate status``: read-only one-screen status for any robot cell."""
    stream = out if out is not None else sys.stdout
    try:
        doc = collect_status(
            getattr(args, "dir", None),
            gate_port=int(getattr(args, "gate_port", pc.DEFAULT_GATE_PORT)),
            state_dir=getattr(args, "state_dir", None),
            unit_dir=unit_dir,
            strict=bool(getattr(args, "strict", False)),
        )
    except (ValueError, pl.LinkSetupError) as exc:
        if getattr(args, "json", False):
            stream.write(json.dumps({"ok": False, "error": str(exc)}, indent=2) + "\n")
        else:
            stream.write(f"error: {exc}\n")
        return 2

    if getattr(args, "json", False):
        stream.write(json.dumps(doc, indent=2) + "\n")
    else:
        for line in format_status_lines(doc, details=bool(getattr(args, "details", False))):
            stream.write(line + "\n")
    return 0 if doc["ok"] else 1


# --- 2. robot-gate setup --------------------------------------------------------------------


def _evaluate_setup_stages(
    cell: Path,
    *,
    preset: str,
    gate_port: int,
    unit_dir: Path | None = None,
    install_service: bool = True,
    init_change_baseline: bool = True,
    pin_serial: bool = True,
    serial_choice: sp_mod.ServoPortChoice | None = None,
) -> dict[str, Any]:
    """Compute the 6-stage idempotent setup plan for ``cell`` (100% read-only)."""
    cell = cell.expanduser().resolve()
    cflag = _cell_flag(cell)
    gate_yaml = cell / "gate.yaml"
    manifest_path = cell / "ROBOT.md"

    has_cell = gate_yaml.is_file() and manifest_path.is_file()
    cfg: GateConfig | None = None
    manifest_valid = False
    stop_declared = False
    stop_sentence = "Not declared yet."
    if has_cell:
        try:
            cfg = GateConfig.load(gate_yaml)
            md_text = manifest_path.read_text(encoding="utf-8")
            parsed = load_manifest(manifest_path)
            stop_declared, _sm, _ids, stop_sentence = _manifest_stop_means_declared(md_text, parsed.data)
            if not cfg.require_signed_manifest:
                manifest_valid = True
            else:
                pub = resolve_key_file(cell / cfg.public_key_path) if cfg.public_key_path else None
                if pub is not None and pub.is_file():
                    manifest_valid = bool(verify_manifest_signature(manifest_path, pub, expected_kid=cfg.signing_kid).valid)
        except Exception:  # noqa: BLE001
            cfg = None

    choice = serial_choice if serial_choice is not None else sp_mod.choose_servo_port(cfg.serial_port if cfg else None)
    unpinned_by_id = (
        pin_serial
        and has_cell
        and cfg is not None
        and not cfg.serial_port
        and choice.source_word == "by-id"
    )

    records = chg_mod.list_records(cell) if has_cell else []
    has_baseline = len(records) > 0

    probe, _ = _probe_cell_gate(gate_port)
    state = gate_state.judge(cell, gate_port, probe)
    unit_info = find_gate_unit_for_cell(cell, unit_dir=unit_dir)
    user_mgr = pc.user_manager_running()
    unit_active = bool(unit_info and user_mgr and pc.unit_state(unit_info["unit"]) == "active")
    # The same status, reason and next step as robot-gate status. Ready means what the gate's own
    # list says: every step done and nothing in the way.
    said = state.glance(unit_dir=unit_dir) if has_cell else None
    live = state.ready or {}
    cell_ready = state.hold is False and live.get("next") == "ready" and live.get("blocked_by") is None

    stages: list[dict[str, Any]] = []

    # 1. Cell scaffold & signing key
    if has_cell and manifest_valid:
        stages.append({"id": "init", "status": "done", "title": "Cell scaffolded and ROBOT.md signed", "command": None})
    elif has_cell and not manifest_valid:
        stages.append({
            "id": "init",
            "status": "todo",
            "title": "ROBOT.md exists but its signature does not verify",
            "command": f"robot-gate sign {cflag}",
        })
    else:
        stages.append({
            "id": "init",
            "status": "todo",
            "title": f"Scaffold signed ROBOT.md and gate.yaml ({preset})",
            "command": f"robot-gate init {cflag} --preset {shlex.quote(preset)}",
        })

    # 2. USB serial port pin (optional when no servo adapter is attached)
    if not pin_serial:
        stages.append({"id": "serial_port", "status": "optional", "title": "Serial port pin skipped (--no-pin-serial)", "command": None})
    elif cfg is not None and cfg.serial_port:
        stages.append({"id": "serial_port", "status": "done", "title": f"Serial port pinned ({cfg.serial_port})", "command": None})
    elif unpinned_by_id:
        stages.append({
            "id": "serial_port",
            "status": "todo",
            "title": f"Pin detected USB servo adapter ({choice.port})",
            "command": f"robot-gate setup {cflag}",
            "candidate": choice.port,
        })
    else:
        stages.append({
            "id": "serial_port",
            "status": "optional",
            "title": "No unique /dev/serial/by-id servo adapter plugged in (optional now)",
            "command": None,
        })

    # 3. Stop means declaration
    if stop_declared:
        stages.append({"id": "stop_means", "status": "done", "title": f"Stop means declared ({stop_sentence})", "command": None})
    else:
        stages.append({
            "id": "stop_means",
            "status": "todo",
            "title": "Declare how a person stops this robot in ROBOT.md",
            "command": f"robot-gate stop-means set {cflag}",
        })

    # 4. Change Check baseline
    if not init_change_baseline:
        stages.append({"id": "change_baseline", "status": "optional", "title": "Baseline change record skipped", "command": None})
    elif has_baseline:
        stages.append({"id": "change_baseline", "status": "done", "title": f"Change Check baseline recorded ({len(records)} record(s))", "command": None})
    else:
        stages.append({
            "id": "change_baseline",
            "status": "todo",
            "title": "Record initial Change Check baseline (#1)",
            "command": f"robot-gate change {cflag} --sim-only",
        })

    # 5. Background service
    if not install_service:
        stages.append({"id": "service", "status": "optional", "title": "Background service skipped (--no-service)", "command": None})
    elif state.answered or state.answer == gate_state.SLOW or unit_active:
        u_label = unit_info["unit"] if unit_info else f"port {gate_port}"
        stages.append({"id": "service", "status": "done", "title": f"Gate service running ({u_label})", "command": None})
    elif unit_info is not None and user_mgr:
        stages.append({
            "id": "service",
            "status": "todo",
            "title": f"Start installed user service ({unit_info['unit']})",
            "command": f"systemctl --user start {unit_info['unit']}",
        })
    elif user_mgr:
        stages.append({
            "id": "service",
            "status": "todo",
            "title": "Install and start systemd user service",
            "command": f"robot-gate install-systemd --user-unit {cflag} --port {gate_port} --now",
        })
    else:
        stages.append({
            "id": "service",
            "status": "optional",
            "title": "No systemd user manager here; start gate in a terminal",
            "command": f"robot-gate serve {cflag} --port {gate_port} --open",
        })

    # 6. Phone pairing & go-live checklist
    if cell_ready:
        stages.append({"id": "go_live", "status": "done", "title": "Ready for bounded moves (go-live checklist complete)", "command": None})
    elif state.answered and said is not None:
        # The gate runs: its own next step, not a general one.
        stages.append({
            "id": "go_live",
            "status": "todo",
            "title": f"Go live. {said['reason']}",
            "command": said["action"]["command"],
        })
    else:
        stages.append({
            "id": "go_live",
            "status": "todo",
            "title": "Finish phone pairing and live check",
            "command": f"robot-gate go-live {cflag}",
        })

    # Mark the first "todo" stage as "now"
    first_todo: dict[str, Any] | None = None
    for st in stages:
        if st["status"] == "todo":
            st["status"] = "now"
            first_todo = st
            break

    held = said is not None and said["status"] == glance_mod.HOLD
    if first_todo is not None:
        nxt = {"title": first_todo["title"], "command": first_todo["command"]}
        if first_todo["id"] == "go_live" and state.answered and said is not None:
            nxt["title"] = glance_mod.next_line(said).removeprefix("Next, ")
    else:
        nxt = {"title": "Cell setup complete", "command": f"robot-gate status {cflag}"}
    if held and said is not None:
        nxt = {"title": glance_mod.next_line(said).removeprefix("Next, "), "command": said["action"]["command"]}
    others = [] if has_cell else [c["dir"] for c in gate_state.known_cells(
        unit_dir=unit_dir, workspace=state.other_cell, port=gate_port) if not pc._same_dir(c["dir"], cell)]
    core_done = all(st["status"] in ("done", "optional") for st in stages if st["id"] != "go_live")
    all_done = all(st["status"] in ("done", "optional") for st in stages)
    return {
        "ok": all_done,
        "core_ready": core_done,
        "cell": str(cell),
        "preset": preset,
        "gate_port": gate_port,
        "stages": stages,
        "next": nxt,
        "hold_latched": state.hold,
        "glance": said,
        "other_cells": others,
        "safety_notice": SOFTWARE_NOTICE,
    }


def _ask_yes_no(prompt: str, *, default_yes: bool, ask: Callable[[str], str]) -> bool:
    suffix = "[Y/n] " if default_yes else "[y/N] "
    try:
        ans = (ask(f"{prompt} {suffix}") or "").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    if not ans:
        return default_yes
    return ans in ("y", "yes")


def _print_setup_plan(plan: dict[str, Any], stream: TextIO) -> None:
    said = plan["glance"]
    if said is not None and said["status"] == glance_mod.HOLD:
        # A HOLD is the first line, whatever else the list says.
        stream.write(f"{glance_mod.MARKS[glance_mod.HOLD]}  {Path(plan['cell']).name}: {said['reason']}\n")
    stream.write(f"Setup checklist for {plan['cell']}:\n")
    tags = {"done": "[done]", "now": "[now ]", "todo": "[todo]", "optional": "[opt ]"}
    for st in plan["stages"]:
        tag = tags.get(st["status"], "[    ]")
        stream.write(f"  {tag} {st['title']}\n")
    for other in plan["other_cells"]:
        stream.write(f"  This computer already has a cell: robot-gate status {_cell_flag(Path(other))}\n")
    stream.write(f"  Notice: {plan['safety_notice']}\n")
    stream.write(f"Next: {plan['next']['title']}\n")
    if plan["next"]["command"]:
        stream.write(f"  {plan['next']['command']}\n")


def cmd_setup(
    args: Any,
    out: TextIO | None = None,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    env: dict[str, str] | None = None,
    ask: Callable[[str], str] | None = None,
    unit_dir: Path | None = None,
    serial_choice: sp_mod.ServoPortChoice | None = None,
) -> int:
    """``robot-gate setup``: idempotent guided setup for a new or partial robot cell."""
    stream = out if out is not None else sys.stdout
    cell = Path(getattr(args, "dir", ".") or ".").expanduser().resolve()
    preset = str(getattr(args, "preset", "so-arm101") or "so-arm101")
    org = str(getattr(args, "org", "Graft Robotics") or "Graft Robotics")
    kid = str(getattr(args, "kid", "local-dev-1") or "local-dev-1")
    gate_port = pl.check_port(int(getattr(args, "gate_port", pc.DEFAULT_GATE_PORT)), what="--gate-port")
    install_service = not bool(getattr(args, "no_service", False))
    init_baseline = not bool(getattr(args, "no_change_baseline", False))
    pin_serial = not bool(getattr(args, "no_pin_serial", False))
    check_only = bool(getattr(args, "check", False))
    as_json = bool(getattr(args, "json", False))
    assume_yes = bool(getattr(args, "yes", False))

    plan = _evaluate_setup_stages(
        cell,
        preset=preset,
        gate_port=gate_port,
        unit_dir=unit_dir,
        install_service=install_service,
        init_change_baseline=init_baseline,
        pin_serial=pin_serial,
        serial_choice=serial_choice,
    )
    if check_only or as_json:
        if as_json:
            stream.write(json.dumps(plan, indent=2) + "\n")
        else:
            _print_setup_plan(plan, stream)
        return 0 if plan["core_ready"] else 1

    env_map = dict(os.environ) if env is None else env
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else stream
    refusal = pc.person_only("robot-gate setup", stdin=in_stream, stdout=out_stream, env=env_map)
    if refusal:
        stream.write(refusal + "\n")
        stream.write(f"Read-only check: robot-gate setup --check {_cell_flag(cell)}\n")
        return 2

    asker = ask or input
    actions_taken: list[str] = []

    # Stage 1: Scaffold signed cell if missing
    stage_map = {st["id"]: st for st in plan["stages"]}
    if stage_map["init"]["status"] != "done":
        if (cell / "ROBOT.md").is_file() and (cell / "gate.yaml").is_file():
            stream.write(f"ROBOT.md in {cell} exists but its signature did not verify. Inspect it, then run:\n")
            stream.write(f"  robot-gate sign {_cell_flag(cell)}\n")
            return 1
        if serving_gate_info(cell) is not None:
            stream.write(f"error: a gate already serves {cell}. Stop it before re-initializing.\n")
            return 2
        from .cli import _cmd_init

        init_args = Namespace(
            dir=str(cell),
            preset=preset,
            org=org,
            kid=kid,
            sign=True,
            force=False,
            with_gateway=False,
            with_robot_md=False,
            with_rcan=False,
            rrf_url=None,
            with_hal=False,
            with_cell_memory=False,
            with_local_vlm=False,
            with_micro_head=False,
        )
        rc = _cmd_init(init_args)
        if rc != 0:
            return rc
        actions_taken.append("init")

    # Stage 2: Pin unique USB /dev/serial/by-id adapter if detected and unpinned
    cfg = GateConfig.load(cell / "gate.yaml")
    choice = serial_choice if serial_choice is not None else sp_mod.choose_servo_port(cfg.serial_port)
    if pin_serial and not cfg.serial_port and choice.source_word == "by-id":
        if assume_yes or _ask_yes_no(f"Pin serial_port in gate.yaml to {choice.port}?", default_yes=True, ask=asker):
            try:
                if gye.write_serial_port(cell / "gate.yaml", choice.port):
                    stream.write(f"Pinned serial_port in gate.yaml -> {choice.port}\n")
                    actions_taken.append("serial_port")
                    cfg = GateConfig.load(cell / "gate.yaml")
            except gye.GateYamlEditError as exc:
                stream.write(f"Note: could not pin serial_port ({exc}); continuing.\n")

    # Stage 3: Declare stop means if missing
    md_text = (cell / "ROBOT.md").read_text(encoding="utf-8")
    parsed_md = load_manifest(cell / "ROBOT.md")
    stop_declared, _, _, _ = _manifest_stop_means_declared(md_text, parsed_md.data)
    if not stop_declared:
        sm_kind = getattr(args, "stop_means", None)
        sm_reason = getattr(args, "stop_reason", None)
        sm_by = getattr(args, "by", None)
        if sm_kind or assume_yes or _ask_yes_no("Declare how a person stops this robot in ROBOT.md now?", default_yes=True, ask=asker):
            sm_args = Namespace(
                dir=str(cell),
                gate_port=gate_port,
                kind=sm_kind,
                reason=sm_reason,
                by=sm_by,
            )
            rc = golive.cmd_stop_means_set(sm_args, out=stream, stdin=in_stream, stdout=out_stream, env=env_map)
            if rc != 0:
                stream.write("Setup paused at stop-means declaration.\n")
                return rc
            actions_taken.append("stop_means")

    # Stage 4: Record initial Change Check baseline (#1)
    if init_baseline and not chg_mod.list_records(cell):
        try:
            receipt = run_gate_check(cell, cfg, sim_only=True, enforce_change_check=False)
            res = chg_mod.record_change(cell, cfg, receipt=receipt, sim_only=True)
            if res.record is not None:
                stream.write(f"Recorded initial Change Check baseline #{res.record['seq']} ({res.record['verdict']}).\n")
                actions_taken.append("change_baseline")
        except Exception as exc:  # noqa: BLE001
            stream.write(f"Note: skipped initial Change Check baseline ({exc}). Run: robot-gate change {_cell_flag(cell)}\n")

    # Stage 5: Install and start systemd user unit if available and not already running
    if install_service:
        probe, _ = _probe_cell_gate(gate_port)
        trusted = probe.trusted_health if probe is not None else None
        running_here = bool(trusted and (not trusted.get("workspace") or pc._same_dir(trusted["workspace"], cell)))
        unit_info = find_gate_unit_for_cell(cell, unit_dir=unit_dir)
        if not running_here and unit_info is None and pc.user_manager_running():
            if assume_yes or _ask_yes_no("Install and start the background user service now?", default_yes=True, ask=asker):
                from .cli import _install_user_unit

                svc_args = Namespace(
                    dir=str(cell),
                    port=gate_port,
                    host="127.0.0.1",
                    user=None,
                    out=None,
                    user_unit=True,
                    now=True,
                    json=False,
                )
                rc = _install_user_unit(svc_args, cell)
                if rc != 0:
                    stream.write("Setup paused while starting the background service.\n")
                    return rc
                actions_taken.append("service")

    # Final refreshed checklist
    final_plan = _evaluate_setup_stages(
        cell,
        preset=preset,
        gate_port=gate_port,
        unit_dir=unit_dir,
        install_service=install_service,
        init_change_baseline=init_baseline,
        pin_serial=pin_serial,
        serial_choice=serial_choice,
    )
    stream.write("\n")
    _print_setup_plan(final_plan, stream)
    return 0


# --- 3. robot-gate upgrade ------------------------------------------------------------------


def _build_upgrade_spec(
    *,
    target_version: str | None,
    from_path: str | None,
    extras: str,
) -> tuple[str, bool]:
    """Return ``(uv_spec, use_refresh)`` or raise ``ValueError``."""
    if target_version and from_path:
        raise ValueError("pass either --version or --from-path, not both")
    cleaned_extras = str(extras or "robot").strip()
    if cleaned_extras.lower() == "none" or cleaned_extras == "":
        bracket = ""
    else:
        if not EXTRAS_RE.fullmatch(cleaned_extras):
            raise ValueError(f"invalid --extras value: {extras!r}")
        bracket = f"[{cleaned_extras}]"

    if from_path:
        src = Path(from_path).expanduser().resolve()
        if not src.is_dir() or not (src / "pyproject.toml").is_file():
            raise ValueError(f"--from-path must be a directory containing pyproject.toml: {src}")
        return f"{src}{bracket}", False

    if target_version:
        ver = str(target_version).strip()
        if not VERSION_RE.fullmatch(ver):
            raise ValueError(f"invalid --version value: {target_version!r}")
        return f"robot-gate{bracket}=={ver}", True

    return f"robot-gate{bracket}", True


def _wait_for_gate_health(port: int, *, wait_s: float = 15.0, interval_s: float = 0.5) -> dict[str, Any] | None:
    deadline = time.monotonic() + max(0.0, wait_s)
    url = f"{pl.gate_url(port)}/v1/health"
    while True:
        doc, _ = pc.fetch_json(url, timeout=2.0)
        if isinstance(doc, dict) and doc.get("version"):
            return doc
        if time.monotonic() >= deadline:
            return None
        time.sleep(interval_s)


def cmd_upgrade(
    args: Any,
    out: TextIO | None = None,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    env: dict[str, str] | None = None,
    ask: Callable[[str], str] | None = None,
    unit_dir: Path | None = None,
    wait_s: float = 15.0,
) -> int:
    """``robot-gate upgrade``: repeatable in-place upgrade for any robot cell."""
    stream = out if out is not None else sys.stdout
    as_json = bool(getattr(args, "json", False))
    check_only = bool(getattr(args, "check", False))
    assume_yes = bool(getattr(args, "yes", False))

    try:
        spec, use_refresh = _build_upgrade_spec(
            target_version=getattr(args, "version", None),
            from_path=getattr(args, "from_path", None),
            extras=str(getattr(args, "extras", "robot") or "robot"),
        )
        req_port = pl.check_port(int(getattr(args, "gate_port", pc.DEFAULT_GATE_PORT)), what="--gate-port")
        explicit_service = getattr(args, "service", None)
        explicit_unit = validate_unit_name(explicit_service) if explicit_service else None
    except (ValueError, pl.LinkSetupError) as exc:
        if as_json:
            stream.write(json.dumps({"ok": False, "error": str(exc)}, indent=2) + "\n")
        else:
            stream.write(f"error: {exc}\n")
        return 2

    probe, probe_err = _probe_cell_gate(req_port)
    trusted = probe.trusted_health if probe is not None else None
    cell = pc.resolve_cell_dir(getattr(args, "dir", None), trusted)
    pdir = pc.state_dir_for(cell, getattr(args, "state_dir", None))

    unit_info = find_gate_unit_for_cell(cell, unit_dir=unit_dir)
    unit_name = explicit_unit or (unit_info["unit"] if unit_info is not None else None)
    port = req_port
    if explicit_unit is None and unit_info is not None and req_port == pc.DEFAULT_GATE_PORT and unit_info["port"] != port:
        port = unit_info["port"]
        probe, probe_err = _probe_cell_gate(port)
        trusted = probe.trusted_health if probe is not None else None

    state = gate_state.judge(cell, port, probe)
    gate_running = state.answered
    running_version = (trusted or {}).get("version") if gate_running else None
    armed: bool | None = None
    full_auto: bool | None = None
    # A HOLD saved in the cell folder counts too: the gate starts with it.
    hold_latched = state.hold is True
    if gate_running and probe is not None:
        armed, full_auto = pc.gate_motion(probe.url)

    user_mgr = pc.user_manager_running()
    unit_active = bool(unit_name and user_mgr and pc.unit_state(unit_name) == "active")
    phone_was_active = bool(user_mgr and pc.unit_active(pc.UNIT_NAME))

    uv_argv = ["uv", "tool", "install", "--force", *(["--refresh"] if use_refresh else []), spec]
    planned_commands: list[str] = []
    if unit_name and unit_active:
        planned_commands.append(f"systemctl --user stop {unit_name}")
    planned_commands.append(" ".join(shlex.quote(a) for a in uv_argv))
    planned_commands.append(f"tighten permissions on {cell / '.robot-gate'} (group/other bits off)")
    if unit_name:
        planned_commands.append(f"systemctl --user start {unit_name}")
        planned_commands.append(f"wait for http://127.0.0.1:{port}/v1/health")
    if phone_was_active:
        planned_commands.append(f"verify phone link (robot-gate phone on {_cell_flag(cell)} --gate-port {port} if needed)")

    cflag = _cell_flag(cell)
    upg_flags = [cflag]
    if getattr(args, "version", None):
        upg_flags.append(f"--version {shlex.quote(str(args.version).strip())}")
    if getattr(args, "from_path", None):
        upg_flags.append(f"--from-path {shlex.quote(str(Path(args.from_path).expanduser().resolve()))}")
    if getattr(args, "service", None):
        upg_flags.append(f"--service {shlex.quote(unit_name or str(args.service))}")
    extras_arg = str(getattr(args, "extras", "robot") or "robot").strip()
    if extras_arg != "robot":
        upg_flags.append(f"--extras {shlex.quote(extras_arg)}")
    upg_cmd = f"robot-gate upgrade {' '.join(upg_flags)}"
    hold_release_cmd = f"robot-gate hold release {cflag}"
    # The motors may be on, or nothing can tell: a gate that runs and does not answer is not
    # stopped by an upgrade.
    no_answer = state.answer == gate_state.SLOW and unit_active
    armed_refused = armed is True or full_auto is True or no_answer
    held_words = ""
    if hold_latched:
        held_words = state.glance(unit_dir=unit_dir)["reason"]
        if "HOLD" not in held_words.split(".", 1)[0]:
            held_words = f"HOLD is on. {held_words}"
    if no_answer:
        refused = "Refused: the gate runs but did not answer, so this command cannot tell whether the motors are on."
        refused_next = f"Next, on the Pi: wait 10 seconds, then run {upg_cmd}"
    else:
        refused = "Refused: the robot is armed or in full auto (the motors are on)."
        refused_next = f"Next, on the phone: {bringup.PHONE_SCREEN}, then Drop to L0 and disarm. Then run: {upg_cmd}"

    plan_doc: dict[str, Any] = {
        "ok": not armed_refused,
        "dry_run": check_only or as_json,
        "cell": str(cell),
        "cli_version": __version__,
        "running_version": running_version,
        "target_spec": spec,
        "service": unit_name,
        "service_active": unit_active,
        "port": port,
        "armed": armed,
        "full_auto": full_auto,
        "hold_latched": hold_latched,
        "phone_link_active": phone_was_active,
        "commands": planned_commands,
        "hold_notice": (
            f"{held_words} After upgrading, release it at the robot: {hold_release_cmd}"
            if hold_latched
            else None
        ),
        "error": (
            refused
            if armed_refused
            else probe_err
        ),
        "next": refused_next if armed_refused else hold_release_cmd if hold_latched else f"robot-gate go-live {cflag}",
        "safety_notice": SOFTWARE_NOTICE,
    }

    if armed_refused:
        if as_json:
            stream.write(json.dumps(plan_doc, indent=2) + "\n")
        else:
            stream.write(f"error: {plan_doc['error']}\n")
            stream.write(refused_next + "\n")
        return 1

    if check_only or as_json:
        if as_json:
            stream.write(json.dumps(plan_doc, indent=2) + "\n")
        else:
            stream.write(f"Upgrade plan for {cell}:\n")
            stream.write(f"  Current   : CLI {__version__} | running gate {running_version or 'not running'}\n")
            stream.write(f"  Target    : {spec}\n")
            stream.write(f"  Service   : {unit_name or 'none detected (CLI install only)'}\n")
            if hold_latched:
                stream.write(f"  HOLD      : {plan_doc['hold_notice']}\n")
            stream.write("  Steps:\n")
            for idx, cmd_str in enumerate(planned_commands, start=1):
                stream.write(f"    {idx}. {cmd_str}\n")
            stream.write(f"  Notice    : {SOFTWARE_NOTICE}\n")
            stream.write(f"Next: run without --check in a terminal at the robot: {upg_cmd}\n")
        return 0

    env_map = dict(os.environ) if env is None else env
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else stream
    refusal = pc.person_only("robot-gate upgrade", stdin=in_stream, stdout=out_stream, env=env_map)
    if refusal:
        stream.write(refusal + "\n")
        stream.write(f"Dry-run preview: robot-gate upgrade --check {cflag}\n")
        return 2

    if shutil.which("uv") is None and globals()["run_maintain_tool"] is _DEFAULT_MAINTAIN_TOOL:
        stream.write("error: `uv` is not on PATH. Install uv or upgrade with your package manager.\n")
        return 2

    stream.write(f"Upgrade for {cell}:\n")
    stream.write(f"  Current : CLI {__version__} | running gate {running_version or 'not running'}\n")
    stream.write(f"  Target  : {spec}\n")
    stream.write(f"  Service : {unit_name or 'none detected (CLI install only)'}\n")
    if hold_latched:
        stream.write(f"  Notice  : {plan_doc['hold_notice']}\n")
    for idx, cmd_str in enumerate(planned_commands, start=1):
        stream.write(f"  {idx}. {cmd_str}\n")

    asker = ask or input
    if not assume_yes and not _ask_yes_no("Proceed with upgrade?", default_yes=False, ask=asker):
        stream.write("Cancelled. Nothing was changed.\n")
        return 1

    stopped_unit = False
    if unit_name and unit_active:
        stream.write(f"Stopping {unit_name}...\n")
        res = _mtool(["systemctl", "--user", "stop", unit_name], unit=unit_name, timeout=30.0)
        if res.returncode != 0:
            stream.write(f"error: could not stop {unit_name}: {(res.stderr or res.stdout).strip()}\n")
            return 1
        stopped_unit = True

    stream.write(f"Installing {spec}...\n")
    inst = _mtool(uv_argv, unit=unit_name, timeout=300.0)
    if inst.returncode != 0:
        stream.write(f"error: uv tool install failed: {(inst.stderr or inst.stdout).strip()}\n")
        if stopped_unit and unit_name:
            stream.write(f"Restarting previous {unit_name} so the cell is not left stopped...\n")
            _mtool(["systemctl", "--user", "start", unit_name], unit=unit_name, timeout=30.0)
        return 1

    fixed_perms, perm_problems = _tighten_cell_secrets(cell, state_dir=pdir)
    for fp in fixed_perms:
        stream.write(f"Tightened secret permission: {fp}\n")
    for prob in perm_problems:
        stream.write(f"Warning: secret permission needs attention: {prob}\n")

    exe = (unit_info or {}).get("exe") or shutil.which("robot-gate") or "robot-gate"
    ver_res = _mtool([exe, "--version"], unit=unit_name, timeout=30.0)
    new_cli_ver = (ver_res.stdout or "").strip().replace("robot-gate ", "") if ver_res.returncode == 0 else None

    health_after: dict[str, Any] | None = None
    if unit_name:
        stream.write(f"Starting {unit_name}...\n")
        start_res = _mtool(["systemctl", "--user", "start", unit_name], unit=unit_name, timeout=30.0)
        if start_res.returncode != 0:
            stream.write(f"error: could not start {unit_name}: {(start_res.stderr or start_res.stdout).strip()}\n")
            return 1
        health_after = globals()["_wait_for_gate_health"](port, wait_s=wait_s)
        if health_after is None:
            stream.write(f"error: {unit_name} started, but http://127.0.0.1:{port}/v1/health did not answer within {wait_s:.0f}s.\n")
            stream.write(f"Check logs: journalctl --user -u {unit_name} -n 40\n")
            return 1

    if phone_was_active:
        lstate = pc.link_state(cell, state_dir=pdir, gate_port=port)
        if not lstate.get("on"):
            stream.write("Refreshing phone link...\n")
            _mtool([exe, "phone", "on", "--dir", str(cell), "--gate-port", str(port)], unit=unit_name, timeout=30.0)

    # Re-check HOLD after restart so the final Next: line is always accurate
    hold_after = hold_latched
    if health_after is not None:
        ready_after, _ = pc.fetch_json(f"{pl.gate_url(port)}/v1/ready")
        # A HOLD survives a restart: when the new gate does not say, the one from before stands.
        now_held = live_hold(ready_after, health_after)
        hold_after = hold_latched if now_held is None else now_held

    new_gate_ver = (health_after or {}).get("version") or new_cli_ver or "unknown"
    stream.write(f"Upgraded robot-gate: {running_version or __version__} -> {new_gate_ver}\n")
    if unit_name:
        stream.write(f"  Service : {unit_name} active on http://127.0.0.1:{port}\n")
    stream.write(f"  Notice  : {SOFTWARE_NOTICE}\n")
    if hold_after:
        stream.write("  HOLD    : software HOLD is latched (motors are locked).\n")
        stream.write(f"Next: {hold_release_cmd}\n")
    else:
        stream.write(f"Next: robot-gate go-live {cflag}\n")
    return 0


__all__ = [
    "SOFTWARE_NOTICE",
    "check_upgrade_argv",
    "cmd_setup",
    "cmd_status",
    "cmd_upgrade",
    "collect_status",
    "find_gate_unit_for_cell",
    "format_status_lines",
    "parse_gate_unit",
    "run_maintain_tool",
    "validate_unit_name",
]
