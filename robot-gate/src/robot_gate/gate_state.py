"""What the terminal commands and the Python tool server know about a cell's gate, read one way.

``robot-gate status``, ``setup``, ``upgrade``, ``go-live``, ``phone status``, ``hold``,
``hold release`` and the tool server take the HOLD, the trust level and the motors from
:func:`read`: ``GET /v1/ready`` first (it carries the glance, ``robot_gate.glance``), then what an
older gate sends. A gate that did not answer is told apart from a gate that is stopped, and the
HOLD the gate saved in the cell folder is still named then. What nothing said is None: "not
known", never good news.

Reads only (GET requests and files of the cell). It changes nothing and decides nothing.
Software only (0 PL/SIL).
"""

from __future__ import annotations

import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import bringup
from . import glance as glance_mod
from . import phone_cli as pc
from . import phone_link as pl
from . import stop_means as sm_mod

#: ``GateState.answer``: this cell's gate answered; it runs but did not answer in time; nothing
#: listens there; the port serves another cell; another user holds the port; this computer does
#: not show who holds the port; the port cannot be read (a gate served with TLS).
ANSWERED, SLOW, STOPPED = "answered", "slow", "stopped"
OTHER_CELL, OTHER_USER, NOT_SHOWN, UNREADABLE = "other_cell", "other_user", "not_shown", "unreadable"

HOLD_RELEASE = bringup.HOLD_RELEASE


def cell_flag(cell: Path | str) -> str:
    return f"--dir {shlex.quote(str(cell))}"


def live_hold(ready_doc: Any, health: Any) -> bool | None:
    """Is a software HOLD latched? ``GET /v1/ready`` says ``hold_latched`` and ``GET /v1/health``
    says ``estop_latched``. None when the gate did not say: never read that as "clear"."""
    for doc, key in ((ready_doc, "hold_latched"), (health, "estop_latched")):
        value = doc.get(key) if isinstance(doc, dict) else None
        if isinstance(value, bool):
            return value
    return None


def with_dir(g: dict[str, Any], cell: Path | str) -> dict[str, Any]:
    """The gate's own glance, with ``--dir`` added to its command (the gate does not send it)."""
    action = dict(g["action"])
    command = action.get("command")
    if command and command.startswith("robot-gate ") and "--dir" not in command:
        action["command"] = f"{command} {cell_flag(cell)}"
    return {**g, "action": action}


def of_reply(ready: Any, health: Any = None, *, cell: Path | str | None = None) -> dict[str, Any]:
    """The glance of a gate that answered. An older gate sends none: it is worked out here from
    the same reply, and a HOLD whose record says it is not complete is still named as one."""
    doc = dict(ready) if isinstance(ready, dict) else {}
    doc["hold_latched"] = live_hold(doc, health)
    g = glance_mod.of_ready(doc, cell=cell)
    if g is not doc.get("glance") and isinstance(doc.get("hold"), dict):
        # As scripts/glance.mjs reads the same older reply.
        g = glance_mod.glance(doc, last_hold=older_last_hold(doc["hold"]), cell=cell)
    return with_dir(g, cell) if cell is not None else g


def older_last_hold(hold: dict[str, Any]) -> dict[str, Any] | None:
    if hold.get("complete") is not False:
        return None
    told = hold.get("watchdog_notified")
    return {"complete": False, "watchdog_notified": told,
            "step_errors": [] if told is False else ["microduck_stop"]}


# --- The HOLD saved in the cell folder --------------------------------------------------------


def saved_hold(cell: Path) -> dict[str, Any] | None:
    """The HOLD the gate wrote to the cell folder, so that a restart keeps it: ``{"at", "reason"}``,
    or None when no HOLD is saved. Read with the gate's own reader."""
    from .server import hold_file_time, read_hold_file

    latched, reason = read_hold_file(Path(cell))
    return {"at": hold_file_time(Path(cell)), "reason": reason} if latched else None


# --- The cells and services of this computer --------------------------------------------------


def is_cell(folder: Path | str) -> bool:
    return (Path(folder) / "gate.yaml").is_file()


def known_cells(*, unit_dir: Path | None = None, workspace: Any = None,
                port: int = pc.DEFAULT_GATE_PORT) -> list[dict[str, Any]]:
    """The robot cells this computer knows: each one an installed gate service serves, and the
    one a running gate named (``workspace``). ``{"dir", "unit", "port"}``, each cell once."""
    from .maintain import parse_gate_unit

    out: list[dict[str, Any]] = []

    def add(folder: str, unit: str | None, at: int) -> None:
        if is_cell(folder) and not any(pc._same_dir(folder, c["dir"]) for c in out):
            out.append({"dir": folder, "unit": unit, "port": at})

    base = unit_dir if unit_dir is not None else pc.user_unit_dir()
    try:
        paths = sorted(p for p in base.glob("*.service") if p.is_file() and not p.is_symlink())
    except OSError:
        paths = []
    for path in paths:
        try:
            parsed = parse_gate_unit(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError):
            continue
        if parsed is not None:
            add(parsed["dir"], path.name, parsed["port"])
    if isinstance(workspace, str) and workspace.strip():
        add(str(Path(workspace).expanduser().resolve()), None, port)
    return out


def port_for(cell: Path, asked: int, *, unit_dir: Path | None = None) -> int:
    """The port of ``cell``'s own service when the caller named no other port (``asked`` is the
    default), so a computer with two cells never asks the wrong gate."""
    if asked != pc.DEFAULT_GATE_PORT:
        return asked
    from .maintain import find_gate_unit_for_cell

    unit = find_gate_unit_for_cell(cell, unit_dir=unit_dir)
    return unit["port"] if unit is not None else asked


def start_command(cell: Path, *, port: int = pc.DEFAULT_GATE_PORT, unit_dir: Path | None = None) -> str:
    """The command that starts this cell's gate: its own service when one is installed, else the
    command that installs one, else (no service manager here) the gate in a terminal."""
    from .maintain import find_gate_unit_for_cell

    unit = find_gate_unit_for_cell(cell, unit_dir=unit_dir)
    if unit is not None:
        return f"systemctl --user start {unit['unit']}"
    flag = cell_flag(cell)
    at = "" if port == pc.DEFAULT_GATE_PORT else f" --port {port}"
    if pc.user_manager_running():
        return f"robot-gate install-systemd --user-unit {flag}{at} --now"
    return f"robot-gate serve {flag} --port {port} --open"


def start_step(arg_dir: str | None, *, port: int = pc.DEFAULT_GATE_PORT) -> str:
    """How to start the gate a phone command needs, with real names only: the folder given, else
    this folder when it is a cell, else the one cell this computer knows."""
    here = Path(arg_dir).expanduser().resolve() if arg_dir else Path(".").resolve()
    if arg_dir or is_cell(here):
        return start_command(here, port=port)
    cells = known_cells(port=port)
    if len(cells) == 1:
        return start_command(Path(cells[0]["dir"]), port=port)
    return "robot-gate status, in the cell's folder, shows how"


def not_a_cell(folder: Path, cells: list[dict[str, Any]], *, command: str = "robot-gate status",
               known: Any = None) -> tuple[dict[str, Any], list[str]]:
    """``(glance, more lines)`` for a folder that is no robot cell. The cells this computer knows
    come first, so nobody is led to make a second one by mistake."""
    if not cells:
        return glance_mod.local("not_set_up", "Set up this cell", "This folder is not a robot cell yet.",
                                "Set up the cell.", command=f"robot-gate setup {cell_flag(folder)}", ready=known), []
    first, *rest = cells
    text = (f"Look at the cell on this computer: {Path(first['dir']).name}." if not rest else
            f"Look at one of the {len(cells)} cells on this computer. The first is {Path(first['dir']).name}.")
    g = glance_mod.local("not_a_cell", "Go to the cell", "This folder is not a robot cell.", text,
                         command=f"{command} {cell_flag(first['dir'])}", ready=known)
    more = [f"{Path(c['dir']).name}: {command} {cell_flag(c['dir'])}" for c in rest]
    return g, [*more, f"To make a new cell in this folder: robot-gate setup {cell_flag(folder)}"]


# --- One read ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class GateState:
    """One reading of the gate that serves ``cell`` on 127.0.0.1:``port``."""

    cell: Path
    port: int
    answer: str
    ready: dict[str, Any] | None = None
    health: dict[str, Any] | None = None
    other_cell: str | None = None
    #: The HOLD saved in the cell folder. Read only when this cell's gate did not answer.
    saved: dict[str, Any] | None = None

    @property
    def answered(self) -> bool:
        return self.answer == ANSWERED

    @property
    def hold(self) -> bool | None:
        """True, False, or None when nothing says."""
        if self.answered:
            return live_hold(self.ready, self.health)
        return True if self.saved is not None else None

    @property
    def version(self) -> str | None:
        v = (self.health or {}).get("version")
        return str(v) if v else None

    def glance(self, *, known: Any = None, unit_dir: Path | None = None) -> dict[str, Any]:
        """The one status, reason and next step. ``known`` is what a local reader knows of the
        cell's stop means (:func:`stop_facts`); it is read here when the gate said nothing."""
        if self.answered:
            return of_reply(self.ready, self.health, cell=self.cell)
        known = known if known is not None else stop_facts(self.cell)
        look = f"robot-gate status {cell_flag(self.cell)}"
        if self.port != pc.DEFAULT_GATE_PORT:
            look += f" --gate-port {self.port}"
        if self.saved is not None:
            when = bringup.local_time_words(self.saved.get("at"))
            since = f"HOLD since {when}." if when else "HOLD is on."
            if self.answer == SLOW:
                g = glance_mod.local("hold_no_answer", "HOLD, no answer", f"{since} The gate did not answer in time.",
                                     "Wait 10 seconds. Then look again.", command=look, ready=known)
            else:
                g = glance_mod.local(
                    "hold_gate_stopped", "HOLD, gate stopped",
                    f"{since} This cell's gate is not running. HOLD stays on when it starts.",
                    "Start the gate. Then release the HOLD at the robot.",
                    command=start_command(self.cell, port=self.port, unit_dir=unit_dir), ready=known)
            return {**g, "status": glance_mod.HOLD}
        if self.answer == SLOW:
            return glance_mod.local("no_answer", "No answer from the gate", "The gate runs, but it did not answer in time.",
                                    "Wait 10 seconds. Then look again.", command=look, ready=known)
        if self.answer == OTHER_CELL:
            return glance_mod.local("other_cell", "Another cell is running", f"Port {self.port} serves another cell.",
                                    "Look at that cell first.", ready=known,
                                    command=f"robot-gate status {cell_flag(self.other_cell or '')} --gate-port {self.port}")
        if self.answer == OTHER_USER:
            return glance_mod.local("other_user", "Port in use", f"Another user of this computer holds port {self.port}.",
                                    "Ask that user to stop the program on it, or run this gate on another port.", ready=known)
        if self.answer in (NOT_SHOWN, UNREADABLE):
            return glance_mod.local("not_known", "Gate not known",
                                    f"Something answers on port {self.port}, but it cannot be checked as this cell's gate.",
                                    "See the state on the gate's console page.", ready=known)
        return glance_mod.local("gate_not_running", "Start the gate", "The gate is not running.", "Start the gate.",
                                command=start_command(self.cell, port=self.port, unit_dir=unit_dir), ready=known)


def stop_facts(cell: Path) -> dict[str, Any]:
    """The stop means the cell folder declares, in the fields ``/v1/ready`` uses, for when the
    gate says nothing: a HOLD that failed must still name the right stop."""
    from .maintain import _manifest_stop_means_declared
    from .manifest import load_manifest

    path = Path(cell) / "ROBOT.md"
    try:
        declared, sm, ids, _sentence = _manifest_stop_means_declared(path.read_text(encoding="utf-8"),
                                                                     load_manifest(path).data)
    except Exception:  # noqa: BLE001 - a ROBOT.md that cannot be read declares nothing
        return {"stop_means": {}, "estop": {"declared": False}}
    return {"stop_means": {"kind": sm.kind, "usable": sm.usable, "problem": sm.problem, "reason": sm.reason,
                           "declared_in_robot_md": sm.present},
            "estop": {"declared": bool(ids), "device_ids": ids}, "declared": declared}


def opening_lines(g: dict[str, Any], name: str | None = None) -> list[str]:
    """The first lines of ``robot-gate status`` without the next step, for a command that ends
    with that step."""
    command = g["action"].get("command")
    return [ln for ln in glance_mod.terminal_lines(g, name=name)
            if not ln.startswith("  Next, ") and ln != f"    {command}"]


#: What to use instead of a software HOLD, as phone on, phone off, phone pair and go-live end.
EMERGENCY_WORDS = {
    sm_mod.HARDWIRED: "Use the red E-stop for emergencies.",
    sm_mod.POWER_SWITCH: "Use the robot's power switch for emergencies.",
    sm_mod.BATTERY_OR_UNPLUG: "Unplug the robot or take out its battery for emergencies.",
    sm_mod.NONE: "ROBOT.md records that this robot has no stop device.",
}


def emergency_words(ready: dict[str, Any] | None) -> str:
    """This cell's own stop means in one sentence. ``None``: no cell is known, so none is named."""
    if ready is None:
        return "In an emergency, cut the robot's power."
    kind = glance_mod.stop_kind(ready)
    return EMERGENCY_WORDS.get(kind) or glance_mod.STOP_LINES[kind]


def hold_line(ready: dict[str, Any] | None) -> str:
    """``phone_cli.HOLD_LINE``, naming a red E-stop only for a cell that declares one."""
    return f"Software HOLD (0 PL/SIL). {emergency_words(ready)}"


def judge(cell: Path, port: int, probe: pc.GateProbe | None) -> GateState:
    """Read the gate behind ``probe`` (``phone_cli.probe_gate``; None: it could not be probed) for
    ``cell``."""
    def silent(answer: str, other: str | None = None) -> GateState:
        return GateState(cell, port, answer, other_cell=other, saved=saved_hold(cell) if is_cell(cell) else None)

    if probe is None:
        return silent(UNREADABLE)
    if probe.listener == "other":
        return silent(OTHER_USER)
    if probe.health is None:
        return silent(STOPPED if probe.listener == "none" else SLOW)
    health = probe.trusted_health
    if health is None:
        return silent(NOT_SHOWN)
    ws = health.get("workspace")
    if ws and not pc._same_dir(ws, cell):
        return silent(OTHER_CELL, str(ws))
    ready, _err = pc.fetch_json(f"{probe.url}/v1/ready")
    return GateState(cell, port, ANSWERED, ready=ready if isinstance(ready, dict) else None, health=health)


def read(cell: Path, port: int = pc.DEFAULT_GATE_PORT) -> GateState:
    """:func:`judge` for the gate on 127.0.0.1:``port``."""
    try:
        probe: pc.GateProbe | None = pc.probe_gate(port)
    except pl.LinkSetupError:
        probe = None
    return judge(cell, port, probe)
