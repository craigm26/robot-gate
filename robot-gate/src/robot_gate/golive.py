"""`robot-gate go-live`, `robot-gate estop add` and `robot-gate hold release` (SPEC-PAIRING v2 section 4.1).

go-live prints the checklist the gate reports at ``GET /v1/ready`` and, for a person at a
terminal, does what a command can do, in order, stopping at the first thing only a person can
do somewhere else:

1. turns the phone link on when it is off;
2. says "Run: robot-gate phone pair" when no phone is paired or no approver is pinned;
3. declares the red E-stop inline (the same code as ``robot-gate estop add``);
4. checks the gate's serial port (it never sends a port and never restarts the gate);
5. records the arm's rest pose (``POST /v1/snapshot {"live": true}``) after the person says so;
6. runs the live check (``POST /v1/check {"live": true}``) after the person says so;
7. at L0 only, records one check run that moves nothing (an intent plan dry run that draws no
   card), then checks that no card waits;
8. ends with what is left on the phone and the HOLD sentence.

Every run (acting, ``--check``, and a run that stops) then prints the one bring-up list
(``robot_gate.bringup``, the same list ``GET /v1/ready`` serves as ``checklist`` and the Cell
Console shows), with the step to do now marked "→ NOW" and its place first, and ends with one
line saying what to do next and where ("Now pick up the phone: ...").

Without a terminal, inside an AI agent session, or with ``--check`` or ``--json`` it only reads
(GET requests, no file written), so an agent may run it to tell a person the next step.

Every request goes to the gate on ``127.0.0.1`` only, and a POST is sent only after this user is
seen holding that port. go-live and estop add never read or send the gate's clear token. The
third command here, ``robot-gate hold release``, reads it the way ``robot-gate phone pair`` does
(for a person at a terminal only) and never shows it.
``GRAFT_API_TOKEN`` from the environment is sent on the POSTs when it is set.

go-live never arms, never promotes, never records the E-stop statement and never clears a
HOLD: those stay signed acts of a person on the phone, or at the robot (``robot-gate hold
release``, or the gate's console page).

Software only (0 PL/SIL). A software HOLD is not an emergency stop: the hardwired ISO 13850
E-stop stays within reach.
"""

from __future__ import annotations

import contextlib
import http.client
import json
import math
import os
import re
import shlex
import sys
import time
import unicodedata
from concurrent import futures
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, TextIO

from . import __version__
from . import bringup
from . import gate_state
from . import glance as glance_mod
from . import network_token
from . import phone_cli as pc
from . import phone_link as pl
from . import stop_means as sm_mod
from .gate import serving_gate_info

GO_LIVE = "robot-gate go-live"
ESTOP_ADD = "robot-gate estop add"
STOP_MEANS_SET = "robot-gate stop-means set"
PROPOSER = "robot-gate:go-live"
CHECK_GOAL = "Readiness check (nothing moves)"
CHECK_STEP_NAME = "readiness_check"
READY_SCHEMA = "robot-gate.ready/0.1"

OK, BAD, NOTE, TODO = "[ok]", "[!!]", "[--]", "[  ]"
HOLD_LINE = pc.HOLD_LINE
ARMED_SENTENCE = pc.ARMED_SENTENCE

# The sentences of SPEC-PAIRING v2 4.1 and 4.2, word for word.
RUN_PAIR = "Run: robot-gate phone pair"
BASELINE_PROMPT = "Put the arm in its rest pose with servo power on, then press Enter"
CHECK_PROMPT = "Put the arm in its rest pose and turn servo power on, then press Enter"
CHECK_PASSED = "Live check passed. Good until {until}."
DRIFT_NEXT = "The arm is not in its rest pose."
POWER_NEXT = "Check that the arm's power is on (the servo supply, not only USB)."
CHECK_RUN_DONE = "Recorded a check run at the gate. Nothing moved."
HOLD_LATCHED = ("HOLD is latched. Release it at the robot, with the red E-stop within reach: run robot-gate hold "
                "release (or use the gate's console page).")


def hold_latched_sentence(ready: dict[str, Any] | None) -> str:
    """HOLD_LATCHED, with the words of the stop means ROBOT.md declares."""
    sm = bringup.stop_means_of(ready or {})
    if sm.hardwired or not sm.usable:
        return HOLD_LATCHED
    where = "Release it at the robot" if sm.kind == sm_mod.NONE else f"Release it at the robot, {sm_mod.reach_words(sm)}"
    return f"HOLD is latched. {where}: run robot-gate hold release (or use the gate's console page)."


def hold_line(ready: dict[str, Any] | None) -> str:
    """The closing words about the software HOLD, with this cell's own stop means."""
    return gate_state.hold_line(ready or {})


ALL_DONE = "Ready for a real move."
#: GET /v1/ready's ``blocked_by: "l3_not_offered"``: the cell is at L3 with the motors off. The
#: gate draws no card to arm at L3 and offers full auto only from L2 with the motors on, so
#: nothing turns the motors on until the cell's level is lowered (the phone says the same).
L3_ROW = "The cell is at L3 with the motors locked, and the gate offers no way to turn them on at L3"
L3_SENTENCE = (L3_ROW + ". Lower its level first: on the phone, Drop to L0 and disarm, or on the gate's console "
               "page, Demote -1 (to L2). Then run robot-gate go-live.")
L3_NEXT = ("lower the cell's level first: on the phone, Drop to L0 and disarm, or on the gate's console page, "
           "Demote -1 (to L2); then robot-gate go-live")
#: The ``next`` values for which lowering the level comes first: a statement signed at L3 is
#: voided by the demotion, and the arm step cannot be done at L3.
L3_FIRST = ("l3_not_offered", "estop_statement", "arm")
#: go-live turned the phone link on, that wrote gate.yaml, and the live check stopped counting.
LIVE_CHECK_VOIDED_BY_LINK = (
    "Turning the phone link on changed gate.yaml (the camera setting), so the live check from "
    "before no longer counts. It runs again below."
)

#: The live check's status word (GET /v1/ready ``live_check.status``) in plain words.
CHECK_STATUS_WORDS = {
    "expired": "it ran out",
    "workspace_changed": "something it checked changed after it ran",
    "failed": "it did not pass",
    "missing": "none was run",
    "not_measured": "it did not read the servos",
}
#: The motors are on (armed, or full auto) and the live check or the rest pose no longer counts.
#: The gate refuses every move then. go-live never tells a person to handle the arm in that state
#: and never posts a demote or a HOLD itself: those stay the person's acts on the phone.
MOTORS_ON_ROW = "The live check is no longer good ({why}) while the motors are on"
MOTORS_ON_SENTENCE = MOTORS_ON_ROW + ". On the phone: Drop to L0 and disarm, or press HOLD. Then run robot-gate go-live."
MOTORS_ON_NEXT = "on the phone, Drop to L0 and disarm, or press HOLD; then robot-gate go-live"
#: Why the live check no longer counts when the gate says it is good but the rest pose is not.
REST_POSE_GONE_WORDS = "the rest pose no longer counts"
#: GET /v1/ready ``baseline: {recorded: false, source: "live"}``: a rest pose read from the servos
#: while one of them did not answer (SPEC-PAIRING section 10).
BASELINE_OFFLINE_ROW = ("The rest pose was recorded while a servo was offline. Record it again with every "
                        "servo on")
#: Before go-live's closing lines the phone link is checked once more (GET only).
LINK_GONE_SENTENCE = "The phone link is off. Phones cannot reach this robot, including their HOLD button."
VOIDS = "This voids the live check and the E-stop statement."
#: After the gate's CHECK_NOT_NOW (armed, full auto, a move, or another check running).
NOT_NOW_NEXT = "   Run robot-gate go-live again when the robot is disarmed and no other check is running."
#: Why a phone can approve nothing at this gate, from GET /v1/ready ``gate``. A phone that is
#: refused with APPROVALS_UNAVAILABLE is told to run go-live, so go-live says why. ``{dir}`` is
#: the cell folder.
APPROVALS_NOT_INSTALLED = ("Approvals are not available at this gate, so a phone cannot approve anything. Install "
                           'them: uv tool install --reinstall "robot-gate[robot]", then restart the gate.')
APPROVALS_KEY_MISSING = ("The gate cannot use the cell's signing key, so a phone cannot approve anything. The key "
                         "file is the one gate.yaml names in private_key_path (or GRAFT_SIGNING_KEY_PATH): it must "
                         "be there, readable by the gate, and hold an ML-DSA-65 part (robot-gate keys upgrade adds "
                         "one).")
APPROVALS_SPENT_FAILED = ("The gate could not rebuild its list of spent approvals from its audit log, so a phone "
                          "cannot approve anything. Check the log: robot-gate verify-audit --dir {dir}. Then restart "
                          "the gate: it rebuilds the list only when it starts.")
APPROVALS_NEXT = {
    "not_installed": 'install the approvals (uv tool install --reinstall "robot-gate[robot]"), then restart the gate',
    "missing": "make the cell's signing key usable by the gate (robot-gate go-live says how)",
    "failed": "check the audit log (robot-gate verify-audit), then restart the gate",
}

#: The steps only go-live can see, as (short, reason) for the first line.
LOCAL_REASONS = {
    "folders": ("Close a private file", "Other users of this computer can open a private file of this cell."),
    "phone_link": ("Phone link off", "The phone link does not work, so no phone can reach this robot."),
    "serial_port": ("Set the serial port", "The gate's serial port is not set right, so it cannot read the arm."),
}
#: States whose next step is not a step of the bring-up list: the closing line is the glance's.
GLANCE_ONLY_CODES = ("hold_incomplete", "card_waiting", "checking", "full_auto", "moving")

#: How long go-live waits for the gate's answer to each call, in seconds.
GET_TIMEOUT_S = 10.0
STATE_TIMEOUT_S = 30.0
SNAPSHOT_TIMEOUT_S = 60.0
CHECK_TIMEOUT_S = 120.0
DRY_RUN_TIMEOUT_S = 30.0

#: The step words of the phone's checklist (SPEC-PAIRING v2 4.2), as the terminal shows them.
STEP_TODO = {
    "pair": "Pair a phone with this robot",
    "enroll": "Type the match code at the robot",
    "estop_declare": "Declare the red E-stop",
    "baseline": "Record the arm's rest pose",
    "live_check": "Put the arm in its rest pose and turn servo power on, then run the live check",
    "estop_statement": "Test the red E-stop, then sign the statement",
    "evidence": "Record a check run",
    "arm": "Turn on the motors",
}
WHERE_WORDS = {"robot": "at the robot", "phone": "on the phone", "either": "at the robot or on the phone"}
SOURCE_WORDS = {
    "gate.yaml": "from gate.yaml",
    "env": "from BOB_SERIAL_PORT",
    "by-id": "the only device in /dev/serial/by-id",
    "fallback": "the default",
}

#: The one most useful next step for a failed stage of the live check (gate.py stage names).
STAGE_NEXT = {
    "manifest_provenance": "ROBOT.md or the envelope does not verify. If you changed it on purpose: "
                           "robot-gate sign --dir {cell}",
    "regression_suite": "A saved regression case failed: robot-gate why --dir {cell}",
    "audit_integrity": "The audit log chain does not verify: robot-gate verify-audit --dir {cell}",
    "change_control": "A change is not recorded: robot-gate change --dir {cell}",
    "spoc_authority": "Another controller holds the cell's lease. End it there first.",
}


# --- Text from the gate ---------------------------------------------------------------------


def safe_text(value: Any, n: int = 160) -> str:
    """Text from the gate or a phone, safe to print on a terminal: control characters, escape
    sequences, format characters (bidirectional and zero-width marks) and line separators are
    removed; other printable text, accents included, is kept. At most ``n`` characters."""
    if value is None:
        return ""
    text = value if isinstance(value, str) else str(value)
    out = []
    for ch in text:
        cat = unicodedata.category(ch)
        if cat[0] == "C" or cat in ("Zl", "Zp"):
            continue
        out.append(ch)
    return "".join(out).strip()[:n]


def now() -> float:
    """This computer's clock (tests replace it)."""
    return time.time()


def until_text(ts_ms: Any, until_ms: Any) -> str | None:
    """The local time a gate deadline falls at, as HH:MM. Computed from the gate's own clock
    difference (``until_ms`` minus the reply's ``ts_ms``) added to this computer's clock, so a
    gate clock that is off does not show a wrong time. None when the numbers are missing."""
    if isinstance(ts_ms, bool) or isinstance(until_ms, bool):
        return None
    if not isinstance(ts_ms, (int, float)) or not isinstance(until_ms, (int, float)):
        return None
    left_s = (float(until_ms) - float(ts_ms)) / 1000.0
    if not math.isfinite(left_s) or abs(left_s) > 400 * 24 * 3600:
        return None  # no gate deadline is more than a year away
    try:
        return time.strftime("%H:%M", time.localtime(globals()["now"]() + left_s))
    except (OverflowError, OSError, ValueError):
        return None


# --- Talking to the gate --------------------------------------------------------------------


class GateUnreachable(Exception):
    pass


@dataclass
class Reply:
    status: int
    doc: dict[str, Any] | None

    def code(self) -> str:
        return safe_text((self.doc or {}).get("code"), 64)

    def reason(self) -> str:
        d = self.doc or {}
        for key in ("reason", "detail", "error"):
            v = d.get(key)
            if isinstance(v, str) and v.strip():
                return safe_text(v, 240)
        fails = d.get("failures")
        if isinstance(fails, list) and fails:
            return safe_text(fails[0], 240)
        return f"HTTP {self.status}"

    def not_now_why(self) -> str:
        """A CHECK_NOT_NOW reason in plain words: without the code and the gate's own tail."""
        why = self.reason()
        for prefix in ("CHECK_NOT_NOW: ", "the robot cannot run a check now: ", "the baseline cannot be recorded now: "):
            if why.startswith(prefix):
                why = why[len(prefix):]
        if why.endswith("; no check was run"):
            why = why[: -len("; no check was run")]
        return why.rstrip(". ")


class Gate:
    """The gate on ``127.0.0.1:<port>``: GETs, and POSTs after the check that this user holds
    the port. The only credential ever sent is the network token: ``GRAFT_API_TOKEN`` from the
    environment, or the cell's own file (``serve --network-token``)."""

    def __init__(self, port: int, env: dict[str, str] | None = None) -> None:
        self.port = pl.check_port(port, what="--gate-port")
        self.url = pl.gate_url(self.port)
        self._env = env if env is not None else dict(os.environ)
        self.sent: list[tuple[str, str]] = []
        self.cell: Path | None = None

    def api_token(self) -> str:
        tok = (self._env.get("GRAFT_API_TOKEN") or "").strip()
        if tok or self.cell is None:
            return tok
        try:
            return network_token.read(self.cell) or ""
        except network_token.NetworkTokenError:
            return ""

    def _call(self, method: str, path: str, body: dict[str, Any] | None, timeout: float) -> Reply:
        headers = {"Accept": "application/json", "Connection": "close"}
        data = None
        if method == "POST":
            # A POST goes only to a gate this user runs (the F18 rule of the stopgap).
            pl.check_gate_listener(self.port, None)
            data = json.dumps(body or {}, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
            tok = self.api_token()
            if tok and re.fullmatch(r"[\x21-\x7e]{1,512}", tok):
                headers["Authorization"] = f"Bearer {tok}"
        self.sent.append((method, path))
        c = http.client.HTTPConnection(pl.UPSTREAM_HOST, self.port, timeout=timeout)
        try:
            c.request(method, path, body=data, headers=headers)
            r = c.getresponse()
            status, raw = r.status, r.read(pl.MAX_RESPONSE)
        except (OSError, http.client.HTTPException) as exc:
            raise GateUnreachable(f"the gate on 127.0.0.1:{self.port} did not answer ({type(exc).__name__})") from None
        finally:
            c.close()
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            doc = None
        return Reply(status, doc if isinstance(doc, dict) else None)

    def get(self, path: str, *, timeout: float = GET_TIMEOUT_S) -> Reply:
        return self._call("GET", path, None, timeout)

    def post(self, path: str, body: dict[str, Any], *, timeout: float) -> Reply:
        return self._call("POST", path, body, timeout)

    def ready(self) -> dict[str, Any] | None:
        r = self.get("/v1/ready")
        if r.status != 200 or not isinstance(r.doc, dict) or r.doc.get("schema") != READY_SCHEMA:
            return None
        return r.doc


def token_sentence(gate: Gate, reply: Reply) -> str | None:
    """The sentence for a 401 on a POST: the gate wants GRAFT_API_TOKEN."""
    if reply.status != 401:
        return None
    if gate.api_token():
        return ("The gate did not accept GRAFT_API_TOKEN from this environment. Set it as the gate's own "
                "service has it, then run robot-gate go-live again.")
    return ("The gate needs GRAFT_API_TOKEN for this step. Run robot-gate go-live with GRAFT_API_TOKEN set "
            "as the gate's own service has it.")


# --- The checklist --------------------------------------------------------------------------


@dataclass
class Row:
    id: str
    sign: str
    text: str
    where: str | None = None

    def line(self) -> str:
        tag = f" ({WHERE_WORDS[self.where]})" if self.where in WHERE_WORDS else ""
        return f"{self.sign} {self.text}{tag}"

    def as_json(self) -> dict[str, Any]:
        return {"id": self.id, "state": {OK: "done", BAD: "problem", NOTE: "note", TODO: "to_do"}[self.sign],
                "text": self.text, "where": self.where}


def _steps(ready: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for st in ready.get("steps") or []:
        if isinstance(st, dict) and isinstance(st.get("id"), str):
            out.append({"id": safe_text(st["id"], 40), "done": st.get("done") is True,
                        "where": st.get("where") if st.get("where") in WHERE_WORDS else "robot"})
    return out


def step_done(ready: dict[str, Any], sid: str) -> bool | None:
    for st in _steps(ready):
        if st["id"] == sid:
            return st["done"]
    return None


def _count(value: Any) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value
    if isinstance(value, list):
        return len(value)
    return 0


@dataclass
class SerialCheck:
    port: str
    source: str
    candidates: int
    problem: str | None  # None, "unknown", "missing", "ambiguous" or "not_chosen"
    by_id: list[str] = field(default_factory=list)
    not_chosen: str = ""  # the gate's serial_not_chosen_reason, when it fell back to its default

    def row(self) -> Row:
        words = SOURCE_WORDS.get(self.source, "the default")
        if self.problem == "unknown":
            return Row("serial_port", BAD, "The gate did not say which serial port it reads the arm on")
        if self.problem == "missing":
            return Row("serial_port", BAD, f"Serial port: {self.port} ({words}). That path does not exist now")
        if self.problem == "ambiguous":
            return Row("serial_port", BAD, f"Serial port: {self.port} ({words}), with {self.candidates} serial "
                                           "devices in /dev/serial/by-id. The gate cannot tell which one is the arm")
        if self.problem == "not_chosen":
            return Row("serial_port", BAD, f"Serial port: {self.port} ({words}). The gate did not choose the serial "
                                           f"device by itself: {self.not_chosen}")
        return Row("serial_port", OK, f"Serial port: {self.port} ({words})")


def serial_check(ready: dict[str, Any], *, exists: Callable[[str], bool] | None = None,
                 by_id_dir: Path | None = None) -> SerialCheck:
    """The serial port rule of 4.1. Reads names only: a path's existence and the entries of
    /dev/serial/by-id. Never opens a device."""
    from .serial_port import BY_ID_DIR, by_id_links

    exists = exists or os.path.exists
    lc = ready.get("live_check") if isinstance(ready.get("live_check"), dict) else {}
    port = safe_text(lc.get("serial_port"), 300)
    source = lc.get("serial_port_source") if lc.get("serial_port_source") in SOURCE_WORDS else "fallback"
    cands = _count(lc.get("serial_candidates"))
    links = [str(p) for p in by_id_links(by_id_dir or BY_ID_DIR)]
    not_chosen = safe_text(lc.get("serial_not_chosen_reason"), 300) if source == "fallback" else ""
    if not port:
        problem: str | None = "unknown"
    elif not exists(port):
        problem = "missing"
    elif cands > 1 and source == "fallback":
        problem = "ambiguous"
    elif not_chosen:
        problem = "not_chosen"
    else:
        problem = None
    return SerialCheck(port, source, cands, problem, links, not_chosen)


def serial_fix_lines(sc: SerialCheck, cell: Path, gate_unit: str | None) -> list[str]:
    """The exact gate.yaml line(s), and that the gate must be restarted (go-live never does)."""
    yaml_path = shlex.quote(str(Path(cell) / "gate.yaml"))
    lines: list[str] = []
    if len(sc.by_id) == 1:
        lines.append(f"     Put this line in {yaml_path}:")
        lines.append(f"       serial_port: {sc.by_id[0]}")
    elif sc.by_id:
        lines.append(f"     Put the line for the arm's USB adapter in {yaml_path} (one of these):")
        lines += [f"       serial_port: {p}" for p in sc.by_id]
    else:
        lines.append("     Plug in the arm's USB cable. Then put its /dev/serial/by-id path in "
                     f"{yaml_path}:")
        lines.append("       serial_port: /dev/serial/by-id/...")
    lines.append("     Then restart the gate: it reads gate.yaml only when it starts. go-live never restarts it.")
    if gate_unit:
        lines.append(f"     For example: systemctl --user restart {gate_unit}")
    lines.append("     A change to gate.yaml also voids the live check.")
    return lines


def change_hold_row(ready: dict[str, Any]) -> Row | None:
    """The change-records row, only when gate.yaml has ``hold_motion_on_open_changes: true``:
    done when `robot-gate change status` is OK, else a step for a person at the robot."""
    ch = ready.get("change_hold") if isinstance(ready.get("change_hold"), dict) else {}
    if ch.get("enabled") is not True:
        return None
    if ch.get("held") is not True:
        return Row("change_hold", OK, "Every change to the cell is recorded and cleared (robot-gate change status)")
    reason = safe_text(ch.get("reason"), 200)
    return Row("change_hold", TODO,
               "The cell changed and the change is not recorded or is waiting for a person, so nothing "
               "moves: run robot-gate change, and robot-gate change confirm N --by NAME if it asks for a "
               "person" + (f" (now: {reason})" if reason else ""), "robot")


def change_hold_blocks(ready: dict[str, Any]) -> bool:
    ch = ready.get("change_hold") if isinstance(ready.get("change_hold"), dict) else {}
    return ch.get("enabled") is True and ch.get("held") is True


def checklist(ready: dict[str, Any], *, link: dict[str, Any] | None, loose: list[Any],
              serial: SerialCheck, link_problem: str | None = None, cell: Path | None = None,
              link_no_gate: str | None = None) -> list[Row]:
    """The rows: a symbol and words each, the step words of 4.2 where they apply."""
    rows: list[Row] = []
    gate = ready.get("gate") if isinstance(ready.get("gate"), dict) else {}
    if approvals_problem(ready) is not None:
        problem = safe_text(gate.get("approvals_problem"), 40) or "unknown"
        rows.append(Row("approvals", BAD, f"Approvals are not available at this gate ({problem})"))
    if loose:
        for item in loose:
            rows.append(Row("folders", BAD, f"{item.describe()}: {item.chmod_line()}"))
    else:
        rows.append(Row("folders", OK, "The cell's secret folders and files are closed to other users"))
    if link:
        rows.append(Row("phone_link", OK, f"The phone link is on: https://{safe_text(link.get('address'), 120)}:"
                                          f"{safe_text(link.get('port'), 8)}"))
    elif link_problem:
        rows.append(Row("phone_link", BAD, f"{pc.NOT_ITSELF_SENTENCE}: {safe_text(link_problem, 240)}"))
    elif link_no_gate:
        rows.append(Row("phone_link", BAD, f"{pc.NO_GATE_SENTENCE}: {safe_text(link_no_gate, 240)}"))
    else:
        rows.append(Row("phone_link", NOTE, "The phone link is off. Phones cannot reach this robot, including "
                                            "their HOLD button"))
    if ready.get("hold_latched") is True:
        rows.append(Row("hold_latched", BAD, hold_latched_sentence(ready).rstrip(".")))
    if pc.manifest_invalid(ready):
        rows.append(Row("manifest_invalid", BAD, "ROBOT.md does not verify. Someone changed it after it was signed"))
    if ready.get("blocked_by") == "watchdog":
        rows.append(Row("watchdog", BAD, "The watchdog the gate is set to use does not answer, so the motors "
                                         "cannot be turned on"))
    at_l3 = l3_not_offered(ready)
    if at_l3:
        rows.append(Row("l3_not_offered", BAD, L3_ROW))
    robot = ready.get("robot") if isinstance(ready.get("robot"), dict) else {}
    cell_id = safe_text(robot.get("cell_id"), 64) or "this robot"
    approvers = ready.get("approvers") if isinstance(ready.get("approvers"), dict) else {}
    estop = ready.get("estop") if isinstance(ready.get("estop"), dict) else {}
    statement = estop.get("statement") if isinstance(estop.get("statement"), dict) else {}
    sm = bringup.stop_means_of(ready)
    lc = ready.get("live_check") if isinstance(ready.get("live_check"), dict) else {}
    ev = ready.get("evidence") if isinstance(ready.get("evidence"), dict) else {}
    tier = safe_text(ready.get("tier"), 32)
    ts = ready.get("ts_ms")
    base = ready.get("baseline") if isinstance(ready.get("baseline"), dict) else {}
    # The motors are on and the live check or the rest pose no longer counts: one row in place
    # of both steps, and never the words that send a person to the arm (FIXLIST-gate-3 B1).
    motors_on = motors_on_problem(ready)
    motors_row = Row("motors_on", BAD, MOTORS_ON_ROW.format(why=motors_on)) if motors_on else None
    for st in _steps(ready):
        sid, done, where = st["id"], st["done"], st["where"]
        if sid == "pair":
            addr = f" ({safe_text(link.get('address'), 120)}:{safe_text(link.get('port'), 8)})" if link else ""
            rows.append(Row(sid, OK, f"Paired with {cell_id}{addr}") if done
                        else Row(sid, TODO, STEP_TODO[sid] + ": robot-gate phone pair", where))
        elif sid == "enroll":
            if done:
                shown = []
                for a in approvers.get("list") or []:
                    if isinstance(a, dict):
                        shown.append(safe_text(a.get("device_label"), 64) or safe_text(a.get("fingerprint_short"), 16))
                n = approvers.get("count") if isinstance(approvers.get("count"), int) else len(shown)
                tail = f" ({', '.join(s for s in shown if s)})" if any(shown) else ""
                rows.append(Row(sid, OK, f"Approvers pinned in ROBOT.md: {n}{tail}"))
            else:
                problem = safe_text(approvers.get("problem"), 40)
                if problem:
                    rows.append(Row(sid, BAD, f"The approvers in ROBOT.md do not count now ({problem})"))
                else:
                    rows.append(Row(sid, TODO, STEP_TODO[sid] + ": robot-gate phone pair", where))
        elif sid == "estop_declare":
            if sm.hardwired:
                ids = [safe_text(i, 40) for i in estop.get("device_ids") or [] if isinstance(i, str)]
                rows.append(Row(sid, OK, f"E-stop declared: {', '.join(ids)}") if done
                            else Row(sid, TODO, STEP_TODO[sid], where))
            elif done:
                rows.append(Row(sid, OK, safe_text(sm_mod.record_sentence(sm), 400).rstrip(".")))
            else:
                rows.append(Row(sid, BAD, f"The stop means in ROBOT.md cannot be used ({safe_text(sm.problem, 160)}). "
                                          f"Run: {STOP_MEANS_SET}", where))
        elif sid == "baseline":
            if done:
                rows.append(Row(sid, OK, "Rest pose recorded"))
            elif motors_row is not None:
                rows.append(motors_row)
                motors_row = None
            elif base.get("recorded") is False and base.get("source") == "live":
                rows.append(Row(sid, TODO, BASELINE_OFFLINE_ROW, where))
            else:
                rows.append(Row(sid, TODO, STEP_TODO[sid], where))
            rows.append(serial.row())
        elif sid == "live_check":
            if motors_on:
                if motors_row is not None:
                    rows.append(motors_row)
                    motors_row = None
            elif done:
                until = until_text(ts, lc.get("valid_until_ms"))
                rows.append(Row(sid, OK, f"Live check good until {until}" if until else "Live check good"))
            elif lc.get("running") is True:
                rows.append(Row(sid, NOTE, "A live check is running now"))
            else:
                status = safe_text(lc.get("status"), 24)
                rows.append(Row(sid, TODO, STEP_TODO[sid] + (f" (now: {status})" if status else ""), where))
        elif sid == "estop_statement":
            signed = "E-stop statement signed" if sm.hardwired or not sm.usable else "Stop statement signed"
            if done:
                until = until_text(ts, statement.get("expires_at_ms"))
                rows.append(Row(sid, OK, signed + (f", good until {until}" if until else "")))
            else:
                rows.append(Row(sid, TODO, statement_todo(sm), where))
        elif sid == "evidence":
            if done:
                rows.append(Row(sid, OK, "Check run recorded" if tier == "L0_OBSERVE"
                                else f"Check run not needed at {tier}"))
            else:
                have, need = ev.get("have"), ev.get("needed")
                count = f" ({have} of {need})" if isinstance(have, int) and isinstance(need, int) else ""
                rows.append(Row(sid, TODO, STEP_TODO[sid] + count, where))
        elif sid == "arm":
            if done:
                rows.append(Row(sid, OK, f"Motors ARMED at {tier or 'an unknown tier'}"))
            elif at_l3:
                rows.append(Row(sid, TODO, f"{STEP_TODO[sid]} (not offered at L3)"))
            else:
                at = "L1 · ATOMIC ASSIST" if tier in ("", "L0_OBSERVE") else tier
                rows.append(Row(sid, TODO, f"{STEP_TODO[sid]} ({at})", where))
        else:
            rows.append(Row(sid, OK if done else TODO, sid,
                            None if done else ("robot" if where == "robot" else where)))
    ch_row = change_hold_row(ready)
    if ch_row is not None:
        rows.append(ch_row)
    card = ready.get("card") if isinstance(ready.get("card"), dict) else {}
    if card.get("waiting") is True:
        kind = safe_text(card.get("kind"), 40) or "a card"
        who = safe_text(card.get("proposer_id"), 64)
        rows.append(Row("card", NOTE, f"A card is waiting on the phone: {kind}" + (f" from {who}" if who else "")))
    if ready.get("next") == "ready" and not change_hold_blocks(ready):
        rows.append(Row("ready", OK, ALL_DONE.rstrip(".")))
    return rows


def next_line(ready: dict[str, Any], *, link: dict[str, Any] | None, loose: list[Any],
              serial: SerialCheck, link_problem: str | None = None, cell: Path | None = None,
              link_no_gate: str | None = None) -> str | None:
    """The one "Next:" step for the read-only checklist, or None when ready."""
    nxt = ready.get("next")
    if nxt == "hold_latched" or ready.get("hold_latched") is True:
        sm = bringup.stop_means_of(ready)
        if sm.hardwired or not sm.usable:
            return "robot-gate hold release (a person at the robot, with the red E-stop within reach)"
        return f"robot-gate hold release (a person at the robot{'' if sm.kind == sm_mod.NONE else ', ' + sm_mod.reach_words(sm)})"
    if loose:
        return f"close the folders above ({loose[0].chmod_line()}), then robot-gate go-live"
    if link_problem:
        return "robot-gate phone status (the phone link is not answering as itself)"
    if link_no_gate:
        return "robot-gate phone status (a stop from a phone cannot reach this gate through the phone link)"
    if approvals_problem(ready) is not None:
        return APPROVALS_NEXT[approvals_problem(ready) or "not_installed"]
    if motors_on_problem(ready):
        return MOTORS_ON_NEXT
    if pc.manifest_invalid(ready):
        return pc.MANIFEST_INVALID_SENTENCE.format(dir=shlex.quote(str(cell)) if cell is not None else "<cell folder>")
    if nxt == "watchdog":
        return "start the watchdog the gate is set to use, then robot-gate go-live"
    if change_hold_blocks(ready):
        return ("robot-gate change status, then robot-gate change (and robot-gate change confirm N --by NAME "
                "if a person must review it), then robot-gate go-live")
    if l3_not_offered(ready) and nxt in L3_FIRST:
        return L3_NEXT
    if nxt in ("pair", "enroll"):
        return "robot-gate phone pair (a person at the robot)"
    if serial.problem and nxt in ("baseline", "live_check"):
        return "set serial_port in gate.yaml and restart the gate (robot-gate go-live shows the line)"
    if nxt in ("estop_declare", "baseline", "evidence"):
        return "robot-gate go-live (a person at the robot)"
    if nxt == "live_check":
        return "robot-gate go-live (a person at the robot), or Run the live check on the phone"
    if nxt == "estop_statement":
        sm = bringup.stop_means_of(ready)
        if sm.hardwired or not sm.usable:
            return "on the phone, test the red E-stop, then sign the statement"
        if sm.kind == sm_mod.NONE:
            return "on the phone, confirm the recorded decision (no stop device) and sign the statement"
        return "at the arm, test the stop means; then on the phone, sign the statement"
    if nxt == "arm":
        return "on the phone, turn on the motors"
    if nxt == "ready":
        return None if link else "robot-gate phone on, so the phone can reach this robot"
    where = next((s["where"] for s in _steps(ready) if s["id"] == nxt), "robot")
    return "robot-gate go-live (a person at the robot)" if where == "robot" else "on the phone (HearAura: Robot, Go live)"


def statement_todo(sm: sm_mod.StopMeans) -> str:
    """The statement step's words, for the stop means ROBOT.md declares."""
    if sm.hardwired or not sm.usable:
        return STEP_TODO["estop_statement"]
    if sm.kind == sm_mod.NONE:
        reason = safe_text(sm.reason, 200).rstrip(".")
        return f"Confirm the recorded decision: no stop device (reason: {reason}), then sign the statement"
    if sm.kind == sm_mod.POWER_SWITCH:
        return "Test the power switch (the servos go limp), then sign the statement"
    return "Test unplugging the robot (the servos go limp), then sign the statement"


def approvals_problem(ready: dict[str, Any]) -> str | None:
    """Why the gate can accept no approval, from GET /v1/ready ``gate``: ``not_installed``
    (no approvals at this gate), ``missing`` (the cell's signing key cannot be used) or
    ``failed`` (the spent approvals could not be rebuilt). None when approvals work."""
    gate = ready.get("gate") if isinstance(ready.get("gate"), dict) else {}
    if gate.get("approvals_available") is not True:
        return "not_installed"
    problem = gate.get("approvals_problem")
    return problem if problem in ("missing", "failed") else None


def motors_on_problem(ready: dict[str, Any]) -> str | None:
    """Plain words for why the live check no longer counts while the motors are on (armed, or
    full auto on), from GET /v1/ready; None when the motors are off or both still count. In that
    state the gate refuses every move, and the way out is on the phone: Drop to L0 and disarm,
    or HOLD. go-live never sends either itself."""
    if ready.get("mode") != "armed" and ready.get("full_auto") is not True:
        return None
    lc = ready.get("live_check") if isinstance(ready.get("live_check"), dict) else {}
    if lc.get("valid") is not True or step_done(ready, "live_check") is False:
        status = safe_text(lc.get("status"), 24)
        return CHECK_STATUS_WORDS.get(status) or (f"the gate says {status}" if status else "the gate did not say why")
    if step_done(ready, "baseline") is False:
        return REST_POSE_GONE_WORDS
    return None


def _closing(g: dict[str, Any]) -> str:
    """A glance's next step as go-live's last line."""
    a = g["action"]
    screen = f"{a['screen']}. " if a.get("screen") else ""
    command = f" Run: {a['command']}" if a.get("command") else ""
    return f"{bringup.HANDOVER_WORDS[a['place']]}: {screen}{a['text']}{command}"


def approvals_sentence(ready: dict[str, Any], cell: Path | None) -> str | None:
    """The sentence go-live stops with when a phone can approve nothing here, else None."""
    problem = approvals_problem(ready)
    if problem is None:
        return None
    if problem == "missing":
        return APPROVALS_KEY_MISSING
    if problem == "failed":
        return APPROVALS_SPENT_FAILED.format(dir=shlex.quote(str(cell)) if cell is not None else "<cell folder>")
    return APPROVALS_NOT_INSTALLED


def l3_not_offered(ready: dict[str, Any]) -> bool:
    """True when GET /v1/ready says the cell is at L3 with the motors off (no way to arm)."""
    return ready.get("blocked_by") == "l3_not_offered" or ready.get("next") == "l3_not_offered"


# --- The check run's point (ported from the stopgap's bob_commands.pick_check_point) ----------


def _box_margin(p: tuple[float, ...], lo: list[float], hi: list[float]) -> float:
    return min(min(p[i] - lo[i], hi[i] - p[i]) for i in range(3))


def _outside_margin(p: tuple[float, ...], lo: list[float], hi: list[float]) -> float:
    d = [max(lo[i] - p[i], 0.0, p[i] - hi[i]) for i in range(3)]
    if any(x > 0 for x in d):
        return math.sqrt(sum(x * x for x in d))
    return -_box_margin(p, lo, hi)


def check_point_tool(envelope: dict[str, Any]) -> str | None:
    """The motion tool the check run's one step names: the one the gate itself would use for this
    envelope (``gate.pick_motion_tool`` on its ``allowed_tools``), or None when that tool is not
    allowed (the envelope allows no motion tool at all)."""
    from .gate import pick_motion_tool

    try:
        tools = [str(t) for t in (envelope.get("allowed_tools") or [])]
    except (AttributeError, TypeError):
        return None
    tool = pick_motion_tool(tools)
    if tool not in tools:
        return None
    # pick_motion_tool falls back to any "arm." name; a read or a stop is never a check run's motion.
    if any(tool == s or tool.endswith("." + s) for s in _NOT_MOTION):
        return None
    return tool


#: Tool names (or name endings) that read or stop and never move: never the check run's tool.
_NOT_MOTION = ("state", "status", "estop", "estop.clear", "stop", "hold", "report")


#: The check point stays at or above this height when the workspace has room there (Bob's
#: workspace reaches 0.3 m below the table plane, z = 0; a check point under it reads wrong).
CHECK_POINT_MIN_Z_M = 0.05


def pick_check_point(envelope: dict[str, Any]) -> tuple[list[float], float] | None:
    """The point inside the workspace box farthest from its walls and from every exclusion zone,
    and a slow speed under the cell's limit (at most 0.05 m/s, half the limit). Points at or above
    ``CHECK_POINT_MIN_Z_M`` come first; a lower point only when none of those keeps 1 cm from every
    wall. None when the envelope allows no motion tool the gate would use (``check_point_tool``)
    or no point keeps 1 cm from every wall."""
    try:
        ws = envelope["workspace"]
        lo = [float(x) for x in ws["min"]]
        hi = [float(x) for x in ws["max"]]
        exclusions = [([float(x) for x in e["min"]], [float(x) for x in e["max"]])
                      for e in envelope.get("exclusions") or []]
        vmax = float(envelope.get("max_tcp_velocity_mps") or 0.0)
        tool = check_point_tool(envelope)
    except (KeyError, TypeError, ValueError):
        return None
    if len(lo) != 3 or len(hi) != 3 or any(not math.isfinite(v) for v in lo + hi) or tool is None:
        return None
    if not math.isfinite(vmax):
        return None
    best, best_m = None, 0.01
    high, high_key = None, (0.01, -math.inf)
    mid = [(lo[a] + hi[a]) / 2 for a in range(3)]
    steps = 8
    for i in range(1, steps):
        for j in range(1, steps):
            for k in range(1, steps):
                p = tuple(lo[a] + (hi[a] - lo[a]) * f for a, f in enumerate((i / steps, j / steps, k / steps)))
                m = _box_margin(p, lo, hi)
                for elo, ehi in exclusions:
                    m = min(m, _outside_margin(p, elo, ehi))
                if m > best_m:
                    best, best_m = p, m
                # Among equal margins, the point nearest the workspace's middle (not the first found).
                key = (round(m, 9), -round(math.dist(p, mid), 9))
                if p[2] >= CHECK_POINT_MIN_Z_M and m > 0.01 and key > high_key:
                    high, high_key = p, key
    if high is not None:
        best = high
    if best is None:
        return None
    speed = min(0.05, vmax / 2) if vmax > 0 else 0.0
    if speed <= 0:
        return None
    return [round(v, 4) for v in best], round(speed, 4)


def check_run_plan(xyz: list[float], speed: float, tool: str = "arm.move_bounded") -> dict[str, Any]:
    """The one intent plan go-live sends at L0: one slow step, force 0, nothing moves. It names
    the state it expects (L0, no card waiting) and asks the gate to draw no card. ``tool`` is the
    motion tool the step names (``check_point_tool`` of the cell's envelope)."""
    return {
        "goal": CHECK_GOAL,
        "steps": [{"name": CHECK_STEP_NAME, "tool": str(tool), "target_xyz_m": list(xyz), "velocity_mps": speed,
                   "force_n": 0.0}],
        "proposer_id": PROPOSER,
        "model_id": "none",
        "confidence": 1.0,
        "expect_tier": "L0_OBSERVE",
        "expect_no_card": True,
        "draw_card": False,
    }


def check_run_decision(ready: dict[str, Any] | None) -> tuple[bool, str]:
    """Send the L0 check run? Only at L0_OBSERVE, only while the clean run L0 needs is missing,
    never while a card is waiting, never while a HOLD is latched, never while armed."""
    if not isinstance(ready, dict):
        return False, "the gate's checklist did not answer, so no check run was sent"
    tier = ready.get("tier")
    ev = ready.get("evidence") if isinstance(ready.get("evidence"), dict) else {}
    card = ready.get("card") if isinstance(ready.get("card"), dict) else {}
    if tier != "L0_OBSERVE":
        return False, f"the robot is at {safe_text(tier, 32) or 'an unknown tier'}; a check run is sent only at L0"
    if ev.get("ok") is True:
        return False, "the check run L0 needs is already recorded"
    if ready.get("hold_latched") is not False:
        return False, "a software HOLD is latched"
    if ready.get("mode") == "armed":
        return False, "the motors are armed"
    if card.get("waiting") is not False:
        return False, "a card is waiting on the phone, and go-live does not replace it"
    return True, "L0 has no check run yet"


# --- robot-gate estop add -------------------------------------------------------------------


class EstopRefused(Exception):
    def __init__(self, message: str, code: int = 1) -> None:
        super().__init__(message)
        self.code = code


def _is_placeholder(location: Any) -> bool:
    return str(location or "").lstrip().startswith("TODO")


def estop_devices_in(md_text: str) -> list[dict[str, Any]]:
    """The E-stop devices ROBOT.md declares (any shape; signature footer ignored)."""
    import yaml

    from .manifest import _strip_sig_footer
    from .pairing import _split_frontmatter

    body, _, _ = _strip_sig_footer(md_text)
    split = _split_frontmatter(body)
    data = yaml.safe_load(split[0] if split is not None else body) or {}
    safety = data.get("safety") if isinstance(data, dict) else None
    estop = safety.get("estop") if isinstance(safety, dict) else None
    devices = estop.get("devices") if isinstance(estop, dict) else None
    return [d for d in devices or [] if isinstance(d, dict)]


def fill_placeholder_estop_text(md_text: str, *, device_id: str, label: str, location: str) -> str:
    """``md_text`` with the label and location of the E-stop ``device_id`` (whose location still
    starts with "TODO") filled in; its id and other keys kept; signature footer dropped (the
    caller re-signs). Through the same writer as enrollment, so both manifest shapes work with
    and without robot-md. Raises ``ValueError``."""
    from .pairing import _clean_estop_text, edit_manifest_safety_text

    label = _clean_estop_text(label, "label")
    location = _clean_estop_text(location, "location")
    hit: list[str] = []

    def edit(safety: Any) -> None:
        estop = safety.get("estop")
        devices = estop.get("devices") if isinstance(estop, dict) else None
        if not isinstance(devices, list):
            raise ValueError("safety.estop.devices is not a list")
        for dev in devices:
            if isinstance(dev, dict) and str(dev.get("id")) == device_id and _is_placeholder(dev.get("location")):
                dev["label"] = label
                dev["location"] = location
                hit.append(device_id)
                return
        raise ValueError(f"no E-stop {device_id!r} with a TODO location")

    text = edit_manifest_safety_text(md_text, edit)
    if not hit:
        raise ValueError(f"no E-stop {device_id!r} with a TODO location")
    return text


@dataclass
class EstopResult:
    device_id: str
    label: str
    location: str
    filled: bool
    signature_ok: bool


def _ask_text(term: Any, prompt: str, what: str, given: str | None, default: str | None = None, *,
              placeholder_ok: bool = True) -> str:
    from .pairing import _clean_estop_text

    def clean(value: Any) -> str:
        got = _clean_estop_text(value, what)
        if not placeholder_ok and _is_placeholder(got):
            raise ValueError(f"an E-stop {what} starting with TODO does not count as declared; type where the red "
                             "button is")
        return got

    if given is not None:
        try:
            return clean(given)
        except ValueError as exc:
            raise EstopRefused(f"{exc}. Nothing was changed.", 2) from None
    for _ in range(3):
        got = term.ask(prompt).strip()
        if not got and default:
            return default
        try:
            return clean(got)
        except ValueError as exc:
            term.line(f"{BAD} {str(exc)[0].upper()}{str(exc)[1:]}. Type it again.")
    raise EstopRefused(f"No usable E-stop {what} was typed. Nothing was changed.", 2)


def gate_motion_now(gate: Gate | None) -> tuple[bool | None, bool | None, bool]:
    """(armed, full_auto, gate_answers) from GET /v1/ready (or the older routes)."""
    if gate is None:
        return None, None, False
    armed, full_auto = pc.gate_motion(gate.url)
    return armed, full_auto, armed is not None or full_auto is not None


#: The lock every writer of ROBOT.md holds around its read, change, sign and replace: the gate's
#: enrollment, ``estop add``, ``robot-gate sign`` and ``init`` (an exclusive flock).
MANIFEST_LOCK_REL = Path(".robot-gate") / "manifest.lock"
MANIFEST_LOCK_WAIT_S = 10.0
CHANGED_WHILE_TYPING = "ROBOT.md changed while you were typing. Nothing was changed. Run robot-gate estop add again."


class ManifestBusy(Exception):
    """Another writer held the manifest lock for longer than the wait."""


#: What estop add says when the lock file is a symbolic link (it is never followed).
LOCK_LINK_SENTENCE = ".robot-gate/manifest.lock is a symbolic link. Replace it with a plain file."


class ManifestLockLink(OSError):
    """``.robot-gate/manifest.lock`` is a symbolic link. It is never followed or replaced."""


@contextlib.contextmanager
def manifest_lock(cell: Path, *, wait_s: float | None = None):
    """Hold the exclusive manifest lock (``<cell>/.robot-gate/manifest.lock``) inside. The file
    is made when missing (a cell made by 0.8.0 has none). Raises ManifestBusy after ``wait_s``,
    ManifestLockLink when the file is a symbolic link (never followed), and OSError when the file
    cannot be opened."""
    import errno
    import fcntl

    path = Path(cell) / MANIFEST_LOCK_REL
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(str(path), flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP or path.is_symlink():
            raise ManifestLockLink(errno.ELOOP, LOCK_LINK_SENTENCE, str(path)) from None
        raise
    try:
        deadline = time.monotonic() + max(0.0, MANIFEST_LOCK_WAIT_S if wait_s is None else wait_s)
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise ManifestBusy(str(path)) from None
                time.sleep(0.05)
        yield
    finally:
        os.close(fd)  # closing the descriptor releases the lock


def sign_manifest_text(text: str, key_path: Path, kid: str) -> str:
    """``text`` signed with a v=3 (pqc-hybrid-v1) footer, in memory, exactly as
    ``manifest.sign_manifest`` writes it. Nothing is read but the key; nothing is written."""
    from . import pqsig
    from .manifest import _strip_sig_footer, manifest_preimage

    body, _, _ = _strip_sig_footer(text)
    body = body.rstrip("\n")
    key = pqsig.load_signing_key(Path(key_path))
    sig_value = key.sign(manifest_preimage(body))
    return f"{body}\n<!-- ROBOT-MD-SIG v=3 kid={kid} pq_kid={key.pq_kid} sig={sig_value} -->\n"


def estop_counts(device: dict[str, Any]) -> bool:
    """The gate's own rule (``HitlState.estop_device_ids``): a string id, and a location that
    does not start with "TODO"."""
    did = device.get("id")
    return isinstance(did, str) and bool(did) and not _is_placeholder(device.get("location"))


@dataclass
class _ManifestEdit:
    """One read of ROBOT.md, verified, for a person's edit that is re-signed (``estop add``,
    ``stop-means set``)."""

    cell: Path
    cfg: Any
    md: Path
    key_path: Path
    pub: Any
    first: bytes
    text: str
    command: str
    gate: Gate | None

    @property
    def word(self) -> str:
        return self.command.removeprefix("robot-gate ")

    def busy(self) -> EstopRefused:
        return EstopRefused("Another program is changing ROBOT.md now (it holds the manifest lock). Nothing was "
                            f"changed. Run {self.command} again.", 1)


def _refuse_if_moving(gate: Gate | None) -> None:
    if gate is None:
        return
    armed, full_auto, answers = gate_motion_now(gate)
    if armed or full_auto:
        raise EstopRefused(ARMED_SENTENCE, 1)
    if not answers and pl.gate_listener_state(gate.port, os.getuid()) != "none":
        raise EstopRefused("The gate did not say whether the robot is armed, so ROBOT.md was not changed.", 1)


def _begin_manifest_edit(cell: Path, *, gate: Gate | None, command: str) -> _ManifestEdit:
    """Refuse while armed or in full auto; find the cell's key files; read ROBOT.md once,
    under the manifest lock, and check that this same text carries a footer that verifies with
    the cell's public key. Raises :class:`EstopRefused` with a plain sentence."""
    from . import pqsig
    from .gate import GateConfig, _resolve_signing_key_path, resolve_key_file
    from .manifest import SIG_RE, verify_manifest_text

    _refuse_if_moving(gate)
    cell = Path(cell)
    shown = shlex.quote(str(cell))
    try:
        cfg = GateConfig.load(cell / "gate.yaml")
    except (OSError, ValueError) as exc:
        raise EstopRefused(f"{cell} is not a robot-gate cell ({type(exc).__name__}). "
                           f"Run: robot-gate init --dir {shown}", 2) from None
    md = cell / cfg.manifest_path
    key_path, _src = _resolve_signing_key_path(cell, cfg.private_key_path)
    if key_path is None or not Path(key_path).exists():
        raise EstopRefused("The cell has no signing key, so ROBOT.md cannot be re-signed. "
                           "Run: robot-gate init --sign", 2)
    pub_path = resolve_key_file(cell / cfg.public_key_path) if cfg.public_key_path else None
    pub, pub_problem = pqsig.try_load_public_keys(pub_path)
    if pub is None:
        raise EstopRefused(f"The cell's public key cannot be read ({safe_text(pub_problem, 120)}), so ROBOT.md's "
                           "signature cannot be checked. Nothing was changed.", 2)
    ctx = _ManifestEdit(cell, cfg, md, Path(key_path), pub, b"", "", command, gate)
    try:
        with manifest_lock(cell):
            first = md.read_bytes()
    except ManifestBusy:
        raise ctx.busy() from None
    except ManifestLockLink:
        raise EstopRefused(f"{LOCK_LINK_SENTENCE} Nothing was changed.", 2) from None
    except OSError as exc:
        raise EstopRefused(f"Could not read {md} ({type(exc).__name__}). Nothing was changed.", 2) from None
    try:
        text = first.decode("utf-8")
    except UnicodeDecodeError:
        raise EstopRefused("ROBOT.md is not UTF-8 text. Nothing was changed.", 2) from None
    if not SIG_RE.search(text):
        raise EstopRefused(f"ROBOT.md is not signed, so {ctx.word} will not sign it: that would sign text nobody "
                           f"checked. Check it, then sign it yourself: robot-gate sign --dir {shown}", 1)
    before = verify_manifest_text(text, pub, expected_kid=cfg.signing_kid)
    if not before.valid:
        raise EstopRefused(
            f"ROBOT.md's signature does not verify now, so {ctx.word} did not re-sign it: that would sign a "
            f"change nobody checked. Check it, then sign it yourself: robot-gate sign --dir {shown}", 1)
    ctx.first, ctx.text = first, text
    return ctx


def _finish_manifest_edit(ctx: _ManifestEdit, new_text: str, accept: Callable[[str], str | None]) -> bool:
    """Sign ``new_text`` in memory, verify it, check it with ``accept`` (a refusal sentence or
    None), and replace ROBOT.md in one atomic step, all under the manifest lock and only while
    the file still holds the exact bytes read first. Returns whether the written file verifies.
    Any failure leaves the file as it was and raises :class:`EstopRefused`."""
    from .gate import atomic_write_text
    from .manifest import verify_manifest_text

    _refuse_if_moving(ctx.gate)  # once more, right before the write
    changed = (CHANGED_WHILE_TYPING if ctx.command == ESTOP_ADD else
               f"ROBOT.md changed while you were typing. Nothing was changed. Run {ctx.command} again.")
    with pc._signals_ignored():  # Ctrl-C cannot cut the replace short
        try:
            with manifest_lock(ctx.cell):
                if ctx.md.read_bytes() != ctx.first:
                    raise EstopRefused(changed, 1)
                signed = sign_manifest_text(new_text, ctx.key_path, ctx.cfg.signing_kid)
                check = verify_manifest_text(signed, ctx.pub, expected_kid=ctx.cfg.signing_kid)
                if not check.valid:
                    raise EstopRefused("The new signature does not verify with the cell's public key, so ROBOT.md "
                                       "was not changed. Check the cell's key files.", 1)
                refusal = accept(signed)
                if refusal:
                    raise EstopRefused(refusal, 1)
                atomic_write_text(ctx.md, signed)
        except EstopRefused:
            raise
        except ManifestBusy:
            raise ctx.busy() from None
        except ManifestLockLink:
            raise EstopRefused(f"{LOCK_LINK_SENTENCE} Nothing was changed.", 2) from None
        except Exception as exc:  # noqa: BLE001 - the replace is the last step: before it nothing changed
            raise EstopRefused(f"ROBOT.md was not changed: signing or writing it failed ({type(exc).__name__}).",
                               1) from None
    try:
        return verify_manifest_text(ctx.md.read_text(encoding="utf-8"), ctx.pub,
                                    expected_kid=ctx.cfg.signing_kid).valid
    except (OSError, ValueError):
        return False


def add_estop(cell: Path, term: Any, *, gate: Gate | None, label: str | None = None,
              location: str | None = None) -> EstopResult:
    """Declare the red E-stop in ROBOT.md and re-sign it, as GC-A1 section 4 says: the device
    through ``pairing.add_estop_device_to_manifest_text`` (or, for a device whose location still
    starts with "TODO", that device filled in through ``pairing.edit_manifest_safety_text``),
    then signed with the key from ``gate._resolve_signing_key_path``.

    What it guarantees (FIXLIST-gate-2 RS4-01, RS4-06, RS4-10, RS4-V01):

    * ROBOT.md is read once, under the manifest lock, and that same text must carry a footer
      that verifies with the cell's public key; otherwise nothing is changed (signing an
      unverified file is the person's own act: ``robot-gate sign``).
    * After the prompts, under the lock again, the file must still be those exact bytes;
      otherwise "ROBOT.md changed while you were typing" and nothing is changed.
    * The new text is signed in memory and verified before one atomic replace, still under
      the lock. Any failure leaves the file as it was and raises EstopRefused with a plain
      sentence.
    * A typed location starting with "TODO" is refused, so every entry written is one the
      gate counts.

    Refused while the gate reports armed or full auto, or does not answer while something
    holds its port. Raises :class:`EstopRefused`. The read and the write are shared with
    ``robot-gate stop-means set`` (:func:`_begin_manifest_edit`, :func:`_finish_manifest_edit`)."""
    from .pairing import add_estop_device_to_manifest_text

    ctx = _begin_manifest_edit(cell, gate=gate, command=ESTOP_ADD)
    text = ctx.text
    try:
        devices = estop_devices_in(text)
    except Exception as exc:  # noqa: BLE001 - a manifest that does not parse is refused in one line
        raise EstopRefused(f"ROBOT.md does not parse ({type(exc).__name__}). Nothing was changed.", 2) from None
    placeholder = next((d for d in devices if _is_placeholder(d.get("location"))
                        and isinstance(d.get("id"), str) and d.get("id")), None)
    declared = [d for d in devices if estop_counts(d)]
    for d in declared:
        term.line(f"{NOTE} Already declared: {safe_text(d.get('id'), 40)} "
                  f"\"{safe_text(d.get('label'), 64)}\", {safe_text(d.get('location'), 120)}.")
    old_label = safe_text(placeholder.get("label"), 120) if placeholder else ""
    if placeholder:
        term.line(f"{NOTE} ROBOT.md names an E-stop with no location yet: {safe_text(placeholder.get('id'), 40)}"
                  + (f" \"{old_label}\"" if old_label else "") + ". This fills it in.")
    label = _ask_text(term, "Name of the red E-stop (for example: Red E-stop on the bench)"
                      + (f" [{old_label}]" if old_label else "") + ": ", "label", label, old_label or None)
    location = _ask_text(term, "Where is it? (for example: bench edge, left of the arm): ", "location", location,
                         placeholder_ok=False)
    try:
        if placeholder:
            dev_id = str(placeholder["id"])
            new_text = fill_placeholder_estop_text(text, device_id=dev_id, label=label, location=location)
        else:
            new_text, dev_id = add_estop_device_to_manifest_text(text, label=label, location=location)
    except ValueError as exc:
        raise EstopRefused(f"ROBOT.md was not changed: {safe_text(exc, 200)}.", 2) from None

    def accept(signed: str) -> str | None:
        written = [d for d in estop_devices_in(signed) if str(d.get("id")) == dev_id]
        if not (written and estop_counts(written[0])):
            return "The new entry would not count as a declared E-stop, so ROBOT.md was not changed."
        return None

    after_ok = _finish_manifest_edit(ctx, new_text, accept)
    return EstopResult(dev_id, label, location, bool(placeholder), bool(after_ok))


def _estop_lines(res: EstopResult) -> list[str]:
    verb = "Filled in" if res.filled else "Declared"
    lines = [f"{OK} {verb} the red E-stop {res.device_id}: \"{res.label}\", {res.location}."]
    if res.signature_ok:
        lines.append(f"{OK} ROBOT.md was re-signed with the cell key, and its signature verifies.")
    else:
        lines.append(f"{BAD} ROBOT.md was re-signed, but its signature does not verify with the cell's public key.")
    lines.append(VOIDS + " Run robot-gate go-live, then sign the E-stop statement on the phone.")
    return lines


def _resolve(args: Any, term: Any) -> tuple[Gate, pc.GateProbe]:
    port = getattr(args, "gate_port", None)
    gate = Gate(pc.DEFAULT_GATE_PORT if port is None else port)
    return gate, pc.probe_gate(gate.port)


def cmd_estop_add(args: Any, out: TextIO | None = None, *, stdin: Any = None, stdout: Any = None,
                  env: dict[str, str] | None = None, term: Any = None) -> int:
    """`robot-gate estop add`: declare the red E-stop in ROBOT.md and re-sign it (a person at the
    robot only). Exit 0 done, 1 refused (armed, full auto, a signature that does not verify),
    2 setup or usage problem."""
    env = dict(os.environ) if env is None else env
    if term is None:
        term = pc.PairTerminal(stdin if stdin is not None else sys.stdin,
                               stdout if stdout is not None else (out if out is not None else sys.stdout), env)
    refusal = pc.person_only(ESTOP_ADD, stdin=term.inp, stdout=term.out, env=env)
    if refusal:
        term.line(refusal)
        return 2
    globals()["_limit_core_dumps"]()
    try:
        found = _person_cell(args, term, ESTOP_ADD)
        if isinstance(found, int):
            return found
        cell, g = found
        res = add_estop(cell, term, gate=g, label=getattr(args, "label", None),
                        location=getattr(args, "location", None))
    except EstopRefused as exc:
        term.line(f"{BAD} {exc}")
        if str(exc) == ARMED_SENTENCE:
            term.line("Next: robot-gate estop add (once the robot is disarmed)")
        return exc.code
    except KeyboardInterrupt:
        term.line("")
        term.line(f"{NOTE} Stopped. ROBOT.md was not changed.")
        return 1
    except Exception as exc:  # noqa: BLE001 - add_estop changes ROBOT.md only in its last, guarded step
        term.line(f"{BAD} {ESTOP_ADD} stopped on an unexpected error ({type(exc).__name__}). ROBOT.md was not changed.")
        return 1
    for ln in _estop_lines(res):
        term.line(ln)
    term.line(HOLD_LINE)
    term.line("Next: robot-gate go-live")
    return 0 if res.signature_ok else 1


# --- robot-gate stop-means set ----------------------------------------------------------------

#: The menu of ``robot-gate stop-means set``, in order.
STOP_MEANS_MENU = [
    (sm_mod.HARDWIRED, "a hardwired E-stop (a red button that cuts servo power)"),
    (sm_mod.POWER_SWITCH, "the robot's power switch"),
    (sm_mod.BATTERY_OR_UNPLUG, "unplugging the robot or taking out its battery"),
    (sm_mod.NONE, "no stop device (the risk assessment decided the robot does not need one)"),
]
STOP_MEANS_KIND_QUESTION = "Type 1-4 (or the kind's name): "
STOP_MEANS_REASON_NONE = ("Why does this robot need no stop device? Type the decision from your risk assessment "
                          "(required): ")
STOP_MEANS_REASON_OTHER = "Reason or note (optional, press Enter to skip): "
STOP_MEANS_BY_QUESTION = "Your name (who decided) [{default}]: "
STOP_MEANS_CONFIRM = "Type yes to write this into ROBOT.md and re-sign it: "
STOP_MEANS_VOIDS = "This voids the live check and the stop statement."


@dataclass
class StopMeansResult:
    stop_means: sm_mod.StopMeans
    changed: bool
    signature_ok: bool


def _today() -> str:
    return time.strftime("%Y-%m-%d", time.localtime(now()))


def _pick_kind(term: Any, given: str | None) -> str:
    def match(got: str) -> str | None:
        got = got.strip().lower()
        for i, (kind, _words) in enumerate(STOP_MEANS_MENU, 1):
            if got in (str(i), kind):
                return kind
        return None

    if given is not None:
        kind = match(given)
        if kind is None:
            raise EstopRefused(f"--kind must be one of {', '.join(sm_mod.KINDS)}. Nothing was changed.", 2)
        return kind
    term.line("How does a person stop this robot?")
    for i, (kind, words) in enumerate(STOP_MEANS_MENU, 1):
        term.line(f"  {i}. {kind}: {words}")
    term.line("  A software HOLD is not a stop means and is not offered here.")
    for _ in range(3):
        kind = match(term.ask(STOP_MEANS_KIND_QUESTION))
        if kind is not None:
            return kind
        term.line(f"{BAD} Type a number from 1 to 4, or one of: {', '.join(sm_mod.KINDS)}.")
    raise EstopRefused("No stop means was chosen. Nothing was changed.", 2)


def _clean_reason(kind: str, value: str) -> str | None:
    text = value.strip()
    if len(text) > sm_mod.TEXT_MAX:
        raise ValueError(f"the reason is longer than {sm_mod.TEXT_MAX} characters")
    if text and not text.isprintable():
        raise ValueError("the reason has a character that is not printable")
    problem = sm_mod.check_reason(kind, text or None)
    if problem:
        raise ValueError(problem)
    return text or None


def _pick_reason(term: Any, kind: str, given: str | None) -> str | None:
    if given is not None:
        try:
            return _clean_reason(kind, given)
        except ValueError as exc:
            raise EstopRefused(f"{str(exc)[0].upper()}{str(exc)[1:]}. Nothing was changed.", 2) from None
    question = STOP_MEANS_REASON_NONE if kind == sm_mod.NONE else STOP_MEANS_REASON_OTHER
    for _ in range(3):
        try:
            return _clean_reason(kind, term.ask(question))
        except ValueError as exc:
            term.line(f"{BAD} {str(exc)[0].upper()}{str(exc)[1:]}. Type it again.")
    raise EstopRefused("No usable reason was typed. Nothing was changed.", 2)


def _pick_name(term: Any, given: str | None, env: dict[str, str]) -> str:
    def clean(value: str) -> str:
        text = value.strip()
        if not text or len(text) > sm_mod.NAME_MAX or not text.isprintable():
            raise ValueError(f"a name of 1 to {sm_mod.NAME_MAX} printable characters is needed")
        return text

    if given is not None:
        try:
            return clean(given)
        except ValueError as exc:
            raise EstopRefused(f"--by: {exc}. Nothing was changed.", 2) from None
    default = _operator_default(env)
    for _ in range(3):
        got = term.ask(STOP_MEANS_BY_QUESTION.format(default=default))
        try:
            return clean(got or default)
        except ValueError as exc:
            term.line(f"{BAD} {str(exc)[0].upper()}{str(exc)[1:]}. Type it again.")
    raise EstopRefused("No usable name was typed. Nothing was changed.", 2)


def stop_means_text(md_text: str, *, kind: str, reason: str | None, decided_by: str, decided_at: str) -> str:
    """``md_text`` with ``safety.stop_means`` set (every other key kept); signature footer
    dropped (the caller re-signs). Through the same writer as enrollment and ``estop add``.
    Raises ``ValueError``."""
    from .pairing import _quoted, edit_manifest_safety_text

    if kind not in sm_mod.KINDS:
        raise ValueError(f"the kind must be one of {', '.join(sm_mod.KINDS)}")
    problem = sm_mod.check_reason(kind, reason)
    if problem:
        raise ValueError(problem)

    def edit(safety: Any) -> None:
        entry: dict[str, Any] = {"kind": kind}
        if reason:
            entry["reason"] = _quoted(reason)
        entry["decided_by"] = _quoted(decided_by)
        entry["decided_at"] = _quoted(decided_at)
        safety["stop_means"] = entry

    return edit_manifest_safety_text(md_text, edit)


def set_stop_means(cell: Path, term: Any, *, gate: Gate | None, kind: str | None = None,
                   reason: str | None = None, by: str | None = None,
                   env: dict[str, str] | None = None) -> StopMeansResult:
    """Record the robot's stop means in ROBOT.md (``safety.stop_means``) and re-sign it, with
    the same guarantees as ``estop add`` (one verified read under the manifest lock, the same
    bytes again before the write, sign in memory, verify, one atomic replace). The person picks
    the kind, types the reason (required for ``none``) and their name, sees the sentence that
    will be recorded, and types yes. Refused while armed or in full auto. Raises
    :class:`EstopRefused`."""
    env = dict(os.environ) if env is None else env
    ctx = _begin_manifest_edit(cell, gate=gate, command=STOP_MEANS_SET)
    try:
        current = sm_mod.from_manifest_text(ctx.text)
        ids = [str(d.get("id")) for d in estop_devices_in(ctx.text) if estop_counts(d)]
    except Exception as exc:  # noqa: BLE001 - a manifest that does not parse is refused in one line
        raise EstopRefused(f"ROBOT.md does not parse ({type(exc).__name__}). Nothing was changed.", 2) from None
    now_words = sm_mod.record_sentence(current, ids if current.hardwired else None)
    term.line(f"{NOTE} ROBOT.md now: {safe_text(now_words, 400)}"
              + ("" if current.present else " (no stop_means entry: a hardwired E-stop is assumed)"))
    chosen = _pick_kind(term, kind)
    why = _pick_reason(term, chosen, reason)
    name = _pick_name(term, by, env)
    date = _today()
    planned = sm_mod.StopMeans(kind=chosen, reason=why, decided_by=name, decided_at=date, present=True)
    term.line(f"{NOTE} This will be recorded: {safe_text(sm_mod.record_sentence(planned, ids or None), 400)}")
    if chosen == sm_mod.HARDWIRED and not ids:
        term.line(f"{NOTE} No E-stop is declared yet. After this, declare it: {ESTOP_ADD}")
    if chosen != sm_mod.HARDWIRED and ids:
        term.line(f"{NOTE} The E-stop entries in safety.estop.devices stay in ROBOT.md; they are not used while the "
                  "stop means is not a hardwired E-stop.")
    term.line(f"{NOTE} {STOP_MEANS_VOIDS} The gate records what you declare; the decision and the risk assessment "
              "are yours.")
    if term.ask(STOP_MEANS_CONFIRM).strip().lower() not in ("y", "yes"):
        raise EstopRefused("Not confirmed. Nothing was changed.", 1)
    try:
        new_text = stop_means_text(ctx.text, kind=chosen, reason=why, decided_by=name, decided_at=date)
    except ValueError as exc:
        raise EstopRefused(f"ROBOT.md was not changed: {safe_text(exc, 200)}.", 2) from None
    from .manifest import _strip_sig_footer

    if _strip_sig_footer(new_text)[0].rstrip("\n") == _strip_sig_footer(ctx.text)[0].rstrip("\n"):
        return StopMeansResult(planned, False, True)

    def accept(signed: str) -> str | None:
        got = sm_mod.from_manifest_text(signed)
        if not got.usable or (got.kind, got.reason, got.decided_by) != (chosen, why, name):
            return "The new entry would not read back as typed, so ROBOT.md was not changed."
        return None

    ok = _finish_manifest_edit(ctx, new_text, accept)
    return StopMeansResult(planned, True, bool(ok))


def _person_cell(args: Any, term: Any, command: str) -> tuple[Path, Gate | None] | int:
    """The cell folder and the gate (None when it is not running) for a person's ROBOT.md edit,
    or an exit code after a refusal line. Shared by ``estop add`` and ``stop-means set``."""
    try:
        gate, probe = _resolve(args, term)
    except pl.LinkSetupError as exc:
        term.line(f"{BAD} {exc}")
        return 2
    if probe.listener == "other":
        term.line(f"{BAD} 127.0.0.1:{gate.port} is held by another user. Nothing was changed.")
        term.line(pc.separate_user_line())
        return 2
    g: Gate | None = gate
    if probe.health is None:
        g = None if probe.listener == "none" else gate
        if g is None:
            term.line(f"{NOTE} The gate is not running. It reads ROBOT.md again when it starts.")
    else:
        problem = pc.version_problem(probe.trusted_health)
        if problem:
            term.line(f"{BAD} {problem}")
            return 2
    arg_dir = getattr(args, "dir", None)
    cell = pc.resolve_cell_dir(arg_dir, probe.trusted_health)
    ws = (probe.trusted_health or {}).get("workspace")
    if isinstance(ws, str) and ws and not pc._same_dir(ws, cell):
        term.line(f"{BAD} The gate on {gate.url} serves {safe_text(ws, 200)}, not {cell}. "
                  f"Run this again with --dir {shlex.quote(ws)}.")
        return 2
    if not (cell / "gate.yaml").is_file():
        term.line(f"{BAD} {cell} is not a robot-gate cell (no gate.yaml). "
                  f"Run: robot-gate init --dir {shlex.quote(str(cell))}")
        return 2
    if not pc.close_loose_secrets(cell, command, term, stdin=term.inp, stdout=term.out, ask=term.ask):
        return 2
    return cell, g


def cmd_stop_means_set(args: Any, out: TextIO | None = None, *, stdin: Any = None, stdout: Any = None,
                       env: dict[str, str] | None = None, term: Any = None) -> int:
    """`robot-gate stop-means set`: record how a person stops this robot (``safety.stop_means``
    in ROBOT.md) and re-sign it. For a person at the robot only: refused without a terminal, in
    an AI agent session, while armed or in full auto. No HTTP route, MCP tool or agent path
    changes the stop means. Exit 0 done, 1 refused, 2 setup or usage problem."""
    env = dict(os.environ) if env is None else env
    if term is None:
        term = pc.PairTerminal(stdin if stdin is not None else sys.stdin,
                               stdout if stdout is not None else (out if out is not None else sys.stdout), env)
    refusal = pc.person_only(STOP_MEANS_SET, stdin=term.inp, stdout=term.out, env=env)
    if refusal:
        term.line(refusal)
        return 2
    globals()["_limit_core_dumps"]()
    try:
        found = _person_cell(args, term, STOP_MEANS_SET)
        if isinstance(found, int):
            return found
        cell, g = found
        res = set_stop_means(cell, term, gate=g, kind=getattr(args, "kind", None),
                             reason=getattr(args, "reason", None), by=getattr(args, "by", None), env=env)
    except EstopRefused as exc:
        term.line(f"{BAD} {exc}")
        if str(exc) == ARMED_SENTENCE:
            term.line(f"Next: {STOP_MEANS_SET} (once the robot is disarmed)")
        return exc.code
    except KeyboardInterrupt:
        term.line("")
        term.line(f"{NOTE} Stopped. ROBOT.md was not changed.")
        return 1
    except Exception as exc:  # noqa: BLE001 - set_stop_means changes ROBOT.md only in its last, guarded step
        term.line(f"{BAD} {STOP_MEANS_SET} stopped on an unexpected error ({type(exc).__name__}). "
                  "ROBOT.md was not changed.")
        return 1
    if not res.changed:
        term.line(f"{OK} ROBOT.md already records this stop means. Nothing was changed.")
        return 0
    term.line(f"{OK} Recorded in ROBOT.md: {safe_text(sm_mod.record_sentence(res.stop_means), 400)}")
    if res.signature_ok:
        term.line(f"{OK} ROBOT.md was re-signed with the cell key, and its signature verifies.")
    else:
        term.line(f"{BAD} ROBOT.md was re-signed, but its signature does not verify with the cell's public key.")
    term.line(STOP_MEANS_VOIDS + " Run robot-gate go-live, then sign the stop statement on the phone.")
    term.line("Next: robot-gate go-live")
    return 0 if res.signature_ok else 1


def _limit_core_dumps() -> None:
    pc.limit_core_dumps()


# --- robot-gate go-live ---------------------------------------------------------------------


class _Captured:
    """Where the lines go with --json: kept, then sent inside the JSON."""

    def __init__(self) -> None:
        self.text = ""
        self.inp = None
        self.out = None

    def write(self, s: str) -> None:
        self.text += s

    def line(self, s: str = "") -> None:
        self.text += s + "\n"

    def flush(self) -> None:
        pass


class Stop(Exception):
    """go-live stopped at something it cannot do; the lines are already printed."""

    def __init__(self, code: int = 1) -> None:
        super().__init__(code)
        self.code = code


class _GoLive:
    def __init__(self, args: Any, term: Any, *, acting: bool, env: dict[str, str],
                 exists: Callable[[str], bool] | None = None, by_id_dir: Path | None = None) -> None:
        self.args = args
        self.term = term
        self.acting = acting
        self.env = env
        self.exists = exists
        self.by_id_dir = by_id_dir
        self.gate: Gate | None = None
        self.cell = Path(".")
        self.pdir = Path(".")
        self.link: dict[str, Any] | None = None
        self.link_problem: str | None = None
        self.link_no_gate: str | None = None
        self.loose: list[Any] = []
        self.json_out: Any = term
        self.last_ready: dict[str, Any] | None = None
        self.state: gate_state.GateState | None = None
        #: The closing line when there is no checklist to take it from.
        self.closing: str | None = None
        self.opened = False

    def mark(self, sign: str, text: str) -> None:
        self.term.line(f"{sign} {text}")

    def fail(self, text: str, code: int = 1, extra: list[str] | None = None) -> Stop:
        self.mark(BAD, text)
        for ln in extra or ():
            self.term.line(ln)
        return Stop(code)

    def ready(self) -> dict[str, Any]:
        assert self.gate is not None
        try:
            doc = self.gate.ready()
        except GateUnreachable as exc:
            raise self.fail(f"{exc}. Nothing more was done.", 1) from None
        if doc is None:
            raise self.fail("The gate did not answer GET /v1/ready with its checklist. Nothing more was done.", 1)
        self.last_ready = doc
        return doc

    def serial(self, ready: dict[str, Any]) -> SerialCheck:
        return serial_check(ready, exists=self.exists, by_id_dir=self.by_id_dir)

    # -- setup --

    def setup(self) -> dict[str, Any]:
        args = self.args
        port = getattr(args, "gate_port", None)
        arg_dir = getattr(args, "dir", None)
        folder = Path(arg_dir).expanduser().resolve() if arg_dir else Path(".").resolve()
        try:
            port = gate_state.port_for(folder, pc.DEFAULT_GATE_PORT if port is None else port)
            self.gate = Gate(port, self.env)
            probe = pc.probe_gate(self.gate.port)
        except pl.LinkSetupError as exc:
            raise self.fail(str(exc), 2) from None
        self.cell = pc.resolve_cell_dir(arg_dir, probe.trusted_health)
        self.gate.cell = self.cell
        self.state = gate_state.judge(self.cell, self.gate.port, probe)
        if self.state.hold is True:
            # A HOLD is the first line, whatever stops go-live below, and releasing it (or starting
            # the gate that keeps it) is the last one.
            g = self.state.glance()
            self.open_with(g)
            self.last_ready = self.state.ready
            self.closing = _closing(g)
        again = f"{GO_LIVE} {gate_state.cell_flag(self.cell)}"
        if probe.listener == "other":
            raise self.fail(f"127.0.0.1:{self.gate.port} is held by another user, not this one. Nothing was done.", 2,
                            extra=[pc.separate_user_line()])
        if probe.health is None and probe.listener != "none":
            self.closing = self.closing or f"Now, on the Pi: wait 10 seconds, then run {again}"
            raise self.fail("The gate runs, but it did not answer in time. Nothing was done.", 2)
        if probe.health is None and not gate_state.is_cell(self.cell):
            cells = gate_state.known_cells(port=self.gate.port)
            if cells:
                self.closing = f"Now, on the Pi: run {GO_LIVE} {gate_state.cell_flag(cells[0]['dir'])}"
                raise self.fail(f"{self.cell} is not a robot cell. Nothing was done.", 2, [
                    "   The cells on this computer:",
                    *(f"   {Path(c['dir']).name}: {GO_LIVE} {gate_state.cell_flag(c['dir'])}" for c in cells)])
            if not arg_dir:
                self.closing = f"Now, on the Pi: set up the cell. Run: robot-gate setup {gate_state.cell_flag(self.cell)}"
                raise self.fail(f"{self.cell} is not a robot cell, and no gate is running here. Nothing was done.", 2)
        if probe.health is None:
            start = gate_state.start_command(self.cell, port=self.gate.port)
            self.closing = self.closing or f"Now, on the Pi: start the gate, then run {again}"
            raise self.fail(f"The gate is not running. Start it: {start}", 2)
        problem = pc.version_problem(probe.trusted_health)
        if problem:
            unit = pc.find_gate_unit(self.gate.port)
            restart = f"restart the gate (systemctl --user restart {unit})" if unit else "stop the gate and start it again"
            self.closing = self.closing or f"Now, on the Pi: {restart}, then run {again}"
            raise self.fail(problem, 2)
        ws = (probe.trusted_health or {}).get("workspace")
        if isinstance(ws, str) and ws and not pc._same_dir(ws, self.cell):
            self.closing = self.closing or f"Now, on the Pi: run {GO_LIVE} {gate_state.cell_flag(ws)} for that cell"
            raise self.fail(f"The gate on {self.gate.url} serves {safe_text(ws, 200)}, not {self.cell}. Run this "
                            f"again with --dir {shlex.quote(ws)}.", 2)
        self.pdir = pc.state_dir_for(self.cell, getattr(args, "state_dir", None))
        try:
            r = self.gate.get("/v1/ready")
        except GateUnreachable as exc:
            raise self.fail(f"{exc}.", 2) from None
        if r.status == 404:
            raise self.fail("This gate has no checklist (GET /v1/ready answered 404). Install robot-gate "
                            f"{__version__} and restart the gate.", 2)
        if r.status != 200 or not isinstance(r.doc, dict) or r.doc.get("schema") != READY_SCHEMA:
            raise self.fail(f"The gate's checklist did not come back as expected (HTTP {r.status}).", 2)
        try:
            self.loose = pc.loose_secrets(self.cell, state_dir=self.pdir)
        except OSError:
            self.loose = []
        chk = pc.check_link(self.pdir, gate_port=self.gate.port)
        self.link = chk.link
        self.link_problem = chk.problem if chk.state == "not_itself" else None
        self.link_no_gate = chk.problem if chk.state == "no_gate" else None
        self.last_ready = r.doc
        return r.doc

    # -- the first lines --

    def open_with(self, g: dict[str, Any]) -> None:
        """The same first lines as ``robot-gate status`` (robot_gate.glance), without the next
        step: that is go-live's last line. Printed once."""
        if self.opened:
            return
        self.opened = True
        for ln in gate_state.opening_lines(g, safe_text(self.cell.name, 64) or None):
            self.term.line(ln)

    def glance(self, ready: dict[str, Any]) -> dict[str, Any]:
        """The one status, reason and next step now: the gate's, or a step only go-live can see
        (the secret folders, the phone link, the serial port) when that one comes first."""
        g = gate_state.of_reply(ready, cell=self.cell)
        st = bringup.now_step(self.steps(ready)) or {}
        why = LOCAL_REASONS.get(str(st.get("id")))
        if why is None or g["status"] == glance_mod.HOLD:
            return g
        return glance_mod.local(st["id"], why[0], why[1], st["action"], command=st["command"], ready=ready)

    # -- the one bring-up list --

    def local_blockers(self, ready: dict[str, Any]) -> list[dict[str, Any]]:
        """Steps only go-live can see (the gate does not know them): the cell's secret folders,
        the phone link and the serial port. They come before the gate's regular steps."""
        out: list[dict[str, Any]] = []
        if self.loose:
            line = self.loose[0].chmod_line()
            out.append(bringup._step("folders", "terminal", f"close the cell's secret folders. Run: {line}", line))
        if self.link_problem or self.link_no_gate:
            out.append(bringup._step("phone_link", "terminal", "the phone link is not answering as itself. Check "
                                     "it: robot-gate phone status", "robot-gate phone status"))
        elif self.link is None:
            out.append(bringup._step("phone_link", "terminal", "turn the phone link on, so the phone can reach "
                                     f"this robot. Run: {GO_LIVE}", GO_LIVE))
        serial = self.serial(ready)
        if serial.problem and (step_done(ready, "baseline") is False or step_done(ready, "live_check") is False):
            out.append(bringup._step("serial_port", "terminal", "set serial_port in gate.yaml and restart the gate "
                                     f"(robot-gate go-live shows the line). Then run {GO_LIVE}"))
        return out

    def steps(self, ready: dict[str, Any]) -> list[dict[str, Any]]:
        return bringup.checklist(ready, cell=self.cell, extra_blockers=self.local_blockers(ready))

    def print_bringup(self) -> None:
        """The one list, and the one next step as the last line."""
        if self.last_ready is None:
            self.term.line(self.closing or "Now, on the Pi: fix the problem above, then run robot-gate go-live.")
            return
        try:
            steps = self.steps(self.last_ready)
            g = self.glance(self.last_ready)
        except Exception:  # noqa: BLE001 - the list is a summary; it never hides the lines above
            self.term.line("Now, on the Pi: run robot-gate go-live --check to see the list.")
            return
        self.term.line("")
        for ln in bringup.terminal_lines(steps):
            self.term.line(ln)
        st = bringup.now_step(steps)
        if g["code"] in GLANCE_ONLY_CODES:
            # A step the list does not have: a card that waits, a check that runs, a robot that moves.
            self.term.line(_closing(g))
            return
        if st is not None and st["id"] != "motors_on" and g["action"]["text"] == bringup.LOCK_THE_MOTORS:
            # The motors are on and something at the Pi is wrong: lock them first, then do the
            # list's step.
            self.term.line(f"{_closing(g)} Then{bringup.handover_line(st).removeprefix('Now')}")
            return
        if st is not None and st["id"] == "estop_wire":
            # The wiring (or the power test) is at the arm, and the statement after it is on the
            # phone: say both.
            nxt_st = next((x for x in steps if x.get("id") == "estop_statement"), None)
            phone = nxt_st["action"] if nxt_st else bringup.ESTOP_STATEMENT_ACTION
            self.term.line(bringup.handover_line(st) + " Then pick up the phone: " + phone)
            return
        self.term.line(bringup.handover_line(st))

    def read_again(self) -> None:
        """Before the closing list of a run that stopped: what the gate says now, not before the
        step that failed. GET only; the last reading stays when it does not answer."""
        if self.last_ready is None or self.gate is None:
            return
        try:
            self.last_ready = self.gate.ready() or self.last_ready
        except (GateUnreachable, pl.ConsoleRequestFailed):
            pass

    def header(self) -> list[str]:
        assert self.gate is not None
        return [f"{OK} The gate answers at {self.gate.url} (robot-gate {__version__}), cell {self.cell}."]

    def print_checklist(self, ready: dict[str, Any]) -> None:
        """The first lines, and with ``--details`` every fact go-live read, one line each."""
        self.open_with(self.glance(ready))
        if not getattr(self.args, "details", False):
            serial = self.serial(ready).row()
            if serial.sign == BAD and not self.acting:  # the list says to set it; this says what is wrong
                self.term.line(serial.line() + ".")
            return
        rows = checklist(ready, link=self.link, loose=self.loose, serial=self.serial(ready), cell=self.cell,
                         link_problem=self.link_problem, link_no_gate=self.link_no_gate)
        for ln in self.header():
            self.term.line(ln)
        for row in rows:
            self.term.line(row.line() + ("" if row.line().endswith(".") else "."))

    # -- read only --

    def read_only(self, ready: dict[str, Any], *, as_json: bool, why: str | None) -> int:
        serial = self.serial(ready)
        is_ready = ready.get("next") == "ready" and not self.loose and not change_hold_blocks(ready)
        nxt = next_line(ready, link=self.link, loose=self.loose, serial=serial, link_problem=self.link_problem,
                        cell=self.cell, link_no_gate=self.link_no_gate)
        if as_json:
            rows = checklist(ready, link=self.link, loose=self.loose, serial=serial, link_problem=self.link_problem,
                             cell=self.cell, link_no_gate=self.link_no_gate)
            payload = {
                "ok": is_ready, "ready": is_ready, "read_only": True,
                "gate": self.gate.url if self.gate else None, "cell": str(self.cell),
                "next": safe_text(ready.get("next"), 40), "next_step": nxt,
                "rows": [r.as_json() for r in rows],
                "checklist": self.steps(ready),
                "now": (bringup.now_step(self.steps(ready)) or {}).get("id"),
                "phone_link": ({"on": True, "address": self.link.get("address"), "port": self.link.get("port")}
                               if self.link else {"on": False, "problem": self.link_problem or (
                                   f"{pc.NO_GATE_SENTENCE}: {self.link_no_gate}" if self.link_no_gate else None)}),
                "folders_to_close": [item.chmod_line() for item in self.loose],
                "serial_port": {"path": serial.port, "source": serial.source, "candidates": serial.candidates,
                                "problem": serial.problem},
                "gate_ready": ready,
            }
            self.json_out.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            return 0 if is_ready else 1
        self.print_checklist(ready)
        if why:
            self.mark(NOTE, why)
        self.print_bringup()
        return 0 if is_ready else 1

    # -- acting --

    def act(self, ready: dict[str, Any]) -> int:
        t = self.term
        assert self.gate is not None
        self.print_checklist(ready)
        if ready.get("hold_latched") is True:
            raise self.fail(hold_latched_sentence(ready), 1)
        if self.loose:
            if not pc.close_loose_secrets(self.cell, GO_LIVE, t, state_dir=self.pdir, stdin=t.inp, stdout=t.out,
                                          ask=t.ask):
                raise Stop(2)
            self.mark(OK, "The cell's secret folders and files are closed to other users now.")
        no_approvals = approvals_sentence(ready, self.cell)
        if no_approvals is not None:
            raise self.fail(no_approvals, 2)
        if pc.manifest_invalid(ready):
            raise self.fail(pc.MANIFEST_INVALID_SENTENCE.format(dir=shlex.quote(str(self.cell))), 1,
                            ["   Nothing was done."])
        if ready.get("blocked_by") == "watchdog":
            raise self.fail("The watchdog the gate is set to use does not answer, so the motors cannot be turned on.",
                            1)

        # The phone link: only this cell's own, answering as itself.
        if self.link_problem is not None:
            raise self.fail(f"{pc.NOT_ITSELF_SENTENCE}: {safe_text(self.link_problem, 240)}. Nothing more was done.",
                            1, ["   Check it with robot-gate phone status."])
        if self.link_no_gate is not None:
            raise self.fail(f"{pc.NO_GATE_SENTENCE}: {safe_text(self.link_no_gate, 240)}. Nothing more was done.",
                            1, ["   Check it with robot-gate phone status."])
        if self.link is None:
            live_before = step_done(ready, "live_check")
            self.turn_link_on()
            # Turning the link on can write phone_link.camera to gate.yaml (0.10.0 auto camera).
            # gate.yaml is part of the live check, so read the checklist again and decide from it,
            # never from the reading taken before the link step.
            ready = self.ready()
            if live_before is True and step_done(ready, "live_check") is False:
                self.mark(NOTE, LIVE_CHECK_VOIDED_BY_LINK)

        # A phone and an approver.
        approvers = ready.get("approvers") if isinstance(ready.get("approvers"), dict) else {}
        if step_done(ready, "enroll") is False and safe_text(approvers.get("problem"), 40) == "failed":
            raise self.fail(pc.MANIFEST_INVALID_SENTENCE.format(dir=shlex.quote(str(self.cell))), 1,
                            ["   Its approvers do not count until then."])
        if step_done(ready, "pair") is False or step_done(ready, "enroll") is False:
            t.line(RUN_PAIR)
            raise Stop(1)

        # The stop means: a usable declaration of another kind counts as declared (the gate says
        # so); one that cannot be used is fixed by a person with robot-gate stop-means set.
        sm = bringup.stop_means_of(ready)
        if step_done(ready, "estop_declare") is False and not sm.hardwired:
            raise self.fail(f"The stop means in ROBOT.md cannot be used ({safe_text(sm.problem, 200)}).", 1,
                            [f"   Set it again: {STOP_MEANS_SET} --dir {shlex.quote(str(self.cell))}"])
        # The red E-stop.
        if step_done(ready, "estop_declare") is False:
            self.mark(NOTE, "The red E-stop is not declared in ROBOT.md yet. Declare it now.")
            try:
                res = add_estop(self.cell, t, gate=self.gate)
            except EstopRefused as exc:
                raise self.fail(str(exc), exc.code) from None
            for ln in _estop_lines(res):
                t.line(ln)
            if not res.signature_ok:
                raise Stop(1)
            ready = self.ready()
            if step_done(ready, "estop_declare") is not True:
                raise self.fail("The gate still does not see a declared E-stop. Nothing more was done.", 1)

        # The serial port: before anything reads the arm.
        serial = self.serial(ready)
        if serial.problem:
            unit = pc.find_gate_unit(self.gate.port)
            raise self.fail("The gate's serial port must be set before the arm can be read. Nothing was sent.", 1,
                            serial_fix_lines(serial, self.cell, unit))

        # The rest pose. Never asked for while the motors are on (FIXLIST-gate-3 B1).
        if step_done(ready, "baseline") is False:
            self.stop_if_motors_on(ready)
            self.baseline()
            ready = self.ready()

        # The live check.
        if step_done(ready, "live_check") is False:
            self.stop_if_motors_on(ready)
            self.live_check()
            ready = self.ready()

        # The one check run at L0.
        if step_done(ready, "evidence") is False:
            ready = self.check_run(ready)

        # The phone link once more (GET only), before any line that sends the person to the
        # phone. It is never turned on again here: a link that stopped during the run is said.
        self.link_still_on()

        # At L3 with the motors off nothing turns them on: the level is lowered first.
        if l3_not_offered(ready) and ready.get("next") in L3_FIRST:
            raise self.fail(L3_SENTENCE, 1)

        # What is left is in the list, with the next step as its last line.
        t.line(hold_line(ready))
        self.last_ready = ready
        self.print_bringup()
        return 0

    def stop_if_motors_on(self, ready: dict[str, Any]) -> None:
        """Stop, sending nothing, when the motors are on and the live check or the rest pose no
        longer counts: before a prompt that asks for hands on the arm."""
        why = motors_on_problem(ready)
        if why:
            raise self.fail(MOTORS_ON_SENTENCE.format(why=why), 1)

    def link_still_on(self) -> None:
        """The phone link as it is now (GET only). Stop when phones cannot reach the robot."""
        chk = pc.check_link(self.pdir, gate_port=self.gate.port if self.gate is not None else None)
        if chk.on:
            return
        self.link = None
        self.link_problem = chk.problem if chk.state == "not_itself" else None
        self.link_no_gate = chk.problem if chk.state == "no_gate" else None
        if chk.state == "off":
            raise self.fail(LINK_GONE_SENTENCE, 1, ["   Turn it on again: robot-gate phone on"])
        if chk.state == "no_gate":
            raise self.fail(f"{pc.NO_GATE_SENTENCE}: {safe_text(chk.problem, 240)}.", 1,
                            ["   Check it with robot-gate phone status."])
        raise self.fail(f"{pc.NOT_ITSELF_SENTENCE}: {safe_text(chk.problem, 240)}.", 1,
                        ["   Check it with robot-gate phone status."])

    def turn_link_on(self) -> None:
        t = self.term
        self.mark(NOTE, "The phone link is off. Turning it on now.")
        buf = pc._Lines()
        on_args = pc.SimpleArgs(self.args, json=False, new_certificate=False)
        rc = getattr(pc, "cmd_on")(on_args, buf, stdin=t.inp, stdout=t.out, ask=t.ask)
        for ln in buf.lines():
            if not ln.startswith("Next:"):
                t.line(f"   {ln}")
        if rc != 0:
            raise self.fail("The phone link did not start, so phones cannot reach this robot.", 2 if rc == 2 else 1)
        chk = pc.check_link(self.pdir, gate_port=self.gate.port if self.gate is not None else None)
        self.link = chk.link
        if chk.state == "not_itself":
            raise self.fail(f"{pc.NOT_ITSELF_SENTENCE}: {safe_text(chk.problem, 240)}. Nothing more was done.", 1,
                            ["   Check it with robot-gate phone status."])
        if chk.state == "no_gate":
            raise self.fail(f"{pc.NO_GATE_SENTENCE}: {safe_text(chk.problem, 240)}. Nothing more was done.", 1,
                            ["   Check it with robot-gate phone status."])
        if self.link is None:
            raise self.fail("The phone link does not answer on its address.", 1,
                            [f"   See: journalctl --user -u {pc.UNIT_NAME} -n 50"])
        self.mark(OK, f"The phone link is on: https://{safe_text(self.link.get('address'), 120)}:"
                      f"{safe_text(self.link.get('port'), 8)}.")

    def _prompt(self, sentence: str, doing: str) -> None:
        """Ask, and go on only on a yes: an empty line (Enter), y or yes. n, no, q, quit or stop
        stop the run; anything else is asked again (RS4-03). Then read /v1/ready again and stop
        when what was true before the question is not true now (RS4-02): the robot armed, full
        auto on, a HOLD latched or a card waiting on the phone; and when ROBOT.md no longer verifies,
        with the sentence go-live starts with. ``doing`` names what was not sent."""
        question = sentence + ": "
        while True:
            got = self.term.ask(question).strip().lower()
            if got in ("", "y", "yes"):
                break
            if got in ("n", "no", "q", "quit", "stop"):
                raise KeyboardInterrupt
            self.mark(NOTE, "Press Enter (or type y) to go on, or type n to stop.")
        now = self.ready()
        why = None
        if now.get("hold_latched") is True:
            why = hold_latched_sentence(now)
        elif pc.manifest_invalid(now):
            raise self.fail(pc.MANIFEST_INVALID_SENTENCE.format(dir=shlex.quote(str(self.cell))), 1,
                            [f"   {doing}"])
        elif now.get("mode") == "armed":
            why = ARMED_SENTENCE
        elif now.get("full_auto") is True:
            why = pc.FULL_AUTO_SENTENCE
        elif isinstance(now.get("card"), dict) and now["card"].get("waiting") is True:
            why = "A card is waiting on the phone. Approve or reject it there first."
        if why:
            raise self.fail(f"{why} {doing}", 1, ["   Run robot-gate go-live again when that is done."])

    def baseline(self) -> None:
        assert self.gate is not None
        self._prompt(BASELINE_PROMPT, "The rest pose was not recorded.")
        self.mark(NOTE, "Recording the rest pose (the gate reads its own servo bus; nothing moves).")
        try:
            r = self.gate.post("/v1/snapshot", {"live": True}, timeout=SNAPSHOT_TIMEOUT_S)
        except GateUnreachable as exc:
            raise self.fail(f"{exc}. The rest pose was not recorded.", 1) from None
        except pl.ConsoleRequestFailed as exc:
            raise self.fail(f"{safe_text(exc, 200)}. The rest pose was not recorded.", 1) from None
        tok = token_sentence(self.gate, r)
        if tok:
            raise self.fail(tok, 1)
        if r.status == 200:
            base = (r.doc or {}).get("baseline") if isinstance((r.doc or {}).get("baseline"), dict) else {}
            if base.get("recorded") is True:
                self.mark(OK, "Recorded the arm's rest pose. A live check from before no longer counts.")
                return
            raise self.fail("The gate answered, but it does not count the rest pose as recorded.", 1)
        plain_words = pc.code_sentence(r.code(), self.cell)
        if plain_words:
            raise self.fail(plain_words, 1)
        if r.code() == "CHECK_NOT_NOW":
            raise self.fail(f"The rest pose was not recorded, because {r.not_now_why()}.", 1, [NOT_NOW_NEXT])
        if r.status == 503:
            raise self.fail("The servos did not answer, so the rest pose was not recorded. " + POWER_NEXT, 1)
        if r.status == 409:
            raise self.fail(f"The gate did not record the rest pose now: {r.reason()}", 1)
        raise self.fail(f"The gate did not record the rest pose: {r.reason()}", 1)

    def live_check(self) -> None:
        assert self.gate is not None
        self._prompt(CHECK_PROMPT, "No live check was run.")
        self.mark(NOTE, "Running the live check (the gate reads its own hardware and signs a receipt).")
        try:
            r = self.gate.post("/v1/check", {"live": True}, timeout=CHECK_TIMEOUT_S)
        except GateUnreachable:
            raise self.fail("No answer yet. The gate may still be checking. Run robot-gate go-live again in a "
                            "minute.", 1) from None
        except pl.ConsoleRequestFailed as exc:
            raise self.fail(f"{safe_text(exc, 200)}. No live check was run.", 1) from None
        tok = token_sentence(self.gate, r)
        if tok:
            raise self.fail(tok, 1)
        plain_words = pc.code_sentence(r.code(), self.cell)
        if plain_words:
            raise self.fail(plain_words, 1)
        if r.code() == "CHECK_NOT_NOW":
            raise self.fail(f"No live check was run, because {r.not_now_why()}.", 1, [NOT_NOW_NEXT])
        if r.status == 409:
            raise self.fail(f"The gate did not run the live check now: {r.reason()}", 1,
                            ["   Run robot-gate go-live again when the other check is done."])
        if r.status != 200 or not isinstance(r.doc, dict):
            raise self.fail(f"The live check did not run: {r.reason()}", 1)
        receipt = r.doc
        after = self.ready()
        lc = after.get("live_check") if isinstance(after.get("live_check"), dict) else {}
        if receipt.get("passed") is True and lc.get("valid") is True:
            until = until_text(after.get("ts_ms"), lc.get("valid_until_ms")) or "??:??"
            self.mark(OK, CHECK_PASSED.format(until=until))
            return
        if receipt.get("passed") is True:
            raise self.fail("The live check passed, but the gate does not count it "
                            f"({safe_text(lc.get('status'), 24) or 'unknown'}). Run robot-gate go-live again.", 1)
        name, detail, nxt = self.failure(receipt)
        if after.get("mode") == "armed" or after.get("full_auto") is True:
            # Never tell a person to move an arm by hand while its motors are on.
            nxt = "The motors are on now. On the phone: Drop to L0 and disarm. Then run robot-gate go-live again."
        raise self.fail(f"Live check failed at {name}: {detail}", 1, [f"     {nxt}"])

    def failure(self, receipt: dict[str, Any]) -> tuple[str, str, str]:
        """The first failed stage, its first failure, and the one most useful next step."""
        stages = [s for s in receipt.get("stages") or [] if isinstance(s, dict)]
        failed = [s for s in stages if s.get("status") not in ("PASS",) or s.get("passed") is False]
        first = failed[0] if failed else {}
        name = safe_text(first.get("name"), 40) or "an unknown stage"
        fails = first.get("failures") if isinstance(first.get("failures"), list) else []
        texts = [str(x) for x in fails] or [str(first.get("summary") or "")]
        detail = safe_text(texts[0], 200) or "no reason given"
        cell = shlex.quote(str(self.cell))
        if first.get("name") == "hardware_drift":
            low = " ".join(texts).lower()
            if "drift" in low and not any(w in low for w in ("offline", "missing", "error", "voltage", "unable",
                                                              "no actuators", "no servos")):
                return name, detail, DRIFT_NEXT + " Put it there, then run robot-gate go-live again."
            if "temperature" in low and not any(w in low for w in ("offline", "voltage", "unable")):
                return name, detail, "A servo is too hot. Let it cool, then run robot-gate go-live again."
            return name, detail, POWER_NEXT
        nxt = STAGE_NEXT.get(str(first.get("name")), "See everything: robot-gate why --dir {cell}")
        return name, detail, nxt.format(cell=cell)

    def check_run(self, ready: dict[str, Any]) -> dict[str, Any]:
        assert self.gate is not None
        send, why = check_run_decision(ready)
        if not send:
            if "already recorded" in why or (ready.get("tier") not in (None, "L0_OBSERVE")):
                return ready
            raise self.fail(f"No check run was sent: {why}.", 1,
                            ["   Run robot-gate go-live again after the card on the phone is approved or refused."]
                            if "card" in why else None)
        try:
            state = self.gate.get("/v1/console/state", timeout=STATE_TIMEOUT_S)
        except GateUnreachable as exc:
            raise self.fail(f"{exc}. No check run was sent.", 1) from None
        envelope = (state.doc or {}).get("envelope") if state.status == 200 and isinstance(state.doc, dict) else None
        envelope = envelope if isinstance(envelope, dict) else {}
        pick = pick_check_point(envelope)
        tool = check_point_tool(envelope)
        if pick is None or tool is None:
            raise self.fail("Could not find a point inside the signed limits for the check run. Nothing was sent.", 1,
                            ["   Check the limits in ROBOT.md."])
        # Right before sending: the tier, the card and the HOLD once more. The gate checks the
        # same again under its own lock (expect_tier, expect_no_card), so a promotion or a new
        # card cannot land in between.
        again = self.ready()
        send, why = check_run_decision(again)
        if not send:
            raise self.fail(f"No check run was sent: {why}.", 1)
        xyz, speed = pick
        try:
            r = self.gate.post("/v1/plan/dry-run", check_run_plan(xyz, speed, tool), timeout=DRY_RUN_TIMEOUT_S)
        except GateUnreachable as exc:
            raise self.fail(f"{exc}. The check run may not be recorded.", 1) from None
        except pl.ConsoleRequestFailed as exc:
            raise self.fail(f"{safe_text(exc, 200)}. No check run was sent.", 1) from None
        tok = token_sentence(self.gate, r)
        if tok:
            raise self.fail(tok, 1)
        doc = r.doc or {}
        allowed = r.status == 200 and doc.get("approved") is True and doc.get("decision") == "ALLOW"
        if not allowed:
            plain_words = pc.code_sentence(r.code(), self.cell)
            if plain_words:
                raise self.fail(plain_words, 1, ["   No check run was recorded."])
            raise self.fail(f"The gate did not record the check run: {r.reason()}", 1)
        after = self.ready()
        ev = after.get("evidence") if isinstance(after.get("evidence"), dict) else {}
        card = after.get("card") if isinstance(after.get("card"), dict) else {}
        if card.get("waiting") is not False:
            kind = safe_text(card.get("kind"), 40) or "a card"
            who = safe_text(card.get("proposer_id"), 64) or "someone"
            raise self.fail(f"A card is waiting on the phone after the check run ({kind} from {who}). go-live cannot "
                            "reject a card: that needs an approver's signed answer on the phone.", 1)
        if ev.get("ok") is not True and step_done(after, "evidence") is not True:
            raise self.fail("The gate answered the check run, but it does not count it yet.", 1)
        self.mark(OK, CHECK_RUN_DONE)
        return after


def cmd_go_live(args: Any, out: TextIO | None = None, *, stdin: Any = None, stdout: Any = None,
                env: dict[str, str] | None = None, term: Any = None, exists: Callable[[str], bool] | None = None,
                by_id_dir: Path | None = None) -> int:
    """`robot-gate go-live`: the checklist before a real move (SPEC-PAIRING v2 4.1).

    With a terminal and a person (no agent marker), it acts. Otherwise, or with --check or
    --json, it only reads: GET requests to the gate and the phone link, nothing written, exit 0
    when ready and 1 when not (2 when the gate cannot be read at all)."""
    env = dict(os.environ) if env is None else env
    if term is None:
        term = pc.PairTerminal(stdin if stdin is not None else sys.stdin,
                               stdout if stdout is not None else (out if out is not None else sys.stdout), env)
    as_json = bool(getattr(args, "json", False))
    check_only = bool(getattr(args, "check", False))
    problem = None if (as_json or check_only) else pc.person_problem(stdin=term.inp, stdout=term.out, env=env)
    acting = not (as_json or check_only) and problem is None
    why = None
    if problem == "terminal":
        why = "Read only: there is no terminal, so nothing was changed."
    elif problem and problem.startswith("agent:"):
        why = (f"Read only: this looks like an AI agent session ({problem.split(':', 1)[1]} is set), so nothing was "
               "changed. go-live acts only for a person at the robot.")
    if acting:
        refusal = pc.person_only(GO_LIVE, stdin=term.inp, stdout=term.out, env=env)  # makes this process undumpable
        if refusal:
            term.line(refusal)
            return 2
        globals()["_limit_core_dumps"]()
    lines = _Captured() if as_json else None
    run = _GoLive(args, lines if lines is not None else term, acting=acting, env=env, exists=exists,
                  by_id_dir=by_id_dir)
    run.json_out = term
    try:
        ready = run.setup()
        if not acting:
            return run.read_only(ready, as_json=as_json, why=why)
        return run.act(ready)
    except Stop as exc:
        if lines is not None:
            said = [ln for ln in lines.text.splitlines() if ln.strip()]
            term.write(json.dumps({"ok": False, "ready": False, "read_only": True,
                                   "error": said[-1] if said else "go-live stopped", "lines": said},
                                  indent=2, sort_keys=True) + "\n")
        else:
            run.read_again()
            run.print_bringup()
        return exc.code
    except KeyboardInterrupt:
        term.line("")
        term.line(f"{NOTE} Stopped. Nothing more was changed. Run robot-gate go-live again when ready.")
        run.print_bringup()
        return 1


# --- robot-gate hold --------------------------------------------------------------------------

HOLD_REASON = "operator_software_hold"
HOLD_REASON_AGENT = "robot-gate hold in an AI session"
HOLD_TIMEOUT_S = 3.0
HOLD_FAILED_MARK = glance_mod.HOLD_FAILED_MARK
#: The words of the glance contract, section 4, for a HOLD that nothing confirmed.
HOLD_NOT_CONFIRMED = "HOLD was sent, but the gate did not confirm it. The robot may still move."


def _hold_targets(arg_dir: str | None, port: int) -> tuple[list[tuple[Path | None, int]], Path | None]:
    """``(targets, folder)``: the cells to HOLD, each with the port to fall back on, and the
    folder the words are about. ``--dir`` names one cell and no other cell is stopped for it.
    Without it: this folder's cell when its gate runs, else every cell this computer knows whose
    gate runs, and the gate on ``port``. When nobody said which robot, every one is stopped."""
    here = Path(arg_dir).expanduser().resolve() if arg_dir else Path(".").resolve()
    serving = serving_gate_info(here) if gate_state.is_cell(here) else None
    if arg_dir:
        at = gate_state.port_for(here, port)
        if serving is None and gate_state.read(here, at).answer in (gate_state.STOPPED, gate_state.OTHER_CELL):
            return [], here
        return [(here, at)], here
    if serving is not None:
        return [(here, port)], here
    targets: list[tuple[Path | None, int]] = []
    ports = set()
    for c in gate_state.known_cells(port=port):
        info = serving_gate_info(Path(c["dir"]))
        if info is not None:
            targets.append((Path(c["dir"]), c["port"]))
            ports.add(info.get("port"))
    if port not in ports and pl.gate_listener_state(port, os.getuid()) != "none":
        targets.append((None, port))
    return targets, here if gate_state.is_cell(here) else None


def _send_hold(root: Path | None, port: int, reason: str) -> dict[str, Any]:
    """Send one HOLD the way the tool server's ``robot_estop`` does (the cell's serve lock says
    where its gate listens) and judge the replies. ``confirmed`` only when a gate said, over a
    connection that is this cell's, that the HOLD is latched."""
    from . import mcp_server

    res = mcp_server._hold_serving_gate(reason, root=root, timeout_s=HOLD_TIMEOUT_S, fallback_url=pl.gate_url(port))
    gate = (res.get("gates") or [{}])[0]
    confirmed = gate.get("gate_reports_latched") is True and not gate.get("error")
    if confirmed:
        try:
            port = int(str(gate.get("url")).rsplit(":", 1)[1])
        except (ValueError, IndexError):
            pass
    return {"cell": str(root) if root is not None else None, "port": port, "url": gate.get("url"),
            "confirmed": confirmed, "complete": gate.get("hold_complete") is True if confirmed else None,
            "why": None if confirmed else safe_text(gate.get("say") or res.get("say"), 300)}


def _hold_lines(sent: dict[str, Any]) -> tuple[list[str], dict[str, Any]]:
    """What one HOLD did, first line first, and the glance the words came from."""
    root = Path(sent["cell"]) if sent["cell"] else None
    if sent["confirmed"]:
        try:
            probe = pc.probe_gate(sent["port"])
        except pl.LinkSetupError:
            probe = None
        ws = (probe.trusted_health or {}).get("workspace") if probe is not None else None
        root = root or (Path(ws) if isinstance(ws, str) and ws else None)
        state = gate_state.judge(root or Path("."), sent["port"], probe)
        g = state.glance() if state.answered and state.hold is True else None
        if g is None:
            flag = f" {gate_state.cell_flag(root)}" if root is not None else ""
            g = {**glance_mod.local("hold_latched", "Release it at the robot", "", "Wait for the arm to stop. Check that "
                                    "it is clear. Then release the HOLD at the robot.", command=HOLD_RELEASE + flag,
                                    ready=gate_state.stop_facts(root) if root is not None else None),
                 "status": glance_mod.HOLD}
        if g["code"] == "hold_incomplete" or not sent["complete"]:
            said = g["reason"] if g["code"] == "hold_incomplete" else "HOLD is on, but one of its stop steps failed."
            act = "" if g["code"] == "hold_incomplete" else g["stop_now"]
        else:
            said, act = glance_mod.HOLD_FALLBACK, ""
        lines = glance_mod.terminal_lines({**g, "reason": said}, name=root.name if root is not None else None)
        return [lines[0], *([f"  {act}"] if act else []), *lines[1:]], {**g, "reason": said}
    known = gate_state.stop_facts(root) if root is not None else {}
    who = f"{root.name}: " if root is not None else ""
    return [f"{HOLD_FAILED_MARK}  {who}{HOLD_NOT_CONFIRMED}",
            f"  {glance_mod.STOP_NOW[glance_mod.stop_kind(known)]}",
            "  Then run robot-gate hold again" + (f" {gate_state.cell_flag(root)}" if root is not None else "") + ".",
            f"  Why: {sent['why'] or 'the gate gave no answer'}.".replace("..", "."),
            f"  {glance_mod.stop_line(known)}"], glance_mod.local("hold_failed", "HOLD FAILED", HOLD_NOT_CONFIRMED, "",
                                                                  ready=known)


def cmd_hold(args: Any, out: TextIO | None = None, *, env: dict[str, str] | None = None) -> int:
    """`robot-gate hold` (and `robot-gate hold now`): send a software HOLD at once.

    It asks nothing and works for a person, a script and an AI session: anything may stop the
    robot, only a person at the robot releases it. It says "HOLD is on" only when the gate's own
    reply says so. Exit code 0 only when every gate it was sent to confirmed the HOLD and every
    stop step worked."""
    out = out or sys.stdout
    env = dict(os.environ) if env is None else env
    as_json = bool(getattr(args, "json", False))
    try:
        port = pl.check_port(int(getattr(args, "gate_port", None) or pc.DEFAULT_GATE_PORT), what="--gate-port")
    except (ValueError, pl.LinkSetupError) as exc:
        out.write(f"{BAD} {exc}\n")
        return 2
    reason = safe_text(getattr(args, "reason", None), 160).strip()
    reason = reason or (HOLD_REASON_AGENT if pc.agent_marker(env) else HOLD_REASON)
    targets, folder = _hold_targets(getattr(args, "dir", None), port)
    if not targets:
        known = gate_state.stop_facts(folder) if folder is not None else {}
        who = f"{folder.name}: " if folder is not None else ""
        said = ("HOLD reached nothing: this cell's gate is not running." if folder is not None else
                "HOLD reached nothing: no gate is running here.")
        lines = [f"{HOLD_FAILED_MARK}  {who}{said}",
                 f"  If the robot can move: {glance_mod.STOP_NOW[glance_mod.stop_kind(known)]}"]
        saved = gate_state.saved_hold(folder) if folder is not None and gate_state.is_cell(folder) else None
        if saved is not None:
            lines.append("  A HOLD from before is saved in the cell folder. It is on when the gate starts.")
        lines.append(f"  {glance_mod.stop_line(known)}")
        if as_json:
            out.write(json.dumps({"ok": False, "hold_latched": False, "sent": [], "say": said, "lines": lines}, indent=2) + "\n")
        else:
            out.write("\n".join(lines) + "\n")
        out.flush()
        return 1
    with futures.ThreadPoolExecutor(max_workers=len(targets)) as pool:
        sent = list(pool.map(lambda t: _send_hold(t[0], t[1], reason), targets))
    blocks: list[str] = []
    for i, one in enumerate(sent):
        lines, g = _hold_lines(one)
        one["say"] = lines[0]
        blocks += ([""] if i else []) + lines
    ok = all(s["confirmed"] and s["complete"] for s in sent)
    if as_json:
        out.write(json.dumps({"ok": ok, "hold_latched": all(s["confirmed"] for s in sent), "reason": reason, "sent": sent,
                              "lines": blocks}, indent=2) + "\n")
    else:
        out.write("\n".join(blocks) + "\n")
    out.flush()
    return 0 if ok else 1


# --- robot-gate hold release ------------------------------------------------------------------

HOLD_RELEASE = "robot-gate hold release"
REACH_QUESTION = ("Is the red E-stop within your reach, and is the arm clear of people and things? "
                  "Type yes to release the HOLD: ")


def reach_question(sm: sm_mod.StopMeans) -> str:
    """REACH_QUESTION for the stop means ROBOT.md declares (word for word for a hardwired E-stop)."""
    if sm.hardwired or not sm.usable:
        return REACH_QUESTION
    return f"{sm_mod.release_question(sm)} Type yes to release the HOLD: "


def release_body(sm: sm_mod.StopMeans, operator: str) -> dict[str, Any]:
    """The POST /v1/release body: what the person confirmed. ``physical_estop_verified: true``
    only for a hardwired E-stop; for any other kind, the kind they confirmed."""
    body: dict[str, Any] = {"tier": "commission", "operator": operator}
    if sm.hardwired or not sm.usable:
        body["physical_estop_verified"] = True
    else:
        body["stop_means_confirmed"] = sm.kind
    return body
OPERATOR_QUESTION = "Your name, for the audit log [{default}]: "
RELEASED_LINE = ("The HOLD is released. The motors stay locked: the gate sends no moves until someone turns them on "
                 "from the phone.")


def _operator_default(env: dict[str, str]) -> str:
    for key in ("LOGNAME", "USER"):
        v = safe_text(env.get(key), 64)
        if v:
            return v
    return "operator"


def _release_no_answer(term: Any, folder: Path, port: int, *, slow: bool, named: bool) -> int:
    """The gate gave no answer, so whether a HOLD is on is not known from it. The cell folder
    keeps the HOLD, and a gate that starts again starts with it."""
    if not named and not gate_state.is_cell(folder):
        cells = gate_state.known_cells(port=port)
        folder = Path(cells[0]["dir"]) if len(cells) == 1 else folder
    cell = gate_state.is_cell(folder)
    saved = gate_state.saved_hold(folder) if cell else None
    again = HOLD_RELEASE + (f" {gate_state.cell_flag(folder)}" if cell else "")
    if slow:
        term.line(f"{BAD} The gate runs, but it did not answer in time. "
                  f"{'The HOLD is still on' if saved is not None else 'A HOLD may be on'}. Nothing was done.")
        term.line(f"Next: wait 10 seconds, then run {again}")
        return 2
    term.line(f"{BAD} The gate is not running, so it did not answer. Nothing was done.")
    if saved is not None:
        when = bringup.local_time_words(saved.get("at"))
        term.line(f"{NOTE} A HOLD is saved in the cell folder{f' (since {when})' if when else ''}. "
                  "It is on when the gate starts.")
    elif cell:
        term.line(f"{NOTE} No HOLD is saved in the cell folder {folder}.")
    if cell:
        start = gate_state.start_command(folder, port=port)
        term.line(f"Next: start the gate ({start})" + (f", then run {again}" if saved is not None else ""))
    else:
        term.line("Next: run this again in the cell's folder, or name the folder with --dir")
    return 2


def cmd_hold_release(args: Any, out: TextIO | None = None, *, stdin: Any = None, stdout: Any = None,
                     env: dict[str, str] | None = None, term: Any = None) -> int:
    """`robot-gate hold release`: release a latched software HOLD, for a person at the robot.

    It refuses without a terminal and inside an AI agent session (the check of go-live and
    ``phone pair``). It reads ``GET /v1/ready`` first and does nothing when no HOLD is on. It
    asks the person to confirm the stop means ROBOT.md declares (the red E-stop within reach;
    or the power switch, the plug or battery, or, with no stop device, that they are at the
    robot), finds the gate's clear token the way ``phone pair`` does (every file the gate may
    have written, newest first, proved with ``GET /v1/console/tls``), and sends the existing
    ``POST /v1/release`` with ``tier: commission``, the person's name and what they confirmed
    (``physical_estop_verified: true`` for a hardwired E-stop only, else
    ``stop_means_confirmed: <kind>``): the same request the console page's release button
    sends, checked by the gate the same way. The
    token is never printed, logged, saved, put in argv or in the environment."""
    env = dict(os.environ) if env is None else env
    if term is None:
        term = pc.PairTerminal(stdin if stdin is not None else sys.stdin,
                               stdout if stdout is not None else (out if out is not None else sys.stdout), env)
    refusal = pc.person_only(HOLD_RELEASE, stdin=term.inp, stdout=term.out, env=env)
    if refusal:
        term.line(refusal)
        return 2
    globals()["_limit_core_dumps"]()
    token = pc.ClearToken("", "none")
    run = _GoLive(args, term, acting=False, env=env)
    try:
        port = getattr(args, "gate_port", None)
        arg_dir = getattr(args, "dir", None)
        folder = Path(arg_dir).expanduser().resolve() if arg_dir else Path(".").resolve()
        try:
            port = gate_state.port_for(folder, pc.DEFAULT_GATE_PORT if port is None else port)
            gate = Gate(port, env)
            probe = pc.probe_gate(gate.port)
        except pl.LinkSetupError as exc:
            term.line(f"{BAD} {exc}")
            return 2
        run.gate = gate
        if probe.listener == "other":
            term.line(f"{BAD} 127.0.0.1:{gate.port} is held by another user, not this one. Nothing was done.")
            term.line(pc.separate_user_line())
            return 2
        if probe.health is None:
            return _release_no_answer(term, folder, gate.port, slow=probe.listener != "none", named=bool(arg_dir))
        cell = pc.resolve_cell_dir(arg_dir, probe.trusted_health)
        run.cell = cell
        ws = (probe.trusted_health or {}).get("workspace")
        if isinstance(ws, str) and ws and not pc._same_dir(ws, cell):
            term.line(f"{BAD} The gate on {gate.url} serves {safe_text(ws, 200)}, not {cell}. Run this again with "
                      f"--dir {shlex.quote(ws)}.")
            return 2
        run.link = {}  # the phone link is not this command's business: no phone link row
        try:
            ready = gate.ready()
        except GateUnreachable as exc:
            term.line(f"{BAD} {exc}. Nothing was done.")
            return 1
        if ready is None:
            term.line(f"{BAD} The gate did not answer GET /v1/ready. Nothing was done.")
            return 1
        run.last_ready = ready
        if ready.get("hold_latched") is not True:
            term.line(f"{OK} No HOLD is on. Nothing was changed.")
            run.print_bringup()
            return 0
        plain = ready.get("plain") if isinstance(ready.get("plain"), dict) else {}
        said = safe_text(plain.get("hold"), 400).split(" To release it", 1)[0]
        term.line(f"{NOTE} {said or 'HOLD is on.'}")
        g = gate_state.of_reply(ready, probe.trusted_health, cell=cell)
        if g["code"] == "hold_incomplete":
            term.line(f"{BAD} {g['reason']}")
            term.line(f"   {g['action']['text']}")
        sm = bringup.stop_means_of(ready)
        if not sm.usable:
            term.line(f"{BAD} The stop means in ROBOT.md cannot be used ({safe_text(sm.problem, 200)}). "
                      f"Set it first: {STOP_MEANS_SET}. The HOLD stays on.")
            return 2
        term.line(f"{NOTE} Releasing the HOLD does not turn the motors on. {sm_mod.hold_note(sm)}")
        operator = safe_text(getattr(args, "by", None), 64)
        if not operator:
            default = _operator_default(env)
            operator = safe_text(term.ask(OPERATOR_QUESTION.format(default=default)), 64) or default
        answer = term.ask(reach_question(sm)).strip().lower()
        if answer not in ("y", "yes"):
            term.line(f"{NOTE} The HOLD stays on. Nothing was changed.")
            run.print_bringup()
            return 1
        value, status, why = pc.find_clear_token(lambda tok: pc.prove_clear_token(gate.port, tok))
        if not value:
            if status is not None:
                term.line(f"{BAD} The gate did not answer the token check (HTTP {status}). The HOLD stays on.")
                return 1
            term.line(f"{BAD} Could not use the gate's clear token file: {safe_text(why, 400)}. The HOLD stays on.")
            for ln in pc.token_restart_lines(gate.port)[:2]:
                term.line(ln)
            term.line("   Or release it on the gate's console page, with the clear token.")
            return 2
        token.replace(value, "file")
        value = ""
        body = json.dumps(release_body(sm, operator), separators=(",", ":")).encode("utf-8")
        try:
            pl.check_gate_listener(gate.port, None)
            code, doc = pl.post_with_clear_token("/v1/release", body, token.get(), gate.port, timeout=10.0)
        except (pl.ConsoleRequestFailed, pl.LinkSetupError) as exc:
            term.line(f"{BAD} {safe_text(exc, 240)}. The HOLD may still be on: run robot-gate go-live --check.")
            return 1
        finally:
            token.clear()
        if code != 200 or (isinstance(doc, dict) and doc.get("hold_latched") is True):
            detail = safe_text((doc or {}).get("detail") or (doc or {}).get("message"), 240) if isinstance(doc, dict) else ""
            term.line(f"{BAD} The gate did not release the HOLD (HTTP {code}){': ' + detail if detail else ''}.")
            return 1
        term.line(f"{OK} {RELEASED_LINE}")
        try:
            again = gate.ready()
        except GateUnreachable:
            again = None
        if again is not None:
            run.last_ready = again
        run.print_bringup()
        return 0
    except KeyboardInterrupt:
        term.line("")
        term.line(f"{NOTE} Stopped. The HOLD stays on. Nothing was changed.")
        return 1
    except (pl.ConsoleRequestFailed, pl.LinkSetupError) as exc:
        term.line(f"{BAD} {safe_text(exc, 240)}. The HOLD stays on.")
        return 1
    finally:
        token.clear()
