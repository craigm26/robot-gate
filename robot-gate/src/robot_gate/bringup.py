"""One bring-up checklist and plain status sentences, shared by every screen.

``GET /v1/ready`` adds ``checklist`` (the ordered steps), ``now`` (the id of the one step to do
now) and ``plain`` (one plain sentence per state) next to its existing fields; ``GET /v1/status``
adds ``plain``. ``robot-gate go-live`` prints the same list and the Cell Console shows it in its
"Next step" card, so the terminal, the console page and the phone say the same thing.

Each step carries:

* ``id``: a stable id (the ``steps`` ids of ``/v1/ready``, plus the ones below);
* ``status``: ``done``, ``now``, ``later`` or ``blocked``. Exactly one step is ``now``;
* ``place``: where it happens, one of ``robot`` (at the arm), ``terminal`` (on the Pi),
  ``phone`` or ``console`` (the gate's console page);
* ``instruction``: one plain line that starts with the place ("At the arm: ...");
* ``action``: the same line without the place;
* ``command``: for a step done with a command, the exact command; else null.

Extra ids: ``hold_release`` (a latched HOLD, first), ``manifest_invalid``, ``watchdog``,
``approvals``, ``change_hold``, ``motors_on`` and ``l3_not_offered`` (things that block every
step, shown first only while they apply), ``estop_wire`` (the physical E-stop, before the
statement) and ``ready`` (the last step, ``now`` once everything else is done).

The gate cannot see wiring, so ``estop_wire`` counts as done when the E-stop statement is
signed: signing it is the person's word that the E-stop was wired and tested.

The words follow the stop means ROBOT.md declares (``safety.stop_means``, see
``robot_gate.stop_means``; ``GET /v1/ready`` carries it as ``stop_means``). A hardwired
E-stop (and a cell that declares none) keeps the steps above, word for word. For
``power_switch`` and ``battery_or_unplug`` the ``estop_wire`` step becomes the power test at
the arm and the statement says that stop means was tested. For ``none`` there is no wiring or
test step; the statement step stays, and the person confirms the recorded decision. The step
ids stay the same for every kind, so the phone and the console keep working.

This module reads dictionaries only. It sends nothing, writes nothing and changes no rule:
what the gate allows or refuses is decided elsewhere, exactly as before. Software only
(0 PL/SIL). A software HOLD is not an emergency stop and never counts as a stop means.
"""

from __future__ import annotations

import calendar
import re
import shlex
import time
from pathlib import Path
from typing import Any

from . import stop_means as _sm

PLACES = ("robot", "terminal", "phone", "console")
PLACE_WORDS = {
    "robot": "At the arm",
    "terminal": "On the Pi",
    "phone": "On the phone",
    "console": "On the console page",
}
#: How the closing line of go-live hands over to each place.
HANDOVER_WORDS = {
    "robot": "Now go to the arm",
    "terminal": "Now, on the Pi",
    "phone": "Now pick up the phone",
    "console": "Now open the gate's console page",
}
STATUSES = ("done", "now", "later", "blocked")

#: The phone's screen, as robot-gate already names it ("in HearAura: Robot, Go live").
PHONE_SCREEN = "HearAura, Robot tab, Go live"

HOLD_RELEASE = "robot-gate hold release"
GO_LIVE = "robot-gate go-live"
PHONE_PAIR = "robot-gate phone pair"
ESTOP_ADD = "robot-gate estop add"
STOP_MEANS_SET = "robot-gate stop-means set"

ESTOP_WIRE_ACTION = "wire the red E-stop so it cuts servo power, then test it."
#: The same step on a cell whose stop was tested and signed for before (``stop_tested_before`` in
#: GET /v1/ready): a HOLD ends the statement, it does not undo the wiring.
ESTOP_TEST_ACTION = "test the red E-stop again. Press it, check that it cuts servo power, then release it."
ESTOP_STATEMENT_ACTION = (f"{PHONE_SCREEN}, then test the red E-stop and sign the E-stop statement. Sign it only "
                          "for an E-stop that is wired and tested.")


def _d(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def stop_means_of(doc: dict[str, Any]) -> _sm.StopMeans:
    """The stop means a ``/v1/ready`` or ``/v1/status`` document carries (``stop_means``);
    the hardwired E-stop when it carries none (an older gate, or a cell that declares none)."""
    raw = _d(doc.get("stop_means"))
    kind = raw.get("kind")
    if not raw or kind not in _sm.KINDS:
        if raw and raw.get("usable") is False:
            return _sm.StopMeans(kind="unknown", present=True, problem=str(raw.get("problem") or "not usable"))
        return _sm.StopMeans()

    def text(key: str) -> str | None:
        v = raw.get(key)
        return v if isinstance(v, str) and v.strip() else None

    problem = None if raw.get("usable", True) is not False else str(raw.get("problem") or "not usable")
    return _sm.StopMeans(kind=kind, reason=text("reason"), decided_by=text("decided_by"),
                         decided_at=text("decided_at"), present=bool(raw.get("declared_in_robot_md")),
                         problem=problem)


def _cmd(base: str, cell: str | Path | None) -> str:
    return f"{base} --dir {shlex.quote(str(cell))}" if cell is not None else base


def _step(sid: str, place: str, action: str, command: str | None = None) -> dict[str, Any]:
    assert place in PLACES
    return {
        "id": sid,
        "status": "later",
        "place": place,
        "instruction": f"{PLACE_WORDS[place]}: {action}",
        "action": action,
        "command": command,
    }


def _done_map(ready: dict[str, Any]) -> dict[str, bool]:
    out: dict[str, bool] = {}
    steps = ready.get("steps")
    for st in steps if isinstance(steps, list) else []:
        if isinstance(st, dict) and isinstance(st.get("id"), str):
            out[st["id"]] = st.get("done") is True
    return out


def _motors_on_problem(ready: dict[str, Any], done: dict[str, bool]) -> bool:
    if ready.get("mode") != "armed" and ready.get("full_auto") is not True:
        return False
    lc = _d(ready.get("live_check"))
    return lc.get("valid") is not True or done.get("live_check") is False or done.get("baseline") is False


def blockers(ready: dict[str, Any], *, cell: str | Path | None = None) -> list[dict[str, Any]]:
    """The steps that come before everything else while they apply, in the order go-live
    checks them. Each one stops the regular steps until it is done."""
    out: list[dict[str, Any]] = []
    done = _done_map(ready)
    gate = _d(ready.get("gate"))
    if ready.get("hold_latched") is True or ready.get("next") == "hold_latched":
        out.append(_step("hold_release", "terminal",
                         f"release the HOLD {_sm.reach_words(stop_means_of(ready))}. Run: "
                         f"{_cmd(HOLD_RELEASE, cell)}", _cmd(HOLD_RELEASE, cell)))
    if "gate" in ready and (gate.get("approvals_available") is not True
                            or gate.get("approvals_problem") in ("missing", "failed")):
        problem = gate.get("approvals_problem")
        if gate.get("approvals_available") is not True:
            out.append(_step("approvals", "terminal",
                             "install the approvals, then restart the gate. Run: "
                             'uv tool install --reinstall "robot-gate[robot]"',
                             'uv tool install --reinstall "robot-gate[robot]"'))
        elif problem == "missing":
            out.append(_step("approvals", "terminal",
                             "make the cell's signing key readable by the gate (the file gate.yaml names in "
                             "private_key_path), then restart the gate."))
        else:
            cmd = _cmd("robot-gate verify-audit", cell)
            out.append(_step("approvals", "terminal",
                             f"check the audit log, then restart the gate. Run: {cmd}", cmd))
    if ready.get("next") == "manifest_invalid" or ready.get("blocked_by") == "manifest_signature":
        cmd = _cmd("robot-gate sign", cell)
        out.append(_step("manifest_invalid", "terminal",
                         f"ROBOT.md changed after it was signed. Check the change, then sign it. Run: {cmd}", cmd))
    if ready.get("next") == "watchdog" or ready.get("blocked_by") == "watchdog":
        out.append(_step("watchdog", "terminal",
                         f"start the watchdog the gate is set to use, then run {GO_LIVE}."))
    ch = _d(ready.get("change_hold"))
    if ch.get("enabled") is True and ch.get("held") is True:
        cmd = _cmd("robot-gate change status", cell)
        out.append(_step("change_hold", "terminal",
                         "the cell changed and the change is not recorded yet. Record it with robot-gate "
                         f"change (and robot-gate change confirm N --by NAME if it asks). Start with: {cmd}", cmd))
    if _motors_on_problem(ready, done):
        out.append(_step("motors_on", "phone",
                         f"{PHONE_SCREEN}, then {LOCK_THE_MOTORS} {motors_on_reason(ready)}"))
    if ready.get("blocked_by") == "l3_not_offered" or ready.get("next") == "l3_not_offered":
        if ready.get("next") in ("l3_not_offered", "estop_statement", "arm"):
            out.append(_step("l3_not_offered", "phone",
                             f"{PHONE_SCREEN}, then Drop to L0 and disarm. The motors cannot be turned on at L3."))
    return out


def regular_steps(ready: dict[str, Any], *, cell: str | Path | None = None) -> list[dict[str, Any]]:
    """The bring-up steps in their fixed order, with ``done`` filled in from ``ready``."""
    done = _done_map(ready)
    tier = ready.get("tier") if isinstance(ready.get("tier"), str) else ""
    at = "L1" if tier in ("", "L0_OBSERVE") else tier.split("_", 1)[0]
    go = _cmd(GO_LIVE, cell)
    # With the motors on, never words that send a person's hands to the arm (FIXLIST-gate-3 B1).
    motors_on = ready.get("mode") == "armed" or ready.get("full_auto") is True
    if motors_on:
        base_step = _step("baseline", "terminal", f"after the motors are locked, record the rest pose again. Run: {go}",
                          go)
        check_step = _step("live_check", "terminal", f"after the motors are locked, run the live check again. Run: {go}",
                           go)
    else:
        base_step = _step("baseline", "robot",
                          f"put the arm in its rest pose with servo power on, then on the Pi run: {go}", go)
        check_step = _step("live_check", "terminal",
                           f"run the live check with the arm at rest and servo power on. Run: {go}", go)
    sm = stop_means_of(ready)
    if sm.hardwired:
        declare_step = _step("estop_declare", "terminal", "declare the red E-stop (its name and where it is). Run: "
                             f"{_cmd(ESTOP_ADD, cell)}", _cmd(ESTOP_ADD, cell))
        wire_step: dict[str, Any] | None = _step(
            "estop_wire", "robot", ESTOP_TEST_ACTION if ready.get("stop_tested_before") is True else ESTOP_WIRE_ACTION)
        statement_step = _step("estop_statement", "phone", ESTOP_STATEMENT_ACTION)
    elif not sm.usable:
        declare_step = _step("estop_declare", "terminal",
                             f"the stop means in ROBOT.md cannot be used ({sm.problem}). Set it again. Run: "
                             f"{_cmd(STOP_MEANS_SET, cell)}", _cmd(STOP_MEANS_SET, cell))
        wire_step = None
        statement_step = _step("estop_statement", "phone", f"{PHONE_SCREEN}, then sign the stop statement.")
    else:
        declare_step = _step("estop_declare", "terminal", f"declare the stop means. Run: {_cmd(STOP_MEANS_SET, cell)}",
                             _cmd(STOP_MEANS_SET, cell))
        # ``none``: no wiring or test step. The statement step stays: the person confirms the
        # recorded decision on the phone.
        wire_step = None if sm.kind == _sm.NONE else _step("estop_wire", "robot", _sm.TEST_ACTION)
        statement_step = _step("estop_statement", "phone", _sm.statement_action(sm, PHONE_SCREEN))
    rows = [
        (_step("pair", "terminal", f"pair a phone. Run: {PHONE_PAIR}, then scan the code with the phone.",
               PHONE_PAIR), done.get("pair")),
        (_step("enroll", "terminal", f"type the match code the phone shows. Run: {PHONE_PAIR}", PHONE_PAIR),
         done.get("enroll")),
        (declare_step, done.get("estop_declare")),
        (base_step, done.get("baseline")),
        (check_step, done.get("live_check")),
    ]
    if wire_step is not None:
        # The gate cannot see wiring: signing the statement is the person's word that it was done.
        rows.append((wire_step, done.get("estop_statement")))
    rows += [
        (statement_step, done.get("estop_statement")),
        (_step("evidence", "terminal", f"record one check run (nothing moves). Run: {go}", go),
         done.get("evidence")),
        (_step("arm", "phone", f"{PHONE_SCREEN}, then turn on the motors ({at}). It is a card: hold it, then "
                               "Face ID.", None), done.get("arm")),
    ]
    out = []
    for st, d in rows:
        if d is None and st["id"] not in done and st["id"] != "estop_wire":
            continue  # a step this gate does not list
        st["status"] = "done" if d else "later"
        out.append(st)
    return out


def checklist(ready: dict[str, Any], *, cell: str | Path | None = None,
              extra_blockers: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """The whole list, with exactly one step ``now``.

    ``extra_blockers`` are steps only go-live can see (the phone link, the serial port, the
    cell's secret folders); they go after the gate's own blockers."""
    first = blockers(ready, cell=cell) + list(extra_blockers or [])
    steps = regular_steps(ready, cell=cell)
    final = _step("ready", "phone", f"ready for a real move. {PHONE_SCREEN}: each move is a card, hold it, "
                                    "then Face ID.")
    if first:
        first[0]["status"] = "now"
        for b in first[1:]:
            b["status"] = "blocked"
        for st in steps:
            if st["status"] != "done":
                st["status"] = "blocked"
        final["status"] = "blocked"
        return first + steps + [final]
    pending = [st for st in steps if st["status"] != "done"]
    if pending:
        pending[0]["status"] = "now"
        final["status"] = "later"
    else:
        final["status"] = "now"
    return steps + [final]


def now_step(steps: list[dict[str, Any]]) -> dict[str, Any] | None:
    return next((st for st in steps if st.get("status") == "now"), None)


def handover_line(step: dict[str, Any] | None) -> str:
    """The one closing line: what to do next and where."""
    if step is None:
        return "Next: run robot-gate go-live on the Pi to see the list."
    place = step.get("place") if step.get("place") in PLACES else "terminal"
    action = str(step.get("action") or "").strip()
    return f"{HANDOVER_WORDS[place]}: {action}"


def terminal_lines(steps: list[dict[str, Any]]) -> list[str]:
    """The list as go-live prints it: the ``now`` step marked, the place first."""
    marks = {"done": "  done   ", "now": "→ NOW    ", "later": "  later  ", "blocked": "  blocked"}
    lines = ["Bring-up steps (the same list the phone and the console page show):"]
    for i, st in enumerate(steps, 1):
        lines.append(f"{marks.get(st.get('status'), '         ')} {i}. {st.get('instruction')}")
    return lines


# --- Plain sentences --------------------------------------------------------------------------

LATCH_PLAIN = {
    "ok": "The live check is good.",
    "missing": "No live check has been run yet. Put the arm at rest with servo power on and run it: "
               "robot-gate go-live.",
    "expired": "The live check is out of date. Put the arm at rest with servo power on and run it again.",
    "workspace_changed": "A file of the cell changed after the live check, so it no longer counts. Run it again.",
    "failed": "The last live check did not pass. Run robot-gate go-live on the Pi to see why.",
    "not_measured": "The last check did not read the servos, so the arm was not checked. Put the arm at rest with "
                    "servo power on and run the live check.",
}
STAGE2_PLAIN = {
    "PASS": "At the last check every servo answered and the arm was at its rest pose.",
    "NOT_MEASURED": "The last check did not read the servos, so the arm was not checked.",
    "FAIL": "At the last check the arm was not at its rest pose, or a servo did not answer.",
}


#: The live check no longer counts while the motors are on. Nobody is sent to handle the arm then:
#: the motors are locked first (``MOTORS_ON_REASON`` and ``LOCK_THE_MOTORS``, also in robot_gate.glance).
MOTORS_ON_REASON = {
    "missing": "The motors are on, but no live check has been run.",
    "expired": "The motors are on, but the live check is out of date.",
    "workspace_changed": "The motors are on, but a file of the cell changed after the live check.",
    "failed": "The motors are on, but the last live check did not pass.",
    "not_measured": "The motors are on, but the last live check did not read the servos.",
}
LOCK_THE_MOTORS = "Drop to L0 and disarm, or press HOLD."


def motors_on_reason(ready: dict[str, Any]) -> str:
    """Which of the two is wrong while the motors are on: the live check, or the rest pose. A
    check that is good is never called old."""
    lc = _d(ready.get("live_check"))
    if lc.get("valid") is True:
        return "The motors are on, but no rest pose is recorded."
    return MOTORS_ON_REASON.get(str(lc.get("status")), "The motors are on, but the live check does not count now.")


def latch_plain(word: Any, *, motors_on: bool = False) -> str:
    if motors_on and str(word) in MOTORS_ON_REASON:
        return f"{MOTORS_ON_REASON[str(word)]} {LOCK_THE_MOTORS}"
    return LATCH_PLAIN.get(str(word), "The gate could not say whether the live check counts. Run robot-gate "
                                      "go-live on the Pi.")


def stage2_plain(status: Any) -> str | None:
    if status is None:
        return None
    return STAGE2_PLAIN.get(str(status).upper(), "The last check did not say how the servos were.")


def watchdog_plain(wd: Any) -> str | None:
    wd = _d(wd)
    if not wd:
        return None
    state = str(wd.get("state") or "")
    if wd.get("configured") is not True:
        if wd.get("software_hold_latched") is True or state == "TRIPPED":
            return "No separate watchdog is set up. TRIPPED here only means the gate's own HOLD is on."
        return "No separate watchdog is set up. The gate checks every move on its own."
    if state == "UNREACHABLE" or wd.get("reachable") is False:
        return "The watchdog the gate is set to use does not answer, so the motors cannot be turned on."
    if state == "TRIPPED":
        return "The watchdog has stopped the arm. It is let go again when the HOLD is released."
    if state == "ARMED":
        return "The watchdog answers and is ready."
    return f"The watchdog says {state.lower() or 'nothing'}."


def local_time_words(at_utc: Any) -> str | None:
    """``2026-12-13T03:01:00Z`` as this computer's local time: "Dec 12 at 7:01 pm"."""
    if not isinstance(at_utc, str):
        return None
    try:
        epoch = calendar.timegm(time.strptime(at_utc.strip(), "%Y-%m-%dT%H:%M:%SZ"))
        t = time.localtime(epoch)
    except (ValueError, OverflowError, OSError):
        return None
    hour = t.tm_hour % 12 or 12
    ampm = "am" if t.tm_hour < 12 else "pm"
    return f"{time.strftime('%b', t)} {t.tm_mday} at {hour}:{t.tm_min:02d} {ampm}"


PHONE_HOLD = re.compile(r"^(?P<what>[a-z0-9_-]*):via-phone-link:(?P<who>.+)$")


def hold_reason_plain(reason: Any, at_utc: Any = None, *, labels: dict[str, str] | None = None) -> str | None:
    """Who caused a HOLD, in one sentence. ``labels`` maps a device id to its name."""
    if not isinstance(reason, str) or not reason.strip():
        return None
    reason = reason.strip()
    when = local_time_words(at_utc)
    on = f" on {when}" if when else ""
    m = PHONE_HOLD.match(reason)
    if m:
        pressed = "pressed the software E-stop" if "estop" in m.group("what") else "pressed HOLD"
        who = m.group("who")
        if who.startswith("unpaired@"):
            ip = re.sub(r"[^0-9A-Fa-f.:]", "", who[len("unpaired@"):])[:45]
            # Not "a phone that is not paired": a paired phone sends each HOLD without its
            # pairing too, so that HOLD works while the phone is locked.
            return f"A phone that did not give its name ({ip or 'address unknown'}) {pressed}{on}."
        dev = re.sub(r"[^A-Za-z0-9_.-]", "", who)[:64]
        name = (labels or {}).get(dev)
        named = f"{name} ({dev})" if name else dev
        return f"The paired phone {named} {pressed}{on}."
    known = {
        "console_operator_hold": "Someone pressed HOLD on the gate's console page",
        "operator_software_hold": "HOLD was pressed (a HOLD request to the gate)",
        "operator_estop": "The software E-stop was pressed (a request to the gate)",
    }
    if reason in known:
        return f"{known[reason]}{on}."
    shown = "".join(ch for ch in reason if ch.isprintable())[:80]
    return f"A HOLD was latched{on}. The reason given: {shown}."


def hold_plain(latched: bool, last_hold: Any, *, labels: dict[str, str] | None = None,
               cell: str | Path | None = None, stop_means: _sm.StopMeans | None = None) -> str:
    """The HOLD in plain words: who caused it and how to release it."""
    if not latched:
        return "No HOLD is on."
    last = _d(last_hold)
    who = hold_reason_plain(last.get("named_reason") or last.get("reason"), last.get("at"), labels=labels)
    sm = stop_means or _sm.StopMeans()
    stand = "stand at the robot" + ("" if sm.kind == _sm.NONE else f" {_sm.reach_words(sm)}")
    release = f"To release it, {stand} and run {_cmd(HOLD_RELEASE, cell)} on the Pi."
    return f"HOLD is on. {who + ' ' if who else ''}{release}"


def ready_plain(ready: dict[str, Any], *, last_hold: Any = None, labels: dict[str, str] | None = None) -> dict[str, Any]:
    """``plain`` for GET /v1/ready: one sentence per state."""
    lc = _d(ready.get("live_check"))
    out: dict[str, Any] = {
        "hold": hold_plain(ready.get("hold_latched") is True, last_hold, labels=labels,
                           stop_means=stop_means_of(ready)),
        "live_check": "A live check is running now." if lc.get("running") is True else latch_plain(
            lc.get("status"), motors_on=ready.get("mode") == "armed" or ready.get("full_auto") is True),
    }
    steps = checklist(ready)
    st = now_step(steps)
    out["now"] = st["instruction"] if st else None
    out["stop_means"] = _sm.record_sentence(stop_means_of(ready), _d(ready.get("estop")).get("device_ids"))
    return out


def status_plain(status: dict[str, Any], *, labels: dict[str, str] | None = None) -> dict[str, Any]:
    """``plain`` for GET /v1/status: one sentence for each jargon field."""
    sm = stop_means_of(status)
    latched = status.get("estop_latched") is True
    if status.get("latch_valid") is True:
        latch = LATCH_PLAIN["ok"]
    else:
        msg = str(status.get("latch_status") or "")
        word = ("missing" if "no gate_receipt" in msg else
                "not_measured" if "NOT_MEASURED" in msg else
                "expired" if "expired" in msg else
                "workspace_changed" if "changed" in msg or "provenance" in msg.lower() else "failed")
        latch = latch_plain(word, motors_on=status.get("mode") == "armed")
    last = status.get("last_hold")
    return {
        "latch": latch,
        "stage2": stage2_plain(status.get("stage2_status")),
        "watchdog": watchdog_plain(status.get("watchdog")),
        "hold": hold_plain(latched, last, labels=labels, stop_means=stop_means_of(status)),
        "last_hold": hold_reason_plain(_d(last).get("named_reason") or _d(last).get("reason"), _d(last).get("at"),
                                       labels=labels) if last else None,
        "mode": {"armed": "The motors are on.", "sim": "The motors are locked (the gate sends no moves)."}.get(
            str(status.get("mode")), None),
        "stop_means": _sm.record_sentence(sm),
    }
