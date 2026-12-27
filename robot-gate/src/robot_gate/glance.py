"""One glance for every screen: one status, one plain reason, one next step.

``GET /v1/ready`` carries it as ``glance`` (schema ``robot-gate.glance/0.1``). The Cell Console,
``robot-gate status``, the Workbench, HearAura on the phone, the Watch and the glasses, and the
Even G2 app show these words, so no two screens disagree.

The rule a Captain can say out loud:

* **Green**: nothing needs you.
* **Amber**: something needs you. Read the line and do it.
* **Hold**: no moves until a person at the cell clears it.

Green never means "safe". Every check here is software only (0 PL/SIL) and never replaces the
stop means ROBOT.md declares.

Three words are chosen with care, because a person may act on them:

* The motors are ``on`` or ``locked``, never "off". Locked means the gate sends no moves. It does
  not cut servo power: after a move the servos keep holding the arm, through a disarm, a Drop to
  L0 and a HOLD. Only the stop means (the red E-stop, the switch, the plug) cuts it.
* ``moving`` is sent only while the gate itself is running a move. When it is null, nothing is
  claimed about the arm.
* HOLD stops the next move. A servo that was already given its goal still drives to it, so no
  line here says that HOLD stops the arm.

An app that shows its own translated words looks them up by ``code``, ``variant`` (when a code has
more than one wording) and ``stop_kind``, and shows the English here for a code it does not know.

This module reads dictionaries only. It sends nothing, writes nothing and changes no rule: what
the gate allows or refuses is decided elsewhere, exactly as before.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from . import bringup as _b
from . import stop_means as _sm
from .trust import TRUST_POLICIES, TrustLevel

SCHEMA = "robot-gate.glance/0.1"

GREEN = "green"
AMBER = "amber"
HOLD = "hold"
STATUSES = (GREEN, AMBER, HOLD)

#: How a terminal or a one-color screen shows the status: a sign and a word, never color alone.
#: "ON HOLD" is the state and "HOLD" is the button, so nobody takes one for the other.
MARKS = {GREEN: "[OK] GREEN", AMBER: "[!] AMBER", HOLD: "[X] ON HOLD"}
#: A HOLD was sent and no gate confirmed it. Its sign differs from ON HOLD, because the robot may move.
HOLD_FAILED_MARK = "[!!] HOLD FAILED"

MOTORS_LOCKED = "locked"
#: The variant of a blocker's wording while the motors are on.
MOTORS_ON = "motors_on"

#: Longest text of each kind, so every line fits the small screens. Tests hold the words to it.
SHORT_MAX = 26
REASON_MAX = 110
ACTION_MAX = 130

HOLD_CODES = ("hold_incomplete", "hold_latched")
#: Things that stop every step, in the order ``bringup.blockers`` lists them.
BLOCKER_CODES = ("approvals", "manifest_invalid", "watchdog", "change_hold", "motors_on", "l3_not_offered")
STEP_CODES = ("pair", "enroll", "estop_declare", "baseline", "live_check", "estop_statement", "evidence")
#: The only codes that can be Green.
GREEN_CODES = ("arm", "full_auto", "moving", "ready")
CODES = HOLD_CODES + BLOCKER_CODES + ("card_waiting", "checking") + STEP_CODES + GREEN_CODES + ("unknown",)

ROBOT_TAB = "HearAura, Robot tab"

#: Stop means words this module adds to ``stop_means.KINDS``. A cell that declares nothing counts
#: as hardwired for the gate's rules, but no screen may send a person to a red E-stop that nobody
#: has declared.
UNDECLARED = "undeclared"
UNUSABLE = "unusable"
STOP_KINDS = _sm.KINDS + (UNDECLARED, UNUSABLE)

STOP_LINES = {
    _sm.HARDWIRED: "In an emergency, use the red E-stop.",
    _sm.POWER_SWITCH: "In an emergency, switch off the robot's power.",
    _sm.BATTERY_OR_UNPLUG: "In an emergency, unplug the robot or take out its battery.",
    _sm.NONE: "This robot has no stop device. Stay out of its reach.",
    UNDECLARED: "No stop device is declared yet. In an emergency, cut the robot's power.",
    UNUSABLE: "The stop means in ROBOT.md cannot be used. In an emergency, cut the robot's power.",
}
STOP_NOW = {
    _sm.HARDWIRED: "Press the red E-stop now.",
    _sm.POWER_SWITCH: "Switch off the robot's power now.",
    _sm.BATTERY_OR_UNPLUG: "Unplug the robot or take out its battery now.",
    _sm.NONE: "Stay out of the robot's reach.",
    UNDECLARED: "Cut the robot's power now.",
    UNUSABLE: "Cut the robot's power now.",
}
STATEMENT_WORDS = {
    _sm.HARDWIRED: ("Test and sign the E-stop", "The E-stop statement is not signed, or it ran out.",
                    "The red E-stop must be wired to cut servo power. Press it to test that. Then sign the statement."),
    _sm.POWER_SWITCH: ("Test and sign the stop", "The stop statement is not signed, or it ran out.",
                       "Test the power switch at the arm. Then sign the stop statement."),
    _sm.BATTERY_OR_UNPLUG: ("Test and sign the stop", "The stop statement is not signed, or it ran out.",
                            "Test it: unplug the robot or take out its battery. Then sign the stop statement."),
    _sm.NONE: ("Sign the stop statement", "The stop statement is not signed, or it ran out.",
               "Read the recorded decision: no stop device. Then sign it."),
}

#: Why the live check does not count, by ``live_check.status``.
CHECK_REASON = {
    "missing": "No live check has been run yet.",
    "expired": "The live check is out of date.",
    "workspace_changed": "A file of the cell changed after the live check.",
    "failed": "The last live check did not pass.",
    "not_measured": "The last live check did not read the servos.",
}
#: The same, while the motors are on.
MOTORS_ON_REASON = _b.MOTORS_ON_REASON
#: Something is wrong with the cell itself while the motors are on. Locking the motors comes first:
#: what is wrong is said, and its own fix is the next line once the motors are locked.
MOTORS_ON_BLOCKED = {
    "approvals": "The motors are on, but the gate cannot check approvals.",
    "manifest_invalid": "The motors are on, but ROBOT.md changed after it was signed.",
    "watchdog": "The motors are on, but the watchdog does not answer.",
    "change_hold": "The motors are on, but a change to the cell is not recorded.",
}
LOCK_THE_MOTORS = _b.LOCK_THE_MOTORS
#: What a waiting card is about, by ``card.kind``: (short, reason, action).
_READ_CARD = "Read the card. Approve it or refuse it."
CARD_WORDS = {
    "plan.execute": ("A move needs approval", "A move is waiting for approval.", _READ_CARD),
    "trust.promote": ("A card needs approval", "A trust level or motors card is waiting for approval.", _READ_CARD),
    "skill.freeze": ("A skill needs approval", "A skill is waiting for approval.", _READ_CARD),
    "safety.estop_attest": ("A statement to sign", "The stop statement is waiting to be signed.",
                            "Read the statement on the phone. Sign it only if it is true."),
}
#: An AI plan (``card.plan_kind`` ``intent.plan``) is checked step by step; it is not a move.
PLAN_CARD = ("A plan needs approval", "An AI plan is waiting for approval.", _READ_CARD)
CARD_DEFAULT = ("A card needs approval", "A card is waiting for approval.", _READ_CARD)

#: What did not work in a HOLD: variant -> (first words of the step errors, reason).
HOLD_FAILURES = {
    "watchdog": (("watchdog_stop",), "HOLD is on, but the watchdog did not get the stop."),
    "stop_step": (("microduck_stop", "autonomy_runner_hold", "full_auto_end"),
                  "HOLD is on, but one of its stop steps failed."),
    "not_saved": (("hold_file",), "HOLD is on, but it was not saved. A restart of the gate could lose it."),
    "not_recorded": ((), "HOLD is on, but its record was not fully written."),
}
HOLD_FALLBACK = "HOLD is on. The gate refuses every move."
_PRESSED = ("console_operator_hold", "operator_software_hold", "operator_estop")


def _d(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _clean(value: Any, limit: int) -> str | None:
    """Text from outside this module (a phone's name, a reason): printable, one line, short."""
    text = " ".join("".join(ch if ch.isprintable() else " " for ch in str(value or "")).split())
    text = text.replace('"', "'")
    return (text if len(text) <= limit else text[: limit - 3].rstrip() + "...") or None


def _count(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def stop_kind(ready: dict[str, Any]) -> str:
    """The stop means this cell declares, or ``undeclared`` / ``unusable``."""
    sm = _b.stop_means_of(ready)
    if not sm.usable:
        return UNUSABLE
    if sm.hardwired and _d(ready.get("estop")).get("declared") is not True:
        return UNDECLARED
    return sm.kind


def stop_line(ready: dict[str, Any]) -> str:
    """The line every screen keeps in view: what this software is not, and what to use instead."""
    return f"Software only (0 PL/SIL). {STOP_LINES[stop_kind(ready)]}"


#: What is shown of the trust level and the motors when no reply said either.
UNKNOWN_TRUST = {"tier": None, "label": "Trust level unknown", "gloss": None, "motors": None,
                 "line": "Trust level and motors: not known"}
#: The same for the stop means: both kinds of stop, and no claim about which one this robot has.
STOP_LINE_NOT_TOLD = "Software only (0 PL/SIL). In an emergency, use the robot's own stop: the red E-stop, or cut its power."
STOP_NOW_NOT_TOLD = "Use the robot's own stop now: press the red E-stop, or cut its power."


def phone_not_confirmed(ready: dict[str, Any]) -> bool:
    """The short reply a paired phone gets before its match code is typed at the robot: the steps
    and its own state, and nothing about HOLD, the motors, the trust level or the stop means."""
    return _d(ready.get("phone")).get("provisional") is True and "hold_latched" not in ready


def for_unconfirmed_phone(*, cell: str | Path | None = None) -> dict[str, Any]:
    """The glance of that short reply. It claims only what the reply itself says."""
    return {
        "schema": SCHEMA, "status": AMBER, "code": "enroll", "variant": "this_phone",
        "short": "Type the match code", "reason": "This phone is not confirmed yet.",
        "action": {"text": "Type the match code at the robot.", "place": "terminal",
                   "place_words": _b.PLACE_WORDS["terminal"], "screen": None,
                   "command": _b._cmd("robot-gate phone pair", cell)},
        "also": None, "hold": None, "moving": None, "trust": dict(UNKNOWN_TRUST),
        "stop_kind": None, "stop_line": STOP_LINE_NOT_TOLD, "stop_now": STOP_NOW_NOT_TOLD,
    }


def motors_on(ready: dict[str, Any]) -> bool:
    return ready.get("mode") == "armed" or ready.get("full_auto") is True


def trust_view(ready: dict[str, Any]) -> dict[str, Any]:
    """The trust tier and the motors. An unknown tier is named as unknown, never as L0."""
    tier = ready.get("tier") if isinstance(ready.get("tier"), str) else None
    level = TrustLevel.__members__.get(tier or "")
    motors = "on" if motors_on(ready) else MOTORS_LOCKED
    if level is None:
        label, gloss = "Trust level unknown", None
    else:
        pol = TRUST_POLICIES[level]
        label = pol.label.split(" (", 1)[0]
        pct = int(round(pol.speed_scale * 100))
        gloss = ("looks only, no moves" if not pol.motion_allowed else
                 f"a person approves each move, up to {pct} percent speed" if pol.requires_hitl_approval else
                 f"frozen skills run on their own, up to {pct} percent speed")
    return {"tier": tier, "label": label, "gloss": gloss, "motors": motors, "line": f"{label}: motors {motors}"}


# --- HOLD ---------------------------------------------------------------------------------------


def hold_view(last_hold: Any = None, *, labels: dict[str, str] | None = None) -> dict[str, Any]:
    """Who pressed HOLD, when, why, and what (if anything) did not work.

    ``by`` is ``phone``, ``unnamed_phone``, ``console``, ``request`` or ``other``. The full
    sentence, with the device id or the address, stays in ``plain.hold``."""
    last = _d(last_hold)
    raw = last.get("named_reason") or last.get("reason")
    raw = raw.strip() if isinstance(raw, str) else ""
    at = last.get("at") if isinstance(last.get("at"), str) else None
    when = _b.local_time_words(at)
    on = f" on {when}" if when else ""
    name: str | None = None
    given: str | None = None
    m = _b.PHONE_HOLD.match(raw)
    if m and m.group("who").startswith("unpaired@"):
        # HearAura also sends each HOLD without its pairing, so that HOLD works from a locked
        # phone. The gate cannot tell that one from a phone that was never paired.
        by, text = "unnamed_phone", f"A phone pressed HOLD{on}."
    elif m:
        name = _clean((labels or {}).get(m.group("who")), 32)
        by, text = "phone", f"{name or 'A paired phone'} pressed HOLD{on}."
    elif raw == "console_operator_hold":
        by, text = "console", f"Someone pressed HOLD on the console page{on}."
    elif raw in _PRESSED:
        by, text = "request", f"Someone pressed HOLD{on}."
    else:
        # The words a person, an agent or the gate itself gave. Quoted, so they never read as ours.
        given = _clean(raw.replace("_", " "), 44)
        by, text = "other", HOLD_FALLBACK if not when else f"On HOLD since {when}."
        text = f'{text} Reason given: "{given}".' if given and when else text
    failed = hold_failure(last)
    return {"by": by, "name": name, "given": given, "at": at, "failed": failed,
            "words": HOLD_FAILURES[failed][1] if failed else text}


def hold_failure(last_hold: Any) -> str | None:
    """Which part of the last HOLD did not work (a ``HOLD_FAILURES`` key), or None. A HOLD that is
    still running its steps (``running``) has not failed, though ``complete`` is already False."""
    last = _d(last_hold)
    if last.get("running") is True:
        return None
    # First, whatever else failed: the robot may still move. A stop that did not arrive leaves no
    # step error, so a disk that failed in the same HOLD must not hide it.
    if last.get("watchdog_missed") is True:
        return "watchdog"
    raw = last.get("step_errors")
    errors = [str(e) for e in raw] if isinstance(raw, list) else []
    for variant, (starts, _words_) in HOLD_FAILURES.items():
        if starts and any(e.startswith(starts) for e in errors):
            return variant
    if errors or last.get("audit_error"):
        return "not_recorded"
    # No step failed and yet it is not complete: a watchdog is set up and did not get the stop.
    return "watchdog" if last.get("complete") is False and last.get("watchdog_notified") is False else None


# --- Moving -------------------------------------------------------------------------------------


def moving_view(ready: dict[str, Any], activity: Any = None, moves_in_flight: int = 0) -> dict[str, Any] | None:
    """Set only while the gate is running a move with the motors on. None claims nothing."""
    if not motors_on(ready):
        return None
    act = _d(activity)
    if act.get("state") == "running":
        steps = act.get("steps")
        total = len(steps) if isinstance(steps, list) and steps else None
        current = _count(act.get("current"))
        if total and current is not None and current < total:
            return {"step": current + 1, "steps": total, "words": f"Moving: step {current + 1} of {total}"}
        return {"step": None, "steps": total, "words": "Moving"}
    if (_count(moves_in_flight) or 0) > 0:
        return {"step": None, "steps": None, "words": "Moving"}
    return None


# --- The glance ---------------------------------------------------------------------------------


def card_words(ready: dict[str, Any]) -> tuple[str | None, str, str, str]:
    """(variant, short, reason, action) for the card that waits."""
    card = _d(ready.get("card"))
    kind = str(card.get("kind"))
    if kind == "plan.execute" and card.get("plan_kind") == "intent.plan":
        return ("intent.plan", *PLAN_CARD)
    return (kind if kind in CARD_WORDS else None, *CARD_WORDS.get(kind, CARD_DEFAULT))


def _words(code: str, ready: dict[str, Any], *, kind: str, moving: dict[str, Any] | None,
           hold: dict[str, Any] | None) -> tuple[str | None, str, str, str]:
    """``(variant, short, reason, action)`` for one code."""
    lc = _d(ready.get("live_check"))
    word = str(lc.get("status"))
    if code == "hold_incomplete":
        failed = str(_d(hold).get("failed"))
        fix = {"not_saved": "Do not restart the gate. Check its disk before you release the HOLD.",
               "not_recorded": "Check the gate's disk and log before you release the HOLD."}
        return failed, "Part of HOLD failed", str(_d(hold).get("words")), fix.get(
            failed, f"{STOP_NOW[kind]} Then read the HOLD details.")
    if code == "hold_latched":
        reach = "at the robot" if kind in (UNDECLARED, UNUSABLE) else _sm.reach_words(_b.stop_means_of(ready))
        return _d(hold).get("by"), "Release it at the robot", str(_d(hold).get("words")), (
            f"Wait for the arm to stop. Check that it is clear. Then release the HOLD {reach}.")
    if code in MOTORS_ON_BLOCKED and motors_on(ready):
        return MOTORS_ON, "Motors on, moves refused", MOTORS_ON_BLOCKED[code], LOCK_THE_MOTORS
    if code == "approvals":
        gate = _d(ready.get("gate"))
        problem = "install" if gate.get("approvals_available") is not True else str(gate.get("approvals_problem"))
        fix = {"install": "Install the approvals, then restart the gate.",
               "missing": "Let the gate read the cell's signing key, then restart the gate.",
               "failed": "Check the audit log, then restart the gate."}
        variant = problem if problem in fix else "failed"
        return variant, "Approvals do not work", (
            "The gate cannot check approvals, so no move can be approved."), fix[variant]
    if code == "manifest_invalid":
        return None, "Sign ROBOT.md again", "ROBOT.md changed after it was signed.", (
            "Check the change to ROBOT.md. Then sign it.")
    if code == "watchdog":
        return None, "Watchdog does not answer", "The watchdog does not answer.", (
            "Start the watchdog the gate is set to use. Then run robot-gate go-live.")
    if code == "change_hold":
        return None, "Record the cell change", "The cell changed, and the change is not recorded.", (
            "Record the change. The gate refuses moves until then.")
    if code == "motors_on":
        if lc.get("valid") is True or word not in MOTORS_ON_REASON:
            return "baseline", "Motors on, no rest pose", "The motors are on, but no rest pose is recorded.", (
                LOCK_THE_MOTORS)
        return word, "Motors on, check is old" if word == "expired" else "Motors on, check not good", (
            MOTORS_ON_REASON[word]), LOCK_THE_MOTORS
    if code == "l3_not_offered":
        return None, "Not offered at L3", "The motors cannot be turned on at L3.", (
            "Drop to L0 and disarm. Then do the next step shown here.")
    if code == "card_waiting":
        return card_words(ready)
    if code == "checking":
        return None, "Live check running", "A live check is running.", "Do not touch the arm until the check ends."
    if code == "pair":
        return None, "Pair a phone", "No phone is paired yet.", "Pair a phone, then scan the code with it."
    if code == "enroll":
        return None, "Type the match code", "The phone is not confirmed yet.", "Type the match code the phone shows."
    if code == "estop_declare":
        if kind == UNUSABLE:
            return UNUSABLE, "Set the stop means again", "The stop means in ROBOT.md cannot be used.", (
                "Set the stop means again.")
        return None, "Declare the stop means", "No stop device is declared yet.", (
            "Declare the red E-stop: its name and where it is.")
    if code == "baseline":
        return None, "Record the rest pose", "No rest pose is recorded yet.", (
            "Put the arm in its rest pose with servo power on. Then record it.")
    if code == "live_check":
        return (word if word in CHECK_REASON else None, "Run the live check",
                CHECK_REASON.get(word, "The live check does not count now."),
                "Put the arm at rest with servo power on. Then run the live check.")
    if code == "estop_statement":
        return (None, *STATEMENT_WORDS.get(kind, STATEMENT_WORDS[_sm.HARDWIRED]))
    if code == "evidence":
        ev = _d(ready.get("evidence"))
        have, needed = _count(ev.get("have")), _count(ev.get("needed"))
        many = have is not None and needed is not None and needed > 1
        return "count" if many else None, "Record a check run", (
            f"{have} of {needed} check runs are recorded." if many else "The check run is not recorded yet."), (
            "Record one check run. The arm does not move.")
    if code == "arm":
        return None, "Checks are good", "Every check is good. The motors are locked.", (
            "Turn on the motors when you are ready to work.")
    if code == "full_auto":
        return None, "Full auto is on", "Full auto is on. The robot moves on its own.", (
            "Stay clear of the arm. HOLD ends full auto.")
    if code == "moving":
        n, total = _d(moving).get("step"), _d(moving).get("steps")
        at = f": step {n} of {total}" if n and total else ""
        return "step" if at else None, f"Moving{at}", f"The robot is moving{at}.", (
            "Stay clear of the arm. HOLD stops the next move, not the one under way.")
    if code == "ready":
        return None, "Ready for a move", "Every check is good. The motors are on.", (
            "Ask for a move. Each one is a card to approve on the phone.")
    return None, "See the gate's list", "The gate did not say what to do next.", (
        "Run robot-gate go-live to see the list.")


#: The place of each code that has no step of its own in the checklist.
_PLACE = {"hold_incomplete": "robot", "card_waiting": "phone", "checking": "robot", "full_auto": "robot",
          "moving": "robot", "estop_statement": "phone", "unknown": "terminal"}


def _code(ready: dict[str, Any], now_id: str, *, failed: str | None, moving: dict[str, Any] | None) -> str:
    """Which line wins: the first match. What cannot be read is ``unknown`` (Amber), never Green."""
    latched = ready.get("hold_latched")
    if latched is True:
        return "hold_incomplete" if failed else "hold_latched"
    if latched is not False:
        return "unknown"
    if now_id in BLOCKER_CODES:
        return now_id
    if _d(ready.get("card")).get("waiting") is True:
        return "card_waiting"
    if _d(ready.get("live_check")).get("running") is True:
        return "checking"
    if now_id in ("estop_wire", "estop_statement"):
        # The gate cannot see wiring. For the person both are one job: test it, then sign it.
        return "estop_statement"
    if now_id in STEP_CODES:
        return now_id
    if now_id in ("arm", "ready") and ready.get("full_auto") is True:
        return "full_auto"
    if now_id == "ready" and ready.get("mode") == "armed":
        return "moving" if moving else "ready"
    return "arm" if now_id == "arm" else "unknown"


def glance(ready: dict[str, Any], *, last_hold: Any = None, labels: dict[str, str] | None = None,
           activity: Any = None, moves_in_flight: int = 0, cell: str | Path | None = None) -> dict[str, Any]:
    """The glance for one ``/v1/ready`` document. A missing or odd field never raises.

    ``last_hold`` is the gate's record of the last HOLD (who, when, what failed), ``labels`` the
    paired phones' names, ``activity`` is ``GET /v1/activity``. ``cell`` adds ``--dir`` to the
    commands."""
    if phone_not_confirmed(ready):
        return for_unconfirmed_phone(cell=cell)
    now = _b.now_step(_b.checklist(ready, cell=cell)) or {}
    kind = stop_kind(ready)
    moving = moving_view(ready, activity, moves_in_flight)
    hold = hold_view(last_hold, labels=labels) if ready.get("hold_latched") is True else None
    code = _code(ready, str(now.get("id") or ""), failed=_d(hold).get("failed"), moving=moving)
    variant, short, reason, text = _words(code, ready, kind=kind, moving=moving, hold=hold)
    place, command = "phone" if variant == MOTORS_ON else _PLACE.get(code), None
    if place is None:
        place, command = str(now.get("place") or "terminal"), now.get("command")
    elif code == "unknown":
        command = _b._cmd(_b.GO_LIVE, cell)
    return {
        "schema": SCHEMA,
        "status": HOLD if code in HOLD_CODES else GREEN if code in GREEN_CODES else AMBER,
        "code": code,
        "variant": variant,
        "short": short,
        "reason": reason,
        "action": {
            "text": text,
            "place": place,
            "place_words": _b.PLACE_WORDS[place],
            # Where on the phone, for a person who reads this on another screen.
            "screen": None if place != "phone" else ROBOT_TAB if code == "card_waiting" else _b.PHONE_SCREEN,
            "command": command,
        },
        # One more thing that waits while the line is about something else: today only a card.
        # A HOLD ends every card, so nothing is ever added to a HOLD.
        "also": None if code == "card_waiting" or code in HOLD_CODES or _d(ready.get("card")).get("waiting") is not True
        else card_words(ready)[2],
        "hold": hold,
        "moving": moving,
        "trust": trust_view(ready),
        "stop_kind": kind,
        "stop_line": stop_line(ready),
        # What to do at once when a HOLD was sent and nothing confirmed it. Sent with every glance,
        # because a screen needs it exactly when the gate no longer answers.
        "stop_now": STOP_NOW[kind],
    }


def of_ready(ready: Any, *, cell: str | Path | None = None) -> dict[str, Any]:
    """The glance a gate sent, or one worked out here from the same reply when the gate is older
    (0.14.0 and before send none)."""
    doc = _d(ready)
    sent = _d(doc.get("glance"))
    if sent.get("schema") == SCHEMA and sent.get("status") in STATUSES and isinstance(sent.get("reason"), str):
        return sent
    return glance(doc, cell=cell)


def local(code: str, short: str, reason: str, text: str, *, command: str | None = None,
          ready: Any = None) -> dict[str, Any]:
    """The same shape for something only a program on the robot's own computer can see: the gate
    does not run, a key file is loose, ROBOT.md needs a signature (``robot-gate status``).
    ``ready`` is what is known of the cell (its stop means, and the gate's reply if it gave one)."""
    doc = _d(ready)
    g = glance({**doc, "hold_latched": None})
    trust = g["trust"] if "mode" in doc else dict(UNKNOWN_TRUST)
    place = "terminal"
    return {**g, "code": code, "variant": None, "short": short, "reason": reason, "trust": trust,
            "action": {"text": text, "place": place, "place_words": _b.PLACE_WORDS[place], "screen": None,
                       "command": command}}


def next_line(g: dict[str, Any]) -> str:
    """One line for the next step, the place first: "Next, on the Pi: Pair a phone, ..."."""
    a = _d(g.get("action"))
    place = str(a.get("place_words") or _b.PLACE_WORDS["terminal"])
    screen = f" ({a['screen']})" if a.get("screen") else ""
    return f"Next, {place[:1].lower()}{place[1:]}{screen}: {a.get('text')}"


def terminal_lines(g: dict[str, Any], *, name: str | None = None) -> list[str]:
    """The glance for a terminal: the first lines of ``robot-gate status`` and of the plugin's
    status reply. Plain letters only, so it reads the same with no color and in a screen reader."""
    who = f"{name}: " if name else ""
    lines = [f"{MARKS.get(str(g.get('status')), MARKS[AMBER])}  {who}{g.get('reason')}", f"  {next_line(g)}"]
    command = _d(g.get("action")).get("command")
    if command:
        lines.append(f"    {command}")
    moving = _d(g.get("moving"))
    if moving and g.get("code") != "moving":
        lines.append(f"  {moving.get('words')}. Stay clear of the arm.")
    if g.get("also"):
        lines.append(f"  Also: {g['also']}")
    lines.append(f"  {_d(g.get('trust')).get('line')}")
    lines.append(f"  {g.get('stop_line')}")
    return lines
