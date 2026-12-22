"""``bob.sequence``: a goal and up to 24 named Bob moves under one signed approval at L2.

A sequence is one plan the person approves once on the phone: a goal line ("Bob plays Nf6:
knight g8 to f6") and an ordered list of named steps, each one Bob move to a point (``xyz_m``)
or a named pose (``pose``), with an optional gripper percent. The goal and the step names are
part of the signed plan bytes, so the card shows what is signed and nothing else.

* Dry run (``POST /v1/plan/dry-run`` with ``kind: "bob.sequence"``): every step is checked the
  way a single ``bob.move`` is (``move_bob(preview_only=True)``), each from the previous step's
  target, so the swept path between steps is checked too. All steps must ALLOW; then the cell's
  one PENDING_AUTH card is drawn. Only at L2_SUPERVISED_CHAIN: at L1 each move needs its own
  approval, and the gate refuses a sequence (``SEQUENCE_NEEDS_L2``).
* Execute (``POST /v1/plan/execute`` with the card's ``plan_hash`` and the AUTHORIZE): the
  approval is checked, spent once (at the first step's dispatch), and the gate runs the steps
  in order on its own thread. Each step goes through the same live path as ``move_bob`` and is
  checked again right before it is sent. The chain stops at the first step that fails, a HOLD,
  a disarm, a demotion, a changed ROBOT.md or envelope, or the 120 s limit. A fault after a
  step has moved latches HOLD; a refusal before any step moved never does.
* ``GET /v1/activity`` reads the gate's own record of it (:class:`Activity`): never free text a
  proposer sends, never a servo read, never a lock a HOLD takes.

robot-gate is a software check (0 PL/SIL); it never replaces the hardwired ISO 13850 E-stop.
"""

from __future__ import annotations

import math
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Mapping

PLAN_KIND_SEQUENCE = "bob.sequence"

MAX_STEPS = 24
GOAL_MAX_CHARS = 80
NAME_MAX_CHARS = 40
#: The whole sequence must finish within this many seconds of the approval being accepted.
SEQUENCE_DEADLINE_S = 120.0
#: A gripper at or below this percent open is taken to hold a piece (chess: open 70, closed 18).
GRIP_HOLDS_AT_OR_BELOW_PCT = 50.0
#: When a HOLD opens the gripper and the plan names no open percent, open to this.
DEFAULT_OPEN_PCT = 70.0

CODE_NEEDS_L2 = "SEQUENCE_NEEDS_L2"
CODE_RUNNING = "SEQUENCE_RUNNING"
CODE_INVALID = "PLAN_INVALID"
CODE_DEVICE = "SEQUENCE_NOT_FROM_A_DEVICE"
CODE_STOPPED = "SEQUENCE_STOPPED"

#: Members of a sequence plan and of one step. Anything else is refused, so text a proposer
#: sends outside these never reaches the card or /v1/activity.
PLAN_KEYS = ("kind", "goal", "speed_pct", "steps", "chess")
#: Members of a dry-run body that are about the proposal, not the plan.
PROPOSAL_KEYS = ("proposer_id", "model_id", "confidence")
STEP_KEYS = ("name", "xyz_m", "pose", "gripper_pct")
CHESS_KEYS = ("uci", "san", "fen_before")

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f​-‏‪-‮⁦-⁩]")
_UCI = re.compile(r"^[a-h][1-8][a-h][1-8][qrbn]?$")
_SAN = re.compile(r"^[A-Za-z0-9+#=\-]{1,10}$")
_FEN = re.compile(r"^[A-Za-z0-9/ \-]{1,100}$")
_POSE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")

STATES = ("idle", "waiting_approval", "running", "done", "refused", "stopped")


class SequenceInvalid(ValueError):
    """The plan is not a valid ``bob.sequence``; the message names the member in plain words."""


def _text(value: Any, what: str, limit: int) -> str:
    if not isinstance(value, str):
        raise SequenceInvalid(f"{what} must be text")
    out = value.strip()
    if not out:
        raise SequenceInvalid(f"{what} must not be empty")
    if len(out) > limit:
        raise SequenceInvalid(f"{what} is {len(out)} characters; at most {limit}")
    if _CONTROL.search(out):
        raise SequenceInvalid(f"{what} has a control or direction character")
    return out


def _number(value: Any, what: str, lo: float, hi: float, *, lo_open: bool = False) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise SequenceInvalid(f"{what} must be a number")
    out = float(value)
    if not math.isfinite(out) or out > hi or out < lo or (lo_open and out <= lo):
        raise SequenceInvalid(f"{what} must be between {lo:g} and {hi:g}")
    return out


def canonical_sequence(payload: Mapping[str, Any]) -> dict[str, Any]:
    """The plan a person signs, normalized so the same request always gives the same bytes.

    Raises :class:`SequenceInvalid` for anything outside the shape: an unknown member, a goal
    over 80 characters, a step name over 40, more than 24 steps, a step with both or neither of
    ``xyz_m`` and ``pose``, a number out of range."""
    if not isinstance(payload, Mapping):
        raise SequenceInvalid("the plan must be an object")
    extra = sorted(k for k in payload if k not in PLAN_KEYS + PROPOSAL_KEYS)
    if extra:
        raise SequenceInvalid(f"unknown member {extra[0]!r} (a bob.sequence has {', '.join(PLAN_KEYS)})")
    if payload.get("kind") != PLAN_KIND_SEQUENCE:
        raise SequenceInvalid(f"kind must be {PLAN_KIND_SEQUENCE!r}")
    plan: dict[str, Any] = {"kind": PLAN_KIND_SEQUENCE, "goal": _text(payload.get("goal"), "goal", GOAL_MAX_CHARS)}
    if payload.get("speed_pct") is not None:
        plan["speed_pct"] = _number(payload["speed_pct"], "speed_pct", 0.0, 100.0, lo_open=True)
    raw = payload.get("steps")
    if not isinstance(raw, list) or not raw:
        raise SequenceInvalid("steps must be a list of 1 to 24 steps")
    if len(raw) > MAX_STEPS:
        raise SequenceInvalid(f"steps has {len(raw)} steps; at most {MAX_STEPS}")
    steps: list[dict[str, Any]] = []
    for i, s in enumerate(raw, start=1):
        if not isinstance(s, Mapping):
            raise SequenceInvalid(f"step {i} must be an object")
        bad = sorted(k for k in s if k not in STEP_KEYS)
        if bad:
            raise SequenceInvalid(f"step {i} has an unknown member {bad[0]!r} (a step has {', '.join(STEP_KEYS)})")
        step: dict[str, Any] = {"name": _text(s.get("name"), f"step {i} name", NAME_MAX_CHARS)}
        has_xyz, has_pose = s.get("xyz_m") is not None, s.get("pose") is not None
        if has_xyz == has_pose:
            raise SequenceInvalid(f"step {i} needs exactly one of xyz_m and pose")
        if has_xyz:
            xyz = s["xyz_m"]
            if not isinstance(xyz, (list, tuple)) or len(xyz) != 3:
                raise SequenceInvalid(f"step {i} xyz_m must be [x, y, z] in metres")
            step["xyz_m"] = [_number(v, f"step {i} xyz_m", -2.0, 2.0) for v in xyz]
        else:
            pose = s["pose"]
            if not isinstance(pose, str):
                raise SequenceInvalid(f"step {i} pose must be a pose name")
            key = pose.strip().lower().replace("-", "_").replace(" ", "_")
            if not _POSE.fullmatch(key):
                raise SequenceInvalid(f"step {i} pose must be a pose name")
            step["pose"] = key
        if s.get("gripper_pct") is not None:
            step["gripper_pct"] = _number(s["gripper_pct"], f"step {i} gripper_pct", 0.0, 100.0)
        steps.append(step)
    plan["steps"] = steps
    chess = payload.get("chess")
    if chess is not None:
        if not isinstance(chess, Mapping):
            raise SequenceInvalid("chess must be an object with uci, san and fen_before")
        bad = sorted(k for k in chess if k not in CHESS_KEYS)
        if bad:
            raise SequenceInvalid(f"chess has an unknown member {bad[0]!r}")
        out: dict[str, Any] = {}
        for key, pattern, limit in (("uci", _UCI, 5), ("san", _SAN, 10), ("fen_before", _FEN, 100)):
            if chess.get(key) is None:
                continue
            val = _text(chess[key], f"chess {key}", limit)
            if not pattern.fullmatch(val):
                raise SequenceInvalid(f"chess {key} is not a {key}")
            out[key] = val
        plan["chess"] = out
    return plan


def step_move_kwargs(plan: Mapping[str, Any], index: int) -> dict[str, Any]:
    """``move_bob`` keyword arguments for one step of a canonical sequence."""
    step = plan["steps"][index]
    return {
        "pose": step.get("pose"),
        "xyz_m": step.get("xyz_m"),
        "gripper_pct": step.get("gripper_pct"),
        "speed_pct": plan.get("speed_pct"),
        "force_n": 6.0,
    }


def gripper_after_each_step(plan: Mapping[str, Any], pose_gripper: Mapping[str, float]) -> list[float | None]:
    """The gripper percent Bob was told after each step: the step's own percent, else the
    named pose's, else the one before (None until the sequence sets it)."""
    out: list[float | None] = []
    cur: float | None = None
    for step in plan.get("steps") or []:
        if step.get("gripper_pct") is not None:
            cur = float(step["gripper_pct"])
        elif step.get("pose") is not None and pose_gripper.get(step["pose"]) is not None:
            cur = float(pose_gripper[step["pose"]])
        out.append(cur)
    return out


def open_pct_for(plan: Mapping[str, Any]) -> float:
    """How far a HOLD opens the gripper: the widest percent the signed plan itself uses."""
    pcts = [float(s["gripper_pct"]) for s in plan.get("steps") or [] if s.get("gripper_pct") is not None]
    widest = max(pcts) if pcts else DEFAULT_OPEN_PCT
    return widest if widest > GRIP_HOLDS_AT_OR_BELOW_PCT else DEFAULT_OPEN_PCT


@dataclass
class SequenceRun:
    """One approved sequence the gate is running. Read without a lock by the HOLD path
    (:meth:`holds_piece`): every member it reads is a plain value set in one assignment."""

    plan: dict[str, Any]
    plan_hash: str
    approval: Any
    proposer_id: str
    started_ms: int
    deadline_monotonic: float
    gripper_after: list[float | None]
    open_pct: float
    md_sha: str = ""
    env_sha: str = ""
    #: The E-stop statement the approval was bound to; it must stay the current one.
    attest_id: str | None = None
    #: The step being sent now (None before the first and after the last).
    current: int | None = None
    #: The last step that was sent to the servos (-1: none yet).
    last_executed: int = -1
    spent: bool = False
    running: bool = True
    #: Set by the HOLD latch itself when this run held a piece at that moment.
    release_wanted: bool = False
    #: The HOLD path's one gripper-open attempt for this run, and its result.
    release_tried: bool = False
    release_result: Any = None
    #: The HOLD (the gate's hold epoch) that set ``release_wanted``: a later HOLD is not this one.
    release_epoch: int = 0
    #: The bus's gripper write count right after this run's HOLD open (None: not known).
    release_mark: Any = None
    #: A fault the sequence's own wait found (``(code, words, True)``), e.g. a step not reached.
    fault: tuple[str, str, bool] | None = None
    #: A fault that disarmed the motors while this run ran (a tripped or silent watchdog, a live
    #: check no longer valid), from any request: the run reads it as a fault, not a disarm.
    disarm_fault: tuple[str, str, bool] | None = None
    _release_lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def holds_piece(self) -> bool:
        """True when the current step or the last executed one leaves the gripper closed on
        something (at or below :data:`GRIP_HOLDS_AT_OR_BELOW_PCT` open)."""
        if not self.running:
            return False
        for idx in (self.current, self.last_executed):
            if idx is None or idx < 0 or idx >= len(self.gripper_after):
                continue
            pct = self.gripper_after[idx]
            if pct is not None and pct <= GRIP_HOLDS_AT_OR_BELOW_PCT:
                return True
        return False

    def claim_release(self) -> bool:
        """True exactly once per run: the HOLD path's one gripper-open attempt."""
        if not self._release_lock.acquire(blocking=False):
            return False
        if self.release_tried:
            self._release_lock.release()
            return False
        self.release_tried = True
        self._release_lock.release()
        return True


# --- The plain words a person reads for a result -------------------------------------------

_WORDS = {
    "HITL_AUTHORIZATION_REQUIRED": "No approval came with it",
    "HITL_AUTHORIZATION_INVALID": "The approval did not check out",
    "HITL_AUTHORIZATION_REPLAYED": "That approval was already used",
    "HITL_AUTHORIZATION_REJECTED": "It was rejected on the phone",
    "HITL_NO_PENDING_ITEM": "No card is waiting for it",
    "HITL_PLAN_MISMATCH": "The approval is for a different plan",
    "HITL_ESTOP_ATTESTATION_REQUIRED": "The E-stop statement is not current",
    "SOFTWARE_HOLD_LATCHED": "HOLD latched",
    CODE_NEEDS_L2: "At L1 each move needs its own approval; a sequence runs only at L2",
    CODE_RUNNING: "Another sequence is running",
    "HARD_RECEIPT_LATCH_DISARMED": "The motors are not turned on",
    "HARD_RECEIPT_LATCH_INVALID": "The live check is no longer valid",
    "BUS_PREFLIGHT_FAILED": "A servo did not pass its check",
    "ENVELOPE_0_2_DENY": "A step is outside the robot's allowed space",
    "ENVELOPE_0_2_SWEPT_PATH_DENY": "The path between two steps leaves the allowed space",
    "HARDWARE_WRITE_ERROR": "A servo write failed",
    "MANIFEST_PROVENANCE_INVALID": "ROBOT.md or the envelope does not verify",
    "ESTOP_STATEMENT_EXPIRED": "The E-stop statement is no longer current",
    "IK_UNREACHABLE": "Bob cannot reach a step's point",
    "TARGET_MISMATCH": "A step's pose or point is not where its joints would go",
    "SEQUENCE_NOT_ARRIVED": "Bob did not reach a step's position in time",
    "WATCHDOG_TRIPPED": "The watchdog tripped, so the motors were locked",
    "WATCHDOG_UNREACHABLE": "The watchdog did not answer, so the motors were locked",
    "CELL_CHANGE_HOLD": (
        "The cell changed and the change is not recorded or is waiting for a person. "
        "Run `robot-gate change status`."
    ),
}

#: Step codes that say something stopped the chain (a HOLD, a disarm or demotion, the guard, or a
#: re-check before the write): the chain's stop reason then decides the code and the HOLD rule.
#: Every other code is the step's own fault (``move_bob``'s WATCHDOG_*, HARD_RECEIPT_LATCH_INVALID,
#: BUS_PREFLIGHT_FAILED, ENVELOPE_*, IK_UNREACHABLE, HARDWARE_WRITE_ERROR, ...): HOLD after motion.
STOP_CODES = frozenset({
    "SOFTWARE_HOLD_LATCHED", "HITL_HOLD_DURING_DISPATCH", "BUS_GUARD_REFUSED", "HITL_BUS_GUARD",
    "HARD_RECEIPT_LATCH_DISARMED", "MANIFEST_CHANGED", "ESTOP_STATEMENT_EXPIRED", "SEQUENCE_TIMEOUT",
    "SEQUENCE_DISARMED", "SEQUENCE_DEMOTED", "SEQUENCE_NOT_ARRIVED", "CELL_CHANGE_HOLD",
    # move_bob reads the trust tier before the armed check: an owner's demotion to L0 inside a
    # step's window comes back as this code, and it is the owner's stop, not a fault.
    "L0_OBSERVE_LIVE_REFUSED",
})


def step_code_is_stop(code: str, reason: Any) -> bool:
    """True when a step came back unwritten because something stopped the chain, not because of
    its own fault. A HARDWARE_WRITE_ERROR is a stop only when the bus or its guard refused the
    write for a HOLD or a disarm."""
    if code == "HARDWARE_WRITE_ERROR":
        text = str(reason or "")
        return "BUS_GUARD_REFUSED" in text or "HITL_BUS_GUARD" in text
    return code in STOP_CODES


def words_for(code: str | None, fallback: str = "The gate refused it") -> str:
    """A short plain sentence for a refusal or stop code (no code names, no exclamation marks)."""
    if not code:
        return fallback
    for key, text in _WORDS.items():
        if code == key or code.startswith(key):
            return text
    return fallback


def code_of(reason: Any) -> str:
    """The code at the front of a gate reason ("CODE: words" or "CODE (h=...): words")."""
    text = str(reason or "")
    m = re.match(r"^([A-Z][A-Z0-9_]{2,})", text)
    return m.group(1) if m else "REFUSED"


# --- /v1/activity -----------------------------------------------------------------------------


class Activity:
    """What Bob is doing, from the gate's own record: the signed plan and its own dispatch loop.

    Readers take no lock: :meth:`view` reads one reference to an immutable snapshot. Writers
    (the dry-run route, the reject route, the sequence thread) serialize on a small lock that
    nothing else takes, so a HOLD never waits on it."""

    def __init__(self, clock_ms: Any = None) -> None:
        self._clock_ms = clock_ms or (lambda: int(time.time() * 1000))
        self._write = threading.Lock()
        self._snap: dict[str, Any] = self._blank()
        self._expires_ms: int | None = None

    def _blank(self) -> dict[str, Any]:
        return {
            "state": "idle",
            "plan_hash": None,
            "goal": None,
            "proposer_id": None,
            "steps": [],
            "current": None,
            "started_ms": None,
            "last_result": None,
            "updated_ms": int(self._clock_ms()),
        }

    def _set(self, **changes: Any) -> None:
        snap = dict(self._snap)
        snap.update(changes)
        snap["updated_ms"] = int(self._clock_ms())
        self._snap = snap

    @staticmethod
    def _steps(plan: Mapping[str, Any], done_upto: int, current: int | None) -> list[dict[str, str]]:
        out = []
        for i, s in enumerate(plan.get("steps") or []):
            if i <= done_upto:
                status = "done"
            elif current is not None and i == current:
                status = "current"
            else:
                status = "next"
            out.append({"name": str(s.get("name") or ""), "status": status})
        return out

    def _other_run(self, plan_hash: str | None) -> bool:
        """True while a sequence runs that is not ``plan_hash``: its record is not overwritten."""
        snap = self._snap
        return snap["state"] == "running" and snap["plan_hash"] != plan_hash

    def waiting(self, plan: Mapping[str, Any], plan_hash: str, proposer_id: str, expires_ms: int) -> None:
        with self._write:
            if self._snap["state"] == "running":
                return  # a sequence runs: its record stays (the gate refuses a second dry run)
            self._expires_ms = int(expires_ms)
            self._set(
                state="waiting_approval",
                plan_hash=plan_hash,
                goal=plan.get("goal"),
                proposer_id=proposer_id,
                steps=self._steps(plan, -1, None),
                current=None,
                started_ms=None,
                last_result=None,
            )

    def card_gone(self, plan_hash: str | None, *, code: str, words: str) -> None:
        """The waiting card was replaced, rejected or ran out: not run, Bob did not move."""
        with self._write:
            snap = self._snap
            if snap["state"] != "waiting_approval" or (plan_hash is not None and snap["plan_hash"] != plan_hash):
                return
            self._expires_ms = None
            self._set(state="refused", current=None, last_result={"code": code, "words": words, "step": None})

    def running(self, run: SequenceRun) -> None:
        with self._write:
            self._expires_ms = None
            self._set(
                state="running",
                plan_hash=run.plan_hash,
                goal=run.plan.get("goal"),
                proposer_id=run.proposer_id,
                steps=self._steps(run.plan, -1, 0),
                current=0,
                started_ms=run.started_ms,
                last_result=None,
            )

    def at_step(self, run: SequenceRun, index: int) -> None:
        with self._write:
            if self._snap["plan_hash"] != run.plan_hash:
                return
            self._set(steps=self._steps(run.plan, index - 1, index), current=index)

    def done(self, run: SequenceRun) -> None:
        n = len(run.plan.get("steps") or [])
        with self._write:
            if self._snap["plan_hash"] != run.plan_hash:
                return
            self._set(
                state="done",
                steps=self._steps(run.plan, n - 1, None),
                current=None,
                last_result={"code": "DONE", "words": f"Done: {run.plan.get('goal')}", "step": None},
            )

    def refused(self, plan: Mapping[str, Any] | None, plan_hash: str | None, proposer_id: str | None, *,
                code: str, words: str) -> None:
        with self._write:
            if self._other_run(plan_hash):
                return
            self._expires_ms = None
            changes: dict[str, Any] = {
                "state": "refused",
                "current": None,
                "last_result": {"code": code, "words": words, "step": None},
            }
            if plan is not None:
                changes.update(plan_hash=plan_hash, goal=plan.get("goal"), proposer_id=proposer_id,
                               steps=self._steps(plan, -1, None), started_ms=None)
            self._set(**changes)

    def stopped(self, run: SequenceRun, index: int, *, code: str, words: str) -> None:
        name = str((run.plan.get("steps") or [{}])[index].get("name") or "") if index >= 0 else ""
        with self._write:
            if self._snap["plan_hash"] != run.plan_hash:
                return
            self._set(
                state="stopped",
                steps=self._steps(run.plan, run.last_executed, index),
                current=index,
                last_result={"code": code, "words": words, "step": name or None},
            )

    def view(self) -> dict[str, Any]:
        """The reply of ``GET /v1/activity``. No lock: one read of the current snapshot."""
        snap = self._snap
        exp = self._expires_ms
        if snap["state"] == "waiting_approval" and exp is not None and int(self._clock_ms()) > exp:
            self.card_gone(snap["plan_hash"], code="CARD_EXPIRED", words="The approval card ran out")
            snap = self._snap
        out = dict(snap)
        out["steps"] = [dict(s) for s in snap["steps"]]
        out["last_result"] = dict(snap["last_result"]) if snap["last_result"] else None
        return out
