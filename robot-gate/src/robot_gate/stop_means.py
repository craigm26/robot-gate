"""The robot's stop means, as ROBOT.md declares it (``safety.stop_means``).

Not every robot has a hardwired red E-stop, and not every robot needs one: under
EU 2023/1230 Annex III 1.2.4.3 an emergency stop is not required where it would not
lessen the risk, and the manufacturer or integrator decides that in the risk assessment.
robot-gate records what a person declared and what a person confirmed. It decides
nothing about whether the stop means is enough, and it never calls a robot safe.

ROBOT.md::

    safety:
      stop_means:
        kind: none            # hardwired_estop | power_switch | battery_or_unplug | none
        reason: "Small desk arm, servos stall under 1 N at the gripper."   # required for none
        decided_by: Craig     # who decided
        decided_at: "2026-12-17"

A missing ``stop_means`` means ``hardwired_estop``: every cell made before this field
existed keeps its behaviour exactly (``safety.estop.devices``, ``robot-gate estop add``, the
E-stop statement on the phone). ``robot-gate stop-means set`` is the one command that writes
this field, for a person at the robot; no HTTP route, MCP tool or agent path changes it.

A software HOLD is never a stop means. Software only (0 PL/SIL).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any

HARDWIRED = "hardwired_estop"
POWER_SWITCH = "power_switch"
BATTERY_OR_UNPLUG = "battery_or_unplug"
NONE = "none"
KINDS = (HARDWIRED, POWER_SWITCH, BATTERY_OR_UNPLUG, NONE)
DEFAULT_KIND = HARDWIRED

#: The statement version a phone signs for a stop means other than a hardwired E-stop. The
#: hardwired E-stop keeps rcan.hitl's version "1" and its words.
STATEMENT_VERSION = "stop-means-1"
#: ``tool_args.stop_device_id`` for a stop means other than a hardwired E-stop.
DEVICE_ID_PREFIX = "stop-means:"

TEXT_MAX = 300
NAME_MAX = 64

#: Short names, for lists and menus.
KIND_NAMES = {
    HARDWIRED: "a hardwired E-stop (red button that cuts servo power)",
    POWER_SWITCH: "the robot's power switch",
    BATTERY_OR_UNPLUG: "unplugging the robot or taking out its battery",
    NONE: "no stop device",
}

#: The last sentence of every statement a person signs on the phone (rcan.hitl's words).
SOFTWARE_HOLD_WORDS = ("This phone, the Watch and the glasses can only send a software hold with no safety "
                       "rating (0 PL/SIL).")


@dataclass(frozen=True)
class StopMeans:
    """``safety.stop_means`` read from ROBOT.md. ``problem`` is set when the declaration
    cannot be used (an unknown kind, ``none`` with no reason); then nothing counts as declared
    and no statement can be signed until a person fixes it (``robot-gate stop-means set``)."""

    kind: str = DEFAULT_KIND
    reason: str | None = None
    decided_by: str | None = None
    decided_at: str | None = None
    #: True when ROBOT.md has a ``safety.stop_means`` entry at all.
    present: bool = False
    problem: str | None = None

    @property
    def usable(self) -> bool:
        return self.problem is None

    @property
    def hardwired(self) -> bool:
        """True for the hardwired E-stop kind (and for a cell that declares no stop means)."""
        return self.usable and self.kind == HARDWIRED

    def to_dict(self, device_ids: list[str] | None = None) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "declared_in_robot_md": self.present,
            "reason": self.reason,
            "decided_by": self.decided_by,
            "decided_at": self.decided_at,
            "usable": self.usable,
            "problem": self.problem,
            "sentence": record_sentence(self, device_ids),
        }


def _text(value: Any, what: str, limit: int) -> str | None:
    """``value`` as stripped, printable text; None when absent or empty. Raises ValueError."""
    if value is None:
        return None
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        raise ValueError(f"safety.stop_means.{what} must be text")
    text = str(value).strip()
    if not text:
        return None
    if len(text) > limit:
        raise ValueError(f"safety.stop_means.{what} is longer than {limit} characters")
    if not text.isprintable():
        raise ValueError(f"safety.stop_means.{what} has a character that is not printable")
    return text


def is_todo(text: str | None) -> bool:
    return bool(text) and str(text).lstrip().upper().startswith("TODO")


def check_reason(kind: str, reason: str | None) -> str | None:
    """Why ``reason`` does not count for ``kind`` (None when it does)."""
    if kind == NONE:
        if not reason:
            return "a stop means of none needs a reason (the decision from the risk assessment)"
        if is_todo(reason):
            return "a reason starting with TODO does not count; type the decision"
    elif reason and is_todo(reason):
        return "a reason starting with TODO does not count; type the decision or leave it empty"
    return None


def parse(safety: Any) -> StopMeans:
    """``StopMeans`` from ROBOT.md's ``safety`` mapping. Never raises."""
    if not isinstance(safety, dict) or "stop_means" not in safety or safety.get("stop_means") is None:
        return StopMeans()
    raw = safety.get("stop_means")
    if not isinstance(raw, dict):
        return StopMeans(kind="unknown", present=True, problem="safety.stop_means must be a mapping")
    kind = raw.get("kind")
    if not isinstance(kind, str) or kind.strip() not in KINDS:
        shown = kind if isinstance(kind, str) else type(kind).__name__
        return StopMeans(kind="unknown", present=True,
                         problem=f"safety.stop_means.kind {str(shown)[:40]!r} is not one of {', '.join(KINDS)}")
    kind = kind.strip()
    try:
        reason = _text(raw.get("reason"), "reason", TEXT_MAX)
        decided_by = _text(raw.get("decided_by"), "decided_by", NAME_MAX)
        decided_at = _text(raw.get("decided_at"), "decided_at", 40)
    except ValueError as exc:
        return StopMeans(kind=kind, present=True, problem=str(exc))
    problem = check_reason(kind, reason)
    return StopMeans(kind=kind, reason=reason, decided_by=decided_by, decided_at=decided_at, present=True,
                     problem=problem)


def from_manifest_data(data: Any) -> StopMeans:
    return parse(data.get("safety") if isinstance(data, dict) else None)


def from_manifest_text(md_text: str) -> StopMeans:
    """``StopMeans`` from ROBOT.md's text (either shape; signature footer ignored). Raises on a
    manifest that does not parse."""
    import yaml

    from .manifest import _strip_sig_footer
    from .pairing import _split_frontmatter

    body, _, _ = _strip_sig_footer(md_text)
    split = _split_frontmatter(body)
    data = yaml.safe_load(split[0] if split is not None else body) or {}
    return from_manifest_data(data)


# --- Plain words ------------------------------------------------------------------------------


def _who_when(sm: StopMeans) -> str:
    parts = [p for p in (sm.decided_by, sm.decided_at) if p]
    return f" ({', '.join(parts)})" if parts else ""


def decision_words(sm: StopMeans) -> str:
    """"Owner's decision: <reason> (Craig, 2026-12-17)." or ""."""
    if not sm.reason:
        return ""
    reason = sm.reason.rstrip(".")
    return f"Owner's decision: {reason}{_who_when(sm)}."


def record_sentence(sm: StopMeans, device_ids: list[str] | None = None) -> str:
    """The stop means in one plain sentence, for records and evidence packs. It states what a
    person declared; it says nothing about whether that is enough."""
    if not sm.usable:
        return f"The stop means in ROBOT.md cannot be used: {sm.problem}."
    tail = decision_words(sm)
    if sm.kind == HARDWIRED:
        ids = [i for i in (device_ids or []) if i]
        out = "Stop means: hardwired E-stop" + (f" ({', '.join(ids)})." if ids else ".")
    elif sm.kind == POWER_SWITCH:
        out = "Stop means: the robot's power switch. No hardwired E-stop."
    elif sm.kind == BATTERY_OR_UNPLUG:
        out = "Stop means: unplugging the robot or taking out its battery. No hardwired E-stop."
    else:
        return f"No stop device. {tail}" if tail else "No stop device."
    return f"{out} {tail}" if tail else out


def statement_text(sm: StopMeans) -> str | None:
    """The exact words a person signs on the phone for a stop means other than a hardwired
    E-stop (statement version ``stop-means-1``); None for the hardwired E-stop, whose words are
    rcan.hitl's version "1"."""
    if not sm.usable or sm.kind == HARDWIRED:
        return None
    if sm.kind == POWER_SWITCH:
        said = ("I switched off the robot's power at its power switch while it held still, the servos went limp, "
                "and I switched it back on. The power switch is within my reach.")
    elif sm.kind == BATTERY_OR_UNPLUG:
        said = ("I unplugged the robot's power (or took out its battery) while it held still, the servos went "
                "limp, and I restored it. The plug or battery is within my reach.")
    else:
        reason = (sm.reason or "").rstrip(".")
        said = (f"I confirm the recorded decision: this robot has no stop device. Reason: {reason}"
                f"{_who_when(sm)}. I am at the robot.")
    return f"{said} {SOFTWARE_HOLD_WORDS}"


def statement_sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def tool_args(sm: StopMeans, *, auth_qr_session_id: str | None) -> dict[str, Any]:
    """``tool_args`` of the ``safety.estop_attest`` statement for a stop means other than a
    hardwired E-stop. The approval binds them (the thought_id), so the person's signature covers
    the kind and, through ``statement_sha256``, the exact words shown, reason included."""
    text = statement_text(sm)
    if text is None:
        raise ValueError("a hardwired E-stop uses rcan.hitl's statement")
    return {
        "stop_device_id": DEVICE_ID_PREFIX + sm.kind,
        "statement_version": STATEMENT_VERSION,
        "stop_means_kind": sm.kind,
        "statement_sha256": statement_sha256(text),
        "auth_qr_session_id": auth_qr_session_id,
    }


def statement_action(sm: StopMeans, phone_screen: str) -> str:
    """The checklist's phone step, without the place."""
    if sm.kind == NONE:
        reason = (sm.reason or "").rstrip(".")
        return f"{phone_screen}, then confirm the recorded decision: no stop device (reason: {reason}). Sign it."
    if sm.kind == POWER_SWITCH:
        return (f"{phone_screen}, then sign the statement that you tested the power switch. Sign it only after "
                "the test at the arm.")
    if sm.kind == BATTERY_OR_UNPLUG:
        return (f"{phone_screen}, then sign the statement that you tested unplugging the robot (or taking out its "
                "battery). Sign it only after the test at the arm.")
    return (f"{phone_screen}, then test the red E-stop and sign the E-stop statement. Sign it only for an E-stop "
            "that is wired and tested.")


TEST_ACTION = ("switch off / unplug the robot's power while it holds still and check the servos go limp, then "
               "restore it.")


def release_question(sm: StopMeans) -> str:
    """What ``robot-gate hold release`` and the console ask before a HOLD is released."""
    if sm.kind == POWER_SWITCH:
        return "Is the power switch within your reach, and is the arm clear of people and things?"
    if sm.kind == BATTERY_OR_UNPLUG:
        return "Is the plug or battery within your reach, and is the arm clear of people and things?"
    if sm.kind == NONE:
        return "Are you at the robot, and is the arm clear of people and things?"
    return "Is the red E-stop within your reach, and is the arm clear of people and things?"


def reach_words(sm: StopMeans) -> str:
    """"with the red E-stop within reach", or the words for the declared stop means."""
    if sm.kind == POWER_SWITCH:
        return "with the power switch within reach"
    if sm.kind == BATTERY_OR_UNPLUG:
        return "with the plug or battery within reach"
    if sm.kind == NONE:
        return "at the robot"
    return "with the red E-stop within reach"


def hold_note(sm: StopMeans) -> str:
    """The one line that says what a software HOLD is not, for the declared stop means."""
    base = "Software HOLD is not an emergency stop (0 PL/SIL)"
    if sm.kind == POWER_SWITCH:
        return f"{base}. The stop means ROBOT.md declares is the robot's power switch."
    if sm.kind == BATTERY_OR_UNPLUG:
        return f"{base}. The stop means ROBOT.md declares is unplugging the robot or taking out its battery."
    if sm.kind == NONE:
        return f"{base}. ROBOT.md records that this robot has no stop device. {decision_words(sm)}".rstrip()
    return f"{base}: the red E-stop is."


def release_confirmation_problem(sm: StopMeans, payload: dict[str, Any]) -> str | None:
    """Why a release body does not confirm the declared stop means (None when it does).

    * hardwired E-stop (and a cell that declares none): ``physical_estop_verified: true``, as
      before;
    * any other kind: ``stop_means_confirmed`` equal to the declared kind. A body that says
      ``physical_estop_verified: true`` for a robot with no hardwired E-stop is refused: that
      claim would not be true.
    """
    if not sm.usable:
        return (f"STOP_MEANS_UNUSABLE: the stop means in ROBOT.md cannot be used ({sm.problem}). At the robot, run "
                "robot-gate stop-means set, then release the HOLD.")
    if sm.kind == HARDWIRED:
        if payload.get("physical_estop_verified") is not True:
            return ("PHYSICAL_ESTOP_UNVERIFIED: commissioning attestation requires "
                    "`physical_estop_verified: true`.")
        return None
    if payload.get("physical_estop_verified") is True:
        return (f"STOP_MEANS_MISMATCH: ROBOT.md declares no hardwired E-stop (stop means: {sm.kind}), so "
                "`physical_estop_verified: true` is not accepted. Send `stop_means_confirmed: "
                f"\"{sm.kind}\"` after a person confirms: {release_question(sm)}")
    if payload.get("stop_means_confirmed") != sm.kind:
        return (f"STOP_MEANS_UNCONFIRMED: this robot's stop means is {sm.kind}. A person at the robot must confirm "
                f"it: send `stop_means_confirmed: \"{sm.kind}\"`.")
    return None
