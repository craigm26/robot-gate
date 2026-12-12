"""Progressive Skill & Trust Graduation Ladder (`L0 OBSERVE` -> `L3 AUTONOMOUS`).

Real operators don't unleash a brand-new humanoid or cobot on an autonomous shift on Day 1.
Trust is built incrementally from small, verified atomic actions (e.g., Asimov-1 picking up
one small box at 30% speed with human approval) up to supervised chains and frozen autonomous
shifts — and is automatically demoted if any fault, drift, or unverified change occurs.

Every promotion, approval, execution, and demotion is hash-chained with RFC 8785 JCS via
public `bounded-embodiment`.
"""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Any

from .bounded_bridge import sha256_canonical

#: File format of `.robot-gate/trust_ladder.json` when robot-gate owns it.
TRUST_FILE_SCHEMA = "robot-gate.trust_ladder/1"
#: robot-gate is the one authoritative trust store; other readers (the Workbench, hooks,
#: the lease verifier) read it and never raise a tier in it.
TRUST_FILE_AUTHORITY = "robot-gate"
#: Workbench (Node) tier names, written as a read-only mirror for existing readers.
WORKBENCH_TIER_NAMES = ("L0_OBSERVE", "L1_ATOMIC", "L2_SUPERVISED", "L3_FROZEN")

_LEVEL_ALIASES = {
    "0": 0, "l0": 0, "l0_observe": 0,
    "1": 1, "l1": 1, "l1_atomic": 1, "l1_atomic_assist": 1,
    "2": 2, "l2": 2, "l2_supervised": 2, "l2_supervised_chain": 2, "l2_skill": 2,
    "3": 3, "l3": 3, "l3_frozen": 3, "l3_auto": 3, "l3_autonomous": 3, "l3_autonomous_frozen": 3,
}


def parse_level(value: Any) -> int | None:
    """A tier number from a Python or Workbench name, or an int. None when unrecognised."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 <= value <= 3 else None
    if isinstance(value, str):
        return _LEVEL_ALIASES.get(value.strip().lower())
    return None


class TrustLevel(IntEnum):
    L0_OBSERVE = 0           # Zero motion: sensors, live meshes, MuJoCo dry-run only
    L1_ATOMIC_ASSIST = 1     # Single small action (e.g. pick 1 small box), 30% speed, HiTL every step
    L2_SUPERVISED_CHAIN = 2  # Multi-step skill chain (unload & unpack), 60% speed, HiTL per chain
    L3_AUTONOMOUS_FROZEN = 3 # Frozen YAML skills, 100% bounded speed, live mesh & heartbeat guard


@dataclass(frozen=True)
class TrustPolicy:
    level: TrustLevel
    label: str
    motion_allowed: bool
    speed_scale: float
    force_scale: float
    requires_hitl_approval: bool
    runs_needed_to_graduate: int
    description: str


TRUST_POLICIES: dict[TrustLevel, TrustPolicy] = {
    TrustLevel.L0_OBSERVE: TrustPolicy(
        level=TrustLevel.L0_OBSERVE,
        label="L0 · OBSERVE (Day 1)",
        motion_allowed=False,
        speed_scale=0.0,
        force_scale=0.0,
        requires_hitl_approval=True,
        runs_needed_to_graduate=1,
        description="Zero actuator motion. Scan environment meshes, check bus voltage, dry-run in MuJoCo 4.0.",
    ),
    TrustLevel.L1_ATOMIC_ASSIST: TrustPolicy(
        level=TrustLevel.L1_ATOMIC_ASSIST,
        label="L1 · ATOMIC ASSIST",
        motion_allowed=True,
        speed_scale=0.30,
        force_scale=0.50,
        requires_hitl_approval=True,
        runs_needed_to_graduate=3,
        description="Single basic actions (e.g. pick one small object) at 30% speed with human approval each step.",
    ),
    TrustLevel.L2_SUPERVISED_CHAIN: TrustPolicy(
        level=TrustLevel.L2_SUPERVISED_CHAIN,
        label="L2 · SUPERVISED CHAIN",
        motion_allowed=True,
        speed_scale=0.60,
        force_scale=0.75,
        requires_hitl_approval=True,
        runs_needed_to_graduate=5,
        description="Multi-step tasks (unload crate, unpack to bench, tend CNC) at 60% speed under operator watch.",
    ),
    TrustLevel.L3_AUTONOMOUS_FROZEN: TrustPolicy(
        level=TrustLevel.L3_AUTONOMOUS_FROZEN,
        label="L3 · AUTONOMOUS FROZEN",
        motion_allowed=True,
        speed_scale=1.00,
        force_scale=1.00,
        requires_hitl_approval=False,
        runs_needed_to_graduate=0,
        description="Full verified YAML skills run autonomously inside ROBOT.md bounds, live meshes, and E-stop guard.",
    ),
}


@dataclass(frozen=True)
class TrustCheckResult:
    allowed: bool
    current_level: TrustLevel
    required_level: TrustLevel
    speed_scale: float
    force_scale: float
    reason: str
    next_step_hint: str


@dataclass
class RobotTrustRecord:
    robot_id: str
    level: TrustLevel = TrustLevel.L0_OBSERVE
    clean_runs_at_level: int = 0
    total_verified_runs: int = 0
    demotions: int = 0
    unlocked_skills: list[str] = field(default_factory=list)
    last_event: str = "initialized_at_L0_OBSERVE"
    updated_at: float = 0.0


class TrustLadder:
    """Evidence-gated progressive trust manager with fail-closed automatic demotion."""

    def __init__(self, state_path: Path | None = None):
        self.state_path = state_path
        self.robots: dict[str, RobotTrustRecord] = {}
        self.history: list[dict[str, Any]] = []
        self.head_sha256: str = "0" * 64
        #: The cell's own robot id; its record is mirrored at the top level of the file.
        self.primary_robot_id: str | None = None
        self._disk_sig: tuple[int, int] | None = None
        self._syncing = False
        #: Called after every demotion with ``(robot_id, reason)``. The gate disarms there: any
        #: demote leaves the motors disarmed, whoever asked for it.
        self.on_demote: Any = None
        if state_path is not None and state_path.exists():
            self._load()

    def _record_event(self, robot_id: str, event: str, details: dict[str, Any]) -> str:
        entry = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "robot_id": robot_id,
            "event": event,
            "details": details,
            "prev_sha256": self.head_sha256,
        }
        digest = sha256_canonical(entry)
        entry["sha256"] = digest
        self.head_sha256 = digest
        self.history.append(entry)
        if self.state_path is not None:
            self._save()
        return digest

    def _save(self) -> None:
        assert self.state_path is not None
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        payload: dict[str, Any] = {
            "schema": TRUST_FILE_SCHEMA,
            "authority": TRUST_FILE_AUTHORITY,
            "head_sha256": self.head_sha256,
            "robots": {
                rid: {**asdict(rec), "level": int(rec.level)}
                for rid, rec in self.robots.items()
            },
            "history": self.history[-100:],
        }
        primary = self._primary_record()
        if primary is not None:
            # Read-only mirror for Workbench readers (`level`, `levelNumber`, `cleanRuns`).
            payload.update(
                {
                    "robot_id": primary.robot_id,
                    "level": WORKBENCH_TIER_NAMES[int(primary.level)],
                    "levelNumber": int(primary.level),
                    "levelName": primary.level.name,
                    "cleanRuns": primary.clean_runs_at_level,
                    "leaseExpiresAt": None,
                    "updatedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                }
            )
        tmp = self.state_path.with_name(self.state_path.name + ".tmp")
        tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        tmp.replace(self.state_path)
        self._disk_sig = self._stat_sig()

    def _primary_record(self) -> RobotTrustRecord | None:
        if self.primary_robot_id and self.primary_robot_id in self.robots:
            return self.robots[self.primary_robot_id]
        if not self.robots:
            return None
        return max(self.robots.values(), key=lambda r: r.updated_at)

    def _stat_sig(self) -> tuple[int, int] | None:
        if self.state_path is None:
            return None
        try:
            st = self.state_path.stat()
        except OSError:
            return None
        return (st.st_mtime_ns, st.st_size)

    def sync_from_disk(self) -> list[dict[str, Any]]:
        """Pick up demotions another process wrote to the trust file (the Workbench, the
        standalone autonomy runner). Only a LOWER tier is ever adopted: a raised tier on disk is
        ignored and overwritten, so robot-gate stays the authority and the two cannot diverge
        upward. Returns the demotions applied."""
        if self.state_path is None or self._syncing:
            return []
        sig = self._stat_sig()
        if sig is None or sig == self._disk_sig:
            return []
        self._syncing = True
        applied: list[dict[str, Any]] = []
        try:
            try:
                raw = json.loads(self.state_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                raw = None
            disk_levels: dict[str, int] = {}
            if isinstance(raw, dict):
                robots = raw.get("robots")
                if isinstance(robots, dict):
                    for rid, rec in robots.items():
                        lvl = parse_level(rec.get("level")) if isinstance(rec, dict) else None
                        if lvl is not None:
                            disk_levels[str(rid)] = lvl
                mirror = parse_level(raw.get("level")) if "level" in raw else None
                if mirror is not None:
                    target = str(raw.get("robot_id") or "") or (
                        self._primary_record().robot_id if self._primary_record() else ""
                    )
                    if target:
                        disk_levels[target] = min(mirror, disk_levels.get(target, mirror))
            raised = False
            for rid, lvl in disk_levels.items():
                rec = self.robots.get(rid)
                if rec is None:
                    continue
                if lvl < int(rec.level):
                    applied.append(
                        self.demote_on_fault(rid, reason="external_demotion_on_disk", target_level=TrustLevel(lvl))
                    )
                elif lvl > int(rec.level):
                    raised = True
            if raised and not applied:
                # A raised tier on disk never stands: rewrite the file from memory.
                self._save()
            elif not applied:
                self._disk_sig = sig
        finally:
            self._syncing = False
        return applied

    def _load(self) -> None:
        assert self.state_path is not None
        raw = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.head_sha256 = str(raw.get("head_sha256", "0" * 64))
        self.history = list(raw.get("history", []))
        for rid, rec in raw.get("robots", {}).items():
            lvl = parse_level(rec.get("level"))
            self.robots[rid] = RobotTrustRecord(
                robot_id=rid,
                level=TrustLevel(lvl if lvl is not None else 0),
                clean_runs_at_level=int(rec.get("clean_runs_at_level", 0)),
                total_verified_runs=int(rec.get("total_verified_runs", 0)),
                demotions=int(rec.get("demotions", 0)),
                unlocked_skills=list(rec.get("unlocked_skills", [])),
                last_event=str(rec.get("last_event", "")),
                updated_at=float(rec.get("updated_at", 0.0)),
            )
        # A demotion written only into the top-level mirror (or a lowered tier) is applied on the
        # first read; a raised tier is never taken from disk.
        self._disk_sig = None

    def _disk_level_view(self, robot_id: str) -> int | None:
        """The tier the trust file holds for ``robot_id`` when it changed since the last sync
        (None when unchanged, missing or unreadable). Reads only."""
        if self.state_path is None:
            return None
        sig = self._stat_sig()
        if sig is None or sig == self._disk_sig:
            return None
        try:
            raw = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(raw, dict):
            return None
        levels: list[int] = []
        robots = raw.get("robots")
        if isinstance(robots, dict) and isinstance(robots.get(robot_id), dict):
            lvl = parse_level(robots[robot_id].get("level"))
            if lvl is not None:
                levels.append(lvl)
        if "level" in raw and str(raw.get("robot_id") or robot_id) == robot_id:
            mirror = parse_level(raw.get("level"))
            if mirror is not None:
                levels.append(mirror)
        return min(levels) if levels else None

    def peek(self, robot_id: str) -> RobotTrustRecord:
        """The record as a status read sees it, writing nothing: a robot not known yet reads as
        L0 with no runs, and a lower tier another process wrote to the trust file is shown
        (``get`` applies it, with its disarm, on the next action)."""
        rec = self.robots.get(robot_id)
        if rec is None:
            rec = RobotTrustRecord(robot_id=robot_id, level=TrustLevel.L0_OBSERVE, updated_at=0.0)
        disk = self._disk_level_view(robot_id)
        if disk is not None and disk < int(rec.level):
            return RobotTrustRecord(
                robot_id=rec.robot_id,
                level=TrustLevel(disk),
                clean_runs_at_level=0,
                total_verified_runs=rec.total_verified_runs,
                demotions=rec.demotions + 1,
                unlocked_skills=list(rec.unlocked_skills),
                last_event="external_demotion_on_disk",
                updated_at=rec.updated_at,
            )
        return rec

    def get(self, robot_id: str) -> RobotTrustRecord:
        self.sync_from_disk()
        if robot_id not in self.robots:
            rec = RobotTrustRecord(robot_id=robot_id, level=TrustLevel.L0_OBSERVE, updated_at=time.time())
            self.robots[robot_id] = rec
            self._record_event(robot_id, "trust.init", {"level": rec.level.name})
        return self.robots[robot_id]

    def check_action(
        self,
        robot_id: str,
        action_name: str,
        *,
        required_level: TrustLevel,
        hitl_approved: bool = False,
    ) -> TrustCheckResult:
        """Gate any robot action against its earned TrustLevel and HiTL requirement."""
        rec = self.get(robot_id)
        pol = TRUST_POLICIES[rec.level]

        if rec.level < required_level:
            needed = max(0, pol.runs_needed_to_graduate - rec.clean_runs_at_level)
            return TrustCheckResult(
                allowed=False,
                current_level=rec.level,
                required_level=required_level,
                speed_scale=pol.speed_scale,
                force_scale=pol.force_scale,
                reason=(
                    f"TRUST_LEVEL_INSUFFICIENT: '{action_name}' requires {required_level.name}, "
                    f"but '{robot_id}' is at {rec.level.name}."
                ),
                next_step_hint=(
                    f"Complete {needed} more verified run(s) at {rec.level.name} and get operator promotion."
                    if needed > 0
                    else f"Ready for operator promotion from {rec.level.name} -> {TrustLevel(rec.level + 1).name}."
                ),
            )

        if required_level > TrustLevel.L0_OBSERVE and pol.requires_hitl_approval and not hitl_approved:
            return TrustCheckResult(
                allowed=False,
                current_level=rec.level,
                required_level=required_level,
                speed_scale=pol.speed_scale,
                force_scale=pol.force_scale,
                reason=f"HITL_APPROVAL_REQUIRED: '{robot_id}' at {rec.level.name} requires explicit human approval before '{action_name}'.",
                next_step_hint="Review the MuJoCo dry-run preview and click Approve (hitl_approved=True).",
            )

        return TrustCheckResult(
            allowed=True,
            current_level=rec.level,
            required_level=required_level,
            speed_scale=pol.speed_scale,
            force_scale=pol.force_scale,
            reason=f"ALLOWED at {rec.level.name} (speed={int(pol.speed_scale*100)}%, force={int(pol.force_scale*100)}%)",
            next_step_hint="Proceed within ROBOT.md bounds.",
        )

    def record_verified_run(self, robot_id: str, skill_name: str) -> dict[str, Any]:
        """Record a sensor-verified, zero-violation run to earn progress toward the next TrustLevel."""
        rec = self.get(robot_id)
        pol = TRUST_POLICIES[rec.level]
        rec.clean_runs_at_level += 1
        rec.total_verified_runs += 1
        if skill_name not in rec.unlocked_skills:
            rec.unlocked_skills.append(skill_name)
        rec.last_event = f"verified:{skill_name}"
        rec.updated_at = time.time()
        ready = (
            rec.level < TrustLevel.L3_AUTONOMOUS_FROZEN
            and rec.clean_runs_at_level >= pol.runs_needed_to_graduate
        )
        sha = self._record_event(
            robot_id,
            "trust.verified_run",
            {
                "skill": skill_name,
                "level": rec.level.name,
                "clean_runs_at_level": rec.clean_runs_at_level,
                "ready_for_promotion": ready,
            },
        )
        return {
            "robot_id": robot_id,
            "level": rec.level.name,
            "clean_runs_at_level": rec.clean_runs_at_level,
            "runs_needed": pol.runs_needed_to_graduate,
            "ready_for_promotion": ready,
            "sha256": sha,
        }

    def promote(self, robot_id: str, *, operator: str, force_demo: bool = False) -> tuple[bool, dict[str, Any]]:
        """Promote a robot by ONE trust level after evidence threshold is met (never silent)."""
        rec = self.get(robot_id)
        if rec.level >= TrustLevel.L3_AUTONOMOUS_FROZEN:
            return False, {"error": f"{robot_id} is already at max level L3_AUTONOMOUS_FROZEN"}

        pol = TRUST_POLICIES[rec.level]
        if not force_demo and rec.clean_runs_at_level < pol.runs_needed_to_graduate:
            return False, {
                "error": (
                    f"EVIDENCE_INCOMPLETE: {robot_id} has {rec.clean_runs_at_level}/{pol.runs_needed_to_graduate} "
                    f"clean verified runs at {rec.level.name}."
                )
            }

        prev = rec.level
        rec.level = TrustLevel(int(rec.level) + 1)
        rec.clean_runs_at_level = 0
        rec.last_event = f"promoted:{prev.name}->{rec.level.name} by {operator}"
        rec.updated_at = time.time()
        sha = self._record_event(
            robot_id,
            "trust.promote",
            {"from": prev.name, "to": rec.level.name, "operator": operator, "force_demo": force_demo},
        )
        return True, {
            "robot_id": robot_id,
            "from": prev.name,
            "to": rec.level.name,
            "policy": asdict(TRUST_POLICIES[rec.level]),
            "sha256": sha,
        }

    def demote_on_fault(self, robot_id: str, *, reason: str, target_level: TrustLevel = TrustLevel.L1_ATOMIC_ASSIST) -> dict[str, Any]:
        """Fail-closed automatic demotion on any hardware change, calibration drift, or safety fault."""
        rec = self.get(robot_id)
        prev = rec.level
        new_lvl = min(rec.level, target_level)
        rec.level = new_lvl
        rec.clean_runs_at_level = 0
        rec.demotions += 1
        rec.last_event = f"demoted:{prev.name}->{new_lvl.name} ({reason})"
        rec.updated_at = time.time()
        try:
            sha = self._record_event(
                robot_id,
                "trust.auto_demote",
                {"from": prev.name, "to": new_lvl.name, "reason": reason},
            )
        finally:
            # The level is lowered in memory above; the motors are disarmed even when the file
            # write fails.
            if self.on_demote is not None:
                self.on_demote(robot_id, reason)
        return {
            "robot_id": robot_id,
            "from": prev.name,
            "to": new_lvl.name,
            "reason": reason,
            "sha256": sha,
        }

    def snapshot(self) -> dict[str, Any]:
        out = {}
        for rid, rec in self.robots.items():
            pol = TRUST_POLICIES[rec.level]
            out[rid] = {
                "level": int(rec.level),
                "level_name": rec.level.name,
                "label": pol.label,
                "speed_scale": pol.speed_scale,
                "force_scale": pol.force_scale,
                "requires_hitl": pol.requires_hitl_approval,
                "clean_runs_at_level": rec.clean_runs_at_level,
                "runs_needed_to_graduate": pol.runs_needed_to_graduate,
                "ready_for_promotion": (
                    rec.level < TrustLevel.L3_AUTONOMOUS_FROZEN
                    and rec.clean_runs_at_level >= pol.runs_needed_to_graduate
                ),
                "total_verified_runs": rec.total_verified_runs,
                "demotions": rec.demotions,
                "unlocked_skills": list(rec.unlocked_skills),
                "last_event": rec.last_event,
            }
        return {"head_sha256": self.head_sha256, "robots": out}
