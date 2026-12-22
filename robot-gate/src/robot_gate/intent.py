"""Structured Intent Plans, Swept-Path Sim Dry-Run, Postcondition Verification & Skill Freeze.

Closes the LLM -> Accuracy & Intent loop:
  1. LLM submits a structured IntentPlan (goal + multi-step waypoints + sensor postconditions).
  2. `dry_run_plan()` validates EVERY step AND interpolated swept segments between steps against
     ROBOT.md workspace/exclusion bounds, force/velocity limits, tool allowlist, and optional
     MuJoCo 4.0 forward physics on the measured-friction model.
  3. `execute_verified_plan()` enforces that the plan passed dry-run, invokes each bounded step,
     verifies deterministic sensor postconditions (gripper width, load, TCP accuracy, vision),
     auto-retries up to `max_retries`, and returns actionable recovery hints instead of
     hallucinated success.
  4. `freeze_verified_skill()` saves a 100%-verified plan to `skills/<name>.yaml` for fast,
     repeatable, zero-LLM-jitter production execution.
"""

from __future__ import annotations

import hashlib
import json
import math
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

import yaml

from .audit import append_audit_record
from .gate import GateConfig, _run_optional_mujoco_smoke
from .manifest import EmbodimentSpec, load_manifest
from .server import RobotGateRuntime


@dataclass(frozen=True)
class Postcondition:
    """Deterministic post-step sensor verification contract."""

    gripper_width_mm: tuple[float, float] | None = None
    min_load_ratio: float | None = None
    tcp_tolerance_mm: float | None = None
    max_contact_force_n: float | None = None
    camera_object_detected: str | None = None

    @classmethod
    def from_dict(cls, d: dict[str, Any] | None) -> Postcondition | None:
        if not d:
            return None
        gw = d.get("gripper_width_mm")
        return cls(
            gripper_width_mm=(float(gw[0]), float(gw[1])) if gw is not None else None,
            min_load_ratio=float(d["min_load_ratio"]) if d.get("min_load_ratio") is not None else None,
            tcp_tolerance_mm=float(d["tcp_tolerance_mm"]) if d.get("tcp_tolerance_mm") is not None else None,
            max_contact_force_n=(
                float(d["max_contact_force_n"]) if d.get("max_contact_force_n") is not None else None
            ),
            camera_object_detected=(
                str(d["camera_object_detected"]) if d.get("camera_object_detected") else None
            ),
        )


@dataclass(frozen=True)
class PlanStep:
    name: str
    tool: str
    target_xyz_m: tuple[float, float, float]
    force_n: float = 0.0
    velocity_mps: float = 0.15
    postcondition: Postcondition | None = None
    max_retries: int = 1

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> PlanStep:
        xyz = d["target_xyz_m"]
        if not isinstance(xyz, (list, tuple)) or len(xyz) != 3:
            raise ValueError(f"Step '{d.get('name', '?')}' target_xyz_m must be [x, y, z]")
        return cls(
            name=str(d.get("name", "step")),
            tool=str(d.get("tool", "arm.move_bounded")),
            target_xyz_m=(float(xyz[0]), float(xyz[1]), float(xyz[2])),
            force_n=float(d.get("force_n", 0.0)),
            velocity_mps=float(d.get("velocity_mps", 0.15)),
            postcondition=Postcondition.from_dict(d.get("postcondition")),
            max_retries=max(0, int(d.get("max_retries", 1))),
        )


@dataclass(frozen=True)
class IntentPlan:
    goal: str
    steps: list[PlanStep]

    def canonical_payload(self) -> dict[str, Any]:
        return {
            "goal": self.goal,
            "steps": [asdict(s) for s in self.steps],
        }

    def canonical_bytes(self) -> bytes:
        """The exact bytes `plan_hash` is taken over. Clients hash these bytes and draw the
        approval card from them; they never re-serialize the plan."""
        return json.dumps(self.canonical_payload(), sort_keys=True, separators=(",", ":")).encode("utf-8")

    def plan_hash(self) -> str:
        return hashlib.sha256(self.canonical_bytes()).hexdigest()

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> IntentPlan:
        raw_steps = d.get("steps")
        if not isinstance(raw_steps, list) or not raw_steps:
            raise ValueError("IntentPlan must contain a non-empty 'steps' list")
        return cls(
            goal=str(d.get("goal", "unnamed_intent")),
            steps=[PlanStep.from_dict(s) for s in raw_steps],
        )


@dataclass(frozen=True)
class DryRunResult:
    approved: bool
    plan_hash: str
    embodiment: str
    checked_steps: int
    swept_samples_checked: int
    failures: list[str] = field(default_factory=list)
    min_cbf_margin_m: float = 0.0
    mujoco_status: str = "not_configured"
    ts_utc: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class PostconditionResult:
    passed: bool
    code: str
    checks: list[str] = field(default_factory=list)
    failures: list[str] = field(default_factory=list)
    recovery_hint: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class StepExecutionRecord:
    step_name: str
    attempts: int
    decision: str
    postcondition_passed: bool
    postcondition_code: str
    recovery_hint: str = ""
    failures: list[str] = field(default_factory=list)


#: What a run of an ``intent.plan`` did, for a screen.
PLAN_CHECKED = "The plan passed its checks. The arm did not move."
PLAN_NOT_CHECKED = "The plan did not pass its checks. The arm did not move."


@dataclass(frozen=True)
class PlanExecutionResult:
    succeeded: bool
    plan_hash: str
    goal: str
    completed_steps: int
    total_steps: int
    step_records: list[StepExecutionRecord] = field(default_factory=list)
    error: str | None = None
    recovery_hint: str = ""
    code: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": "ALLOW" if self.succeeded else "DENY",
            "allowed": self.succeeded,
            "code": self.code,
            "succeeded": self.succeeded,
            "plan_hash": self.plan_hash,
            "goal": self.goal,
            "completed_steps": self.completed_steps,
            "total_steps": self.total_steps,
            "step_records": [asdict(r) for r in self.step_records],
            "error": self.error,
            "recovery_hint": self.recovery_hint,
            # Added: a plan is checked step by step and its sensor readings are simulated. It
            # writes nothing to a servo, whatever ``succeeded`` says.
            "executed_on_hardware": False,
            "plain": PLAN_CHECKED if self.succeeded else PLAN_NOT_CHECKED,
        }


def _interpolate_segment(
    p0: tuple[float, float, float],
    p1: tuple[float, float, float],
    samples: int = 10,
) -> list[tuple[float, float, float]]:
    pts: list[tuple[float, float, float]] = []
    for i in range(1, samples):
        t = i / samples
        pts.append(
            (
                p0[0] + t * (p1[0] - p0[0]),
                p0[1] + t * (p1[1] - p0[1]),
                p0[2] + t * (p1[2] - p0[2]),
            )
        )
    return pts


def dry_run_plan(
    workspace_root: Path,
    config: GateConfig,
    plan: IntentPlan,
    *,
    swept_samples: int = 10,
) -> DryRunResult:
    """Validate every waypoint + swept segments + optional MuJoCo 4.0 physics before any motion."""
    root = workspace_root.resolve()
    manifest = load_manifest(root / config.manifest_path)
    emb: EmbodimentSpec = manifest.get_embodiment(config.embodiment)

    failures: list[str] = []
    min_h = float("inf")
    swept_count = 0

    prev_xyz: tuple[float, float, float] | None = None
    for idx, step in enumerate(plan.steps):
        ok, h_val, reason = emb.evaluate_point(
            step.target_xyz_m,
            force_n=step.force_n,
            velocity_mps=step.velocity_mps,
            tool_name=step.tool,
        )
        min_h = min(min_h, h_val)
        if not ok:
            failures.append(f"step[{idx}] '{step.name}' blocked: {reason}")

        # Check swept straight-line path from previous step to catch mid-flight exclusion collisions
        if prev_xyz is not None:
            for s_idx, mid in enumerate(_interpolate_segment(prev_xyz, step.target_xyz_m, swept_samples), start=1):
                swept_count += 1
                m_ok, m_h, m_reason = emb.evaluate_point(
                    mid,
                    force_n=step.force_n,
                    velocity_mps=step.velocity_mps,
                    tool_name=step.tool,
                )
                min_h = min(min_h, m_h)
                if not m_ok:
                    failures.append(
                        f"swept path step[{idx - 1}]->step[{idx}] ('{step.name}', sample {s_idx}/{swept_samples}) collision: {m_reason}"
                    )
                    break
        prev_xyz = step.target_xyz_m

    mj_status = "not_configured"
    if config.mjcf_path:
        mjcf_full = root / config.mjcf_path
        if not mjcf_full.exists():
            mj_status = f"missing:{config.mjcf_path}"
            failures.append(f"configured mjcf_path missing: {config.mjcf_path}")
        else:
            mj_ok, mj_msg = _run_optional_mujoco_smoke(mjcf_full)
            mj_status = mj_msg
            if not mj_ok:
                failures.append(mj_msg)

    approved = len(failures) == 0
    res = DryRunResult(
        approved=approved,
        plan_hash=plan.plan_hash(),
        embodiment=emb.name,
        checked_steps=len(plan.steps),
        swept_samples_checked=swept_count,
        failures=failures,
        min_cbf_margin_m=round(0.0 if min_h == float("inf") else min_h, 4),
        mujoco_status=mj_status,
        ts_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    )

    append_audit_record(
        root / config.audit_path,
        event="intent.dry_run",
        decision="ALLOW" if approved else "DENY",
        details={
            "goal": plan.goal,
            "plan_hash": res.plan_hash[:16],
            "steps": len(plan.steps),
            "swept_samples": swept_count,
            "failures": failures[:5],
        },
    )
    return res


def verify_postcondition(
    postcondition: Postcondition | None,
    target_xyz_m: tuple[float, float, float],
    observed: dict[str, Any],
) -> PostconditionResult:
    """Deterministically verify real post-step sensor readings against expected task intent."""
    if postcondition is None:
        return PostconditionResult(passed=True, code="NO_POSTCONDITION", checks=["none_required"])

    checks: list[str] = []
    failures: list[str] = []
    code = "VERIFIED"
    hints: list[str] = []

    if postcondition.gripper_width_mm is not None:
        lo, hi = postcondition.gripper_width_mm
        gw = observed.get("gripper_width_mm")
        if gw is None:
            failures.append("missing observed gripper_width_mm")
            code = "MISSING_TELEMETRY"
            hints.append("Ensure gripper encoder telemetry is enabled before verifying grasps.")
        else:
            gw_f = float(gw)
            checks.append(f"gripper_width={gw_f:.1f}mm in [{lo:.1f}, {hi:.1f}]mm")
            if gw_f < lo:
                failures.append(f"EMPTY_GRASP: gripper closed to {gw_f:.1f}mm (< min part width {lo:.1f}mm)")
                code = "EMPTY_GRASP"
                hints.append(
                    f"Gripper closed on empty air ({gw_f:.1f}mm < {lo:.1f}mm). Re-check camera pose, lower approach Z by 3mm, and re-dry-run."
                )
            elif gw_f > hi:
                failures.append(f"OVERSIZE_OBSTRUCTION: gripper stopped at {gw_f:.1f}mm (> max {hi:.1f}mm)")
                code = "OBSTRUCTION"
                hints.append(
                    f"Gripper hit an obstruction ({gw_f:.1f}mm > {hi:.1f}mm). Retract +20mm Z and inspect alignment."
                )

    if postcondition.min_load_ratio is not None:
        lr = observed.get("load_ratio")
        if lr is None:
            failures.append("missing observed load_ratio")
            code = "MISSING_TELEMETRY" if code == "VERIFIED" else code
        else:
            lr_f = float(lr)
            checks.append(f"load_ratio={lr_f:.3f} >= {postcondition.min_load_ratio:.3f}")
            if lr_f < postcondition.min_load_ratio:
                failures.append(
                    f"LOW_LOAD: actuator load {lr_f:.3f} < min expected {postcondition.min_load_ratio:.3f} (part likely not held)"
                )
                code = "EMPTY_GRASP" if code == "VERIFIED" else code
                hints.append("Servo load did not rise after grasp — part may have slipped or been missed.")

    if postcondition.tcp_tolerance_mm is not None:
        obs_tcp = observed.get("tcp_mm")
        if obs_tcp is None or len(obs_tcp) != 3:
            failures.append("missing observed tcp_mm")
            code = "MISSING_TELEMETRY" if code == "VERIFIED" else code
        else:
            tgt_mm = (target_xyz_m[0] * 1000.0, target_xyz_m[1] * 1000.0, target_xyz_m[2] * 1000.0)
            dx = float(obs_tcp[0]) - tgt_mm[0]
            dy = float(obs_tcp[1]) - tgt_mm[1]
            dz = float(obs_tcp[2]) - tgt_mm[2]
            err_mm = math.sqrt(dx * dx + dy * dy + dz * dz)
            checks.append(f"tcp_err={err_mm:.2f}mm <= {postcondition.tcp_tolerance_mm:.2f}mm")
            if err_mm > postcondition.tcp_tolerance_mm:
                failures.append(
                    f"TCP_MISMATCH: error {err_mm:.2f}mm > limit {postcondition.tcp_tolerance_mm:.2f}mm (delta=[{dx:+.1f}, {dy:+.1f}, {dz:+.1f}]mm)"
                )
                code = "TCP_MISMATCH" if code == "VERIFIED" else code
                hints.append(
                    f"Arm missed target by {err_mm:.2f}mm (dx={dx:+.1f}, dy={dy:+.1f}, dz={dz:+.1f}mm). Run 60s calibration check or compensate offset."
                )

    if postcondition.max_contact_force_n is not None:
        obs_f = observed.get("contact_force_n")
        if obs_f is not None:
            f_val = float(obs_f)
            checks.append(f"contact_force={f_val:.1f}N <= {postcondition.max_contact_force_n:.1f}N")
            if f_val > postcondition.max_contact_force_n:
                failures.append(
                    f"FORCE_EXCEEDED: contact force {f_val:.1f}N > {postcondition.max_contact_force_n:.1f}N"
                )
                code = "FORCE_EXCEEDED" if code == "VERIFIED" else code
                hints.append("Excessive contact force detected — back off along approach axis and reduce velocity.")

    if postcondition.camera_object_detected is not None:
        detected = observed.get("detected_objects") or []
        checks.append(f"vision_contains('{postcondition.camera_object_detected}')")
        if postcondition.camera_object_detected not in detected:
            failures.append(
                f"VISION_UNCONFIRMED: '{postcondition.camera_object_detected}' not seen in camera detections {detected}"
            )
            code = "VISION_UNCONFIRMED" if code == "VERIFIED" else code
            hints.append(
                f"Camera did not confirm '{postcondition.camera_object_detected}'. Re-acquire scene pose before continuing."
            )

    passed = len(failures) == 0
    return PostconditionResult(
        passed=passed,
        code="VERIFIED" if passed else code,
        checks=checks,
        failures=failures,
        recovery_hint=" ".join(hints),
    )


SensorObserver = Callable[[PlanStep, int], dict[str, Any]]


def _default_sim_observer(step: PlanStep, _attempt: int) -> dict[str, Any]:
    """Synthetic nominal sensor reading used when running in SIM mode without live sensors."""
    obs: dict[str, Any] = {
        "tcp_mm": [
            round(step.target_xyz_m[0] * 1000.0, 2),
            round(step.target_xyz_m[1] * 1000.0, 2),
            round(step.target_xyz_m[2] * 1000.0, 2),
        ],
        "contact_force_n": step.force_n,
        "load_ratio": 0.18,
    }
    if step.postcondition is not None:
        if step.postcondition.gripper_width_mm is not None:
            lo, hi = step.postcondition.gripper_width_mm
            obs["gripper_width_mm"] = round(0.5 * (lo + hi), 2)
        if step.postcondition.min_load_ratio is not None:
            obs["load_ratio"] = round(max(0.18, step.postcondition.min_load_ratio + 0.05), 3)
        if step.postcondition.camera_object_detected is not None:
            obs["detected_objects"] = [step.postcondition.camera_object_detected]
    return obs


def execute_verified_plan(
    runtime: RobotGateRuntime,
    plan: IntentPlan,
    *,
    dry_run: DryRunResult,
    sensor_observer: SensorObserver | None = None,
    authorization: Any = None,
    zone_id: str | None = None,
    actor_id: str | None = None,
) -> PlanExecutionResult:
    """Execute a dry-run-approved plan step-by-step with postcondition checks & retries.

    While the runtime is armed (live), the plan runs only with `authorization`: a signed RCAN
    AUTHORIZE for the pending `intent.plan` item of exactly this plan. In simulation nothing
    changes.
    """
    p_hash = plan.plan_hash()
    audit_path = runtime.root / runtime.config.audit_path

    if not dry_run.approved or dry_run.plan_hash != p_hash:
        err = "plan was not dry-run approved or changed after dry-run; call dry_run_plan first"
        append_audit_record(
            audit_path,
            event="intent.execute",
            decision="DENY",
            details={"goal": plan.goal, "plan_hash": p_hash[:16], "reason": err},
        )
        return PlanExecutionResult(
            succeeded=False,
            plan_hash=p_hash,
            goal=plan.goal,
            completed_steps=0,
            total_steps=len(plan.steps),
            error=err,
            recovery_hint="Run robot_dry_run_plan on the current plan and resolve any collisions first.",
        )

    if hasattr(runtime, "evaluate_local_fabric_and_zone_gates"):
        fg_ok, fg_code, fg_reason, _ = runtime.evaluate_local_fabric_and_zone_gates(
            actor_id=actor_id,
            zone_id=zone_id,
        )
        if not fg_ok:
            err = f"{fg_code}: {fg_reason}"
            append_audit_record(
                audit_path,
                event="intent.execute",
                decision="DENY",
                details={"goal": plan.goal, "plan_hash": p_hash[:16], "reason": err[:240], "code": fg_code},
            )
            return PlanExecutionResult(
                succeeded=False,
                plan_hash=p_hash,
                goal=plan.goal,
                completed_steps=0,
                total_steps=len(plan.steps),
                error=err,
                recovery_hint="Resolve active SensorFabric hard-gate violations or acquire the required ZoneLease before executing.",
                code=fg_code,
            )

    if runtime.mode == "armed":
        from .hitl import PLAN_KIND_INTENT, HitlDenied

        try:
            runtime.hitl.spend(runtime.hitl.check_plan(
                authorization, plan_kind=PLAN_KIND_INTENT, plan_bytes=plan.canonical_bytes()
            ))
        except HitlDenied as exc:
            err = f"{exc.code}: {exc.reason}"
            append_audit_record(
                audit_path,
                event="intent.execute",
                decision="DENY",
                details={"goal": plan.goal, "plan_hash": p_hash[:16], "reason": err, "code": exc.code},
            )
            return PlanExecutionResult(
                succeeded=False,
                plan_hash=p_hash,
                goal=plan.goal,
                completed_steps=0,
                total_steps=len(plan.steps),
                error=err,
                recovery_hint="Live plans need a signed AUTHORIZE for the pending item from POST /v1/plan/dry-run.",
                code=exc.code,
            )

    observer = sensor_observer or _default_sim_observer
    records: list[StepExecutionRecord] = []
    completed = 0

    for step in plan.steps:
        attempts = 0
        step_ok = False
        last_decision = "DENY"
        last_post = PostconditionResult(passed=False, code="NOT_RUN")

        while attempts <= step.max_retries:
            attempts += 1
            inv_kwargs: dict[str, Any] = {
                "tool": step.tool,
                "target_xyz_m": step.target_xyz_m,
                "force_n": step.force_n,
                "velocity_mps": step.velocity_mps,
            }
            if zone_id is not None:
                inv_kwargs["zone_id"] = zone_id
            if actor_id is not None:
                inv_kwargs["actor_id"] = actor_id
            inv = runtime.invoke(**inv_kwargs)
            last_decision = str(inv.get("decision", "DENY"))
            if last_decision != "ALLOW":
                last_post = PostconditionResult(
                    passed=False,
                    code="GATE_DENIED",
                    failures=[str(inv.get("reason", "denied by gateway"))],
                    recovery_hint="Action blocked by deterministic gate; re-check latch/estop/bounds.",
                )
                break  # Never retry a hard safety gate refusal

            obs = observer(step, attempts)
            last_post = verify_postcondition(step.postcondition, step.target_xyz_m, obs)
            append_audit_record(
                audit_path,
                event="intent.postcondition",
                decision="ALLOW" if last_post.passed else "DENY",
                details={
                    "step": step.name,
                    "attempt": attempts,
                    "code": last_post.code,
                    "failures": last_post.failures,
                },
            )
            if last_post.passed:
                step_ok = True
                break

        records.append(
            StepExecutionRecord(
                step_name=step.name,
                attempts=attempts,
                decision=last_decision,
                postcondition_passed=last_post.passed,
                postcondition_code=last_post.code,
                recovery_hint=last_post.recovery_hint,
                failures=last_post.failures,
            )
        )
        if not step_ok:
            return PlanExecutionResult(
                succeeded=False,
                plan_hash=p_hash,
                goal=plan.goal,
                completed_steps=completed,
                total_steps=len(plan.steps),
                step_records=records,
                error=f"Step '{step.name}' failed ({last_post.code}) after {attempts} attempt(s)",
                recovery_hint=last_post.recovery_hint,
            )
        completed += 1

    # No trust ladder run is recorded here: this path writes nothing to the arm, so an approved
    # intent.plan is not a clean live run (bob.move, the gripper and bob.sequence record theirs).
    append_audit_record(
        audit_path,
        event="intent.complete",
        decision="ALLOW",
        details={"goal": plan.goal, "plan_hash": p_hash[:16], "steps": completed},
    )
    return PlanExecutionResult(
        succeeded=True,
        plan_hash=p_hash,
        goal=plan.goal,
        completed_steps=completed,
        total_steps=len(plan.steps),
        step_records=records,
    )


def safe_skill_name(skill_name: str) -> str:
    """The file stem a skill is saved under: letters, digits, ``-`` and ``_`` (others become ``_``)."""
    safe_name = "".join(c if (c.isalnum() or c in "-_") else "_" for c in str(skill_name).strip())
    if not safe_name:
        raise ValueError("skill_name must contain alphanumeric characters")
    return safe_name


def frozen_skill_digest(file_name: str, content: str) -> str:
    """The digest the gate knows a frozen skill by (the same value ``_discover_frozen_skills``
    gives and the L3 lease names): SHA-256 over RFC 8785 ``{"file", "content"}``."""
    from .bounded_bridge import sha256_canonical

    return sha256_canonical({"file": file_name, "content": content})


def frozen_skill_text(
    config: GateConfig,
    plan: IntentPlan,
    exec_result: PlanExecutionResult,
    skill_name: str,
    *,
    frozen_at_utc: str | None = None,
) -> tuple[str, str]:
    """``(safe_name, yaml_text)`` of the skill file a freeze would write, byte for byte, so a
    person can approve exactly that file (robot-gate 0.10.0, G2)."""
    if not exec_result.succeeded or exec_result.plan_hash != plan.plan_hash():
        raise ValueError("Cannot freeze skill: execution did not succeed or plan_hash does not match")
    safe_name = safe_skill_name(skill_name)
    doc = {
        "schema_version": "1.0",
        "skill_name": safe_name,
        "goal": plan.goal,
        "embodiment": config.embodiment,
        "verified_plan_hash": plan.plan_hash(),
        "frozen_at_utc": frozen_at_utc or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "steps": [asdict(s) for s in plan.steps],
    }
    return safe_name, yaml.safe_dump(doc, sort_keys=False)


def write_frozen_skill(
    workspace_root: Path,
    config: GateConfig,
    safe_name: str,
    text: str,
    *,
    plan_hash: str,
    audit_extra: dict[str, Any] | None = None,
) -> Path:
    """Write ``skills/<safe_name>.yaml`` with exactly ``text`` and its ``skill.frozen`` audit row."""
    root = workspace_root.resolve()
    skills_dir = root / "skills"
    skills_dir.mkdir(parents=True, exist_ok=True)
    out_path = skills_dir / f"{safe_skill_name(safe_name)}.yaml"
    out_path.write_text(text, encoding="utf-8")
    append_audit_record(
        root / config.audit_path,
        event="skill.frozen",
        decision="ALLOW",
        details={"skill": out_path.stem, "plan_hash": plan_hash[:16], "path": str(out_path.name),
                 **(audit_extra or {})},
    )
    return out_path


def freeze_verified_skill(
    workspace_root: Path,
    config: GateConfig,
    plan: IntentPlan,
    exec_result: PlanExecutionResult,
    skill_name: str,
) -> Path:
    """Freeze a 100%-verified plan into `skills/<skill_name>.yaml` for repeatable playback.

    This library call writes the file with no approval. The gate's own freeze paths
    (``POST /v1/skills/freeze``, the MCP ``robot_freeze_skill`` tool) never call it: since
    robot-gate 0.10.0 (G2) a freeze over the gate needs a person's signed ``skill.freeze``
    approval bound to the skill's digest."""
    safe_name, text = frozen_skill_text(config, plan, exec_result, skill_name)
    return write_frozen_skill(workspace_root, config, safe_name, text, plan_hash=plan.plan_hash())
