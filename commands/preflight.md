---
description: Run a deterministic 5-stage swept-path, whole-arm, and joint-stop pre-flight check using zero-IK marks, nudges, poses, joints, gripper, or waypoints before any robot motion.
argument-hint: "[target_mark <name> [hover|pick|place|inspect] | relative_m [dx,dy,dz] | pose | joints_deg | gripper_pct | target_m | demoMove]"
---

# Pre-Flight Verified Motion Check

Arguments: `$ARGUMENTS`

1. **Check readiness:** Call `get_cell_status` to confirm `ROBOT.md` signature validity (`pqc-hybrid-v1`: ML-DSA-65 + Ed25519), trust tier (`L0_OBSERVE` vs `L1+`), bounds, `kinematics.jointHeadroom`, `cameras`/`iphoneParticipant`, `servoTelemetry`, and absence of `software_hold` or `.robot-gate/fault.json`.
2. **Preview (`propose_motion`, zero actuation):** Parse `$ARGUMENTS` into `target_mark` + `action` (check `get_scene_marks`/`annotate_scene` first), `relative_m`, `pose` (`home` | `ready` | `inspect_mat` | `retract`), `joints_deg`/`joint_deltas_deg`/`gripper_pct`, `target_m`, `steps`, or `demoMove` (default `demoMove: "safe_approach"` or `pose: "ready"`). Renders the inline Motion Approval card with 5-stage Envelope 0.2 clearance and physical joint safe stops (e.g. SO-ARM101 `wrist_flex <= +23.5 deg`).
3. **Enforce the gate:** Summarize verdict, clearance (mm), tight headroom, or `safeZLiftM` in 2-4 plain-English lines. On `DENY`, **STOP** and revise cleanly; never bypass `robot-gate` via raw shell, ROS, `DeviceLayer`, or serial commands.
4. **Human + E-stop execution:** In `L0_OBSERVE`, direct the operator to `open_workbench(tab="cell")` to verify workspace clearance and the stop means declared in `ROBOT.md` and confirmed by a person (a hardwired **ISO 13850** E-stop where the risk assessment calls for one), promote to `L1_ATOMIC` (`L1_ATOMIC_ASSIST` in the trust API), and arm hardware. Execute `ALLOW` plans only via `execute_verified_motion(planHash, humanConfirmed: true, estopVerified: true)`, then verify with `get_scene_marks(includeServos: true)`. Remind the operator that software gating provides **0 PL/SIL** credit and never replaces the declared stop means (a software HOLD is never one).
