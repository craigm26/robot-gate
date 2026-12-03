---
description: Run a deterministic 5-stage swept-path and whole-arm collision pre-flight check before any robot motion.
argument-hint: "[pose: home|ready|inspect_mat|retract | target [x,y,z] | demoMove]"
---

# Pre-Flight Verified Motion Check

Preview a proposed robot move deterministically in zero-actuation mode before requesting human-confirmed execution.

Arguments passed by operator: `$ARGUMENTS`

## Steps

1. **Verify cell readiness**:
   - Call `get_cell_status` if cell state is not yet loaded to confirm `ROBOT.md` signature validity (ML-DSA-65 + Ed25519), active trust tier (`L0_OBSERVE` vs `L1+`), workspace bounds, and that no `software_hold` or `.robot-gate/fault.json` is active.
2. **Run deterministic pre-flight preview (`propose_motion`)**:
   - Parse `$ARGUMENTS` into `pose` (`home`, `ready`, `inspect_mat`, `retract`), `target_m` (`[x, y, z]` in metres), `steps`, or `demoMove` (`safe_approach`, `over_tray`, `tray_collision`, `workspace_breach`, `home`). If no argument is given, preview `demoMove: "safe_approach"` or `pose: "ready"`.
   - Call `propose_motion` (zero actuation) to evaluate workspace bounds, keep-out obstacles, whole-arm links (`TCP`, `WRIST`, `FOREARM`, `UPPER_ARM`), and velocity/force caps, and render the inline Motion Approval card.
3. **Report clearance clearly & enforce the gate**:
   - Summarize the verdict (`ALLOW` or `DENY`), minimum clearance (mm), and any colliding link or `safeZLiftM` suggestion in 2-4 plain-English lines.
   - On `DENY`, **STOP** immediately and propose a collision-free revised path. Never bypass `robot-gate` via raw shell, ROS, or serial motor commands.
4. **Human & physical E-stop confirmation before execution**:
   - In `L0_OBSERVE`, motors stay locked; direct the operator to `open_workbench(tab="cell")` to promote to `L1_ATOMIC` and arm live hardware only after verifying workspace clearance and a hardwired **ISO 13850** E-stop.
   - Only after explicit human approval of an `ALLOW` plan, call `execute_verified_motion` with the exact `planHash`, `humanConfirmed: true`, and `estopVerified: true`. Always remind the operator that software gating provides **0 PL/SIL** credit and never replaces a hardwired **ISO 13850** E-stop.
