---
name: preflight-move
description: Preview a collision-checked robot arm move in the inline Motion Approval card before requesting human-confirmed execution.
---

# Pre-Flight Verified Motion

Use this skill whenever the operator asks to test, preview, or execute a robot arm movement. Never bypass this two-step workflow with direct shell, ROS, or serial motor commands.

## Workflow

1. **Check Cell Readiness**:
   - Call `get_cell_status` if cell state is not already known to confirm `ROBOT.md` signature validity, workspace bounds, active trust tier (`L0_OBSERVE` vs `L1+`), and whether `software_hold` or a fault is active.

2. **Preview with `propose_motion` (Zero Actuation)**:
   - Call `propose_motion` using the cleanest matching input:
     - Named pose shorthand: `pose` (`"home"`, `"ready"`, `"inspect_mat"`, or `"retract"`).
     - Single Cartesian target: `target_m: [x, y, z]` (plus optional `velocity_mps`, `force_n`, `label`).
     - Multi-step waypoint sequence: `steps: [{ target_m, velocity_mps, force_n, label }, ...]`.
     - Quick 1-turn test scenario: `demoMove` (`"safe_approach"`, `"over_tray"`, `"tray_collision"`, `"workspace_breach"`, `"home"`).
   - `propose_motion` renders the inline Motion Approval card with the 5-stage swept-path verdict, clearance margin (mm), Sim/Live/Armed state, and exact `planHash`.

3. **Plain-English Review Alongside the Card**:
   - Keep chat text to 2-4 concise plain-English lines summarizing the verdict, clearance margin, and whether motors are locked in read-only Observe mode (`L0_OBSERVE`). Do not dump raw JSON or joint arrays.

4. **Handle DENY Verdicts Safely**:
   - If `propose_motion` returns `DENY` (keep-out collision, workspace wall breach, limit violation, invalid signature, or active Software HOLD), **STOP** and do not attempt execution.
   - Use the returned `hitBox` / `safeZLiftM` suggestion (or adjust X/Y waypoints) to propose a clean collision-free path, or open `open_workbench(tab="bounds")` if the operator intentionally needs to update bounds.

5. **Human-Confirmed Execution (`execute_verified_motion`)**:
   - If the cell is still in read-only `L0_OBSERVE`, explain that motors stay locked in Observe mode and direct the operator to `open_workbench(tab="cell")` to verify workspace clearance and their physical ISO 13850 E-stop, promote to `L1_ATOMIC`, and arm live hardware motors if connected to `:8785`.
   - When ready to execute an `ALLOW` plan in `L1+`, pass the exact `planHash` returned by `propose_motion` along with `humanConfirmed: true` and `estopVerified: true` to `execute_verified_motion` (the PreToolUse safety hook will always prompt for explicit human confirmation).

6. **Receipts & Hold Readiness**:
   - Every verified preview and move is recorded in `.robot-gate/gate_receipt.json` and hash-chained into `.robot-gate/audit_log.jsonl` (verifiable via `robot-gate verify` or `uvx --from "robot-gate>=0.5.1" robot-gate verify`).
   - Keep `software_hold` ready on any anomaly (reminding the operator that software checks and HOLD provide **0 PL/SIL** credit and never replace a physical **ISO 13850 E-stop**).
