---
name: preflight-move
description: Preview a collision-checked robot arm move in the inline Motion Approval card using zero-IK scene marks, nudges, named poses, joints, gripper, or Cartesian waypoints before requesting human-confirmed execution.
---

# Pre-Flight Verified Motion

Use for every arm or gripper move preview or execution. Never bypass with raw shell, ROS, `DeviceLayer`, or serial motor commands.

## Workflow

1. **Check Cell Readiness:** Call `get_cell_status` to confirm Ed25519 `ROBOT.md` signature validity, trust tier (`L0_OBSERVE` vs `L1+`), workspace bounds, `kinematics.jointHeadroom`, `cameras`/`iphoneParticipant`, `servoTelemetry`, and absence of `software_hold` or `.robot-gate/fault.json`. For named tabletop objects, check `get_scene_marks` / `annotate_scene` first.
2. **Preview with `propose_motion` (Zero Actuation, Zero-IK):**
   - `target_mark` + `action` (`hover` | `pick` | `place` | `inspect`, optional `approach_m=0.06`, `gripper_pct`)
   - `relative_m: [dx, dy, dz]` (metres relative to TCP)
   - `pose` (`home` | `ready` | `inspect_mat` | `retract`)
   - `joints_deg`, `joint_deltas_deg`, and/or `gripper_pct` (`0..100`) - runs 3D FK (`computeArmLinks3D`), 5-stage Envelope 0.2 clearance, and physical joint safe stops (e.g. SO-ARM101 `wrist_flex <= +23.5 deg`)
   - `target_m`, `steps`, or `demoMove` (`safe_approach`, `over_tray`, `tray_collision`, `workspace_breach`, `home`)
   - Renders the inline Motion Approval card (`startArmLinks3D` -> `targetArmLinks3D`, clearance mm, `planHash`).
3. **Review & Handle `DENY` Safely:** Summarize verdict, clearance (mm), tight headroom, and `L0_OBSERVE` status in 2-4 plain-English lines. On `DENY`, **STOP** and revise via `hitBox`, `safeZLiftM`, or joint headroom, or open `open_workbench(tab="bounds")` if signed bounds genuinely need editing.
4. **Optional Sim Rehearsal:** For tight clutter, export `.robot-gate/sim_handoff.json` from the Workbench or rehearse in MuJoCo Studio (`operate-robot`) while keeping `robot-gate` (`:8785`) as the sole actuator bus owner.
5. **Confirm E-Stop, Execute & Verify:**
   - In `L0_OBSERVE`, direct the operator to `open_workbench(tab="cell")` to confirm workspace clearance + hardwired **ISO 13850 E-stop**, promote to `L1_ATOMIC`, and arm motors.
   - Execute an `ALLOW` plan only via `execute_verified_motion(planHash, humanConfirmed: true, estopVerified: true)`.
   - After motion settles, verify visually and inspect STS3215 load/contact-resistance via `get_scene_marks(captureCamera: "both" | "all", includeServos: true)` (`0 PL/SIL`).
6. **Receipts & Hold:** Signed receipts append to `.robot-gate/gate_receipt.json` and `.robot-gate/audit_log.jsonl` (`uvx --from "robot-gate>=0.5.3" robot-gate verify`). Keep `software_hold` ready (`0 PL/SIL`; never replaces a hardwired **ISO 13850 E-stop**).
