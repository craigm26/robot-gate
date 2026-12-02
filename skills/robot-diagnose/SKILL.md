---
name: robot-diagnose
description: Run safe read-only diagnostics on connected robot arms, USB serial ports, cameras, local bridge health, signed manifests, and fault logs without moving motors.
---

# Robot Hardware & Cell Diagnostics

Use this skill to troubleshoot missing USB serial ports, camera feeds, `robot-gate` bridge errors, invalid `ROBOT.md` signatures, or active fault files while remaining strictly read-only.

## Strict Diagnostic Invariant

- Stay strictly in **`L0_OBSERVE`** (read-only Observe mode) throughout diagnostics.
- **Never** send torque-enable packets, goal-position writes, or raw `ros2 topic pub` actuation commands while debugging.

## Workflow

1. **Snapshot Status & Open the Bench Tab**:
   - Call `get_cell_status` and deep-link `open_workbench(tab="bench")` so the operator sees live local USB serial devices, V4L2 cameras, bridge/gateway reachability, and STS3215 telemetry visually.

2. **Check Local / `SSH: robot` Hardware Nodes (Read-Only)**:
   - Inspect `/dev/ttyACM*`, `/dev/ttyUSB*`, `/dev/serial/by-id/*`, and `/dev/video*` read-only.
   - Verify group permissions (`id` -> `dialout`, `video`) and confirm no stale lock or conflicting process holds the serial port.

3. **Check Local Bridge & Gateway Services**:
   - Verify `GRAFT_CELL_URL` (`http://127.0.0.1:8785/v1/health`) and `GRAFT_GATEWAY_URL` (`http://127.0.0.1:8080/healthz`) read-only.
   - If the bridge is offline and the operator wants to start it, provide the exact command with `uvx` fallback:
     - `robot-gate serve --host 127.0.0.1 --port 8785` (or `uvx --from "robot-gate>=0.5.1" robot-gate serve --host 127.0.0.1 --port 8785`).
     - For CLI diagnostics when `robot-gate` is not directly on `PATH`: `uvx --from "robot-gate>=0.5.1" robot-gate verify`.

4. **Check Faults, Trust Tier & Signed Evidence**:
   - Inspect `.robot-gate/trust_ladder.json`, `.robot-gate/fault.json` (if present), `.robot-gate/gate_receipt.json`, and the tail of `.robot-gate/audit_log.jsonl`.
   - If `.robot-gate/fault.json` exists, call `software_hold` and instruct the operator to physically inspect the robot and hardwired ISO 13850 E-stop before clearing any fault.

5. **Audit Tampered or Mismatched Manifests**:
   - If `ROBOT.md`, `envelope.json`, `.robot-gate/gate_receipt.json`, or `.robot-gate/audit_log.jsonl` look inconsistent or tampered, delegate a full read-only audit to the `cell-auditor` subagent.

6. **Report Actionable Findings**:
   - Return a concise, plain-English root-cause checklist with exact safe next steps, and remind the operator that software diagnostics provide **0 PL/SIL** credit and never replace a physical **ISO 13850 E-stop**.
