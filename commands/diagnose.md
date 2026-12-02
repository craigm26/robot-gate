---
description: Run read-only L0_OBSERVE diagnostics on connected robot arms, USB serial ports, cameras, bridges, signatures, and fault logs.
argument-hint: "[optional focus: hardware | bridges | signatures | faults]"
---

# Read-Only Robot Cell Diagnostics (`L0_OBSERVE`)

Troubleshoot connected hardware, bridges, signatures, and faults while staying strictly read-only with motors locked.

Focus requested by operator: `$ARGUMENTS`

## Strict Invariant

- Remain strictly in **`L0_OBSERVE`** throughout diagnostics. Never send torque-enable packets, goal-position writes, raw Feetech/STS3215 serial commands, or direct `ros2 topic pub` actuation commands.

## Steps

1. **Snapshot state & open the Bench view**:
   - Call `get_cell_status` and `open_workbench(tab="bench")` to inspect local USB serial ports (`/dev/ttyACM*`, `/dev/ttyUSB*`), V4L2 cameras (`/dev/video*`), cell bridge (`http://127.0.0.1:8785`), gateway (`http://127.0.0.1:8080`), Stage 1-4 receipt latch, and SPOC state.
2. **Inspect faults, signatures & audit chain (read-only)**:
   - Check `.robot-gate/trust_ladder.json`, `.robot-gate/fault.json`, `.robot-gate/gate_receipt.json`, and `.robot-gate/audit_log.jsonl`.
   - If `.robot-gate/fault.json` is present, call `software_hold` immediately and instruct the operator to physically inspect the robot and hardwired **ISO 13850** E-stop before clearing any fault.
   - If `ROBOT.md`, `envelope.json`, or the audit chain show signature or hash mismatches, delegate a read-only audit to the `cell-auditor` agent or run `uvx --from "robot-gate>=0.5.1" robot-gate verify`.
3. **Report concise root causes**:
   - Return a short, plain-English checklist of findings and safe next commands (for example `uvx --from "robot-gate>=0.5.1" robot-gate serve --host 127.0.0.1 --port 8785` if `:8785` is offline).
   - Remind the operator that software diagnostics carry **0 PL/SIL** credit and never replace physical inspection or a hardwired **ISO 13850** E-stop.
