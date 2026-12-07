---
description: Run read-only L0_OBSERVE diagnostics on arms, USB serial ports, cameras, iPhone Pro LiDAR, STS3215 servo loads, joint headroom, bridges, signatures, and fault logs.
argument-hint: "[hardware | bridges | cameras | lidar | servos | calibration | signatures | faults]"
---

# Read-Only Robot Cell Diagnostics (`L0_OBSERVE`)

Focus: `$ARGUMENTS`

- **Strict Invariant:** Stay in **`L0_OBSERVE`** throughout. Never send torque-enable packets, raw Feetech/STS3215 serial commands, direct `DeviceLayer` writes, or `ros2 topic pub` actuation.
- **1. Snapshot & Open Bench:** Call `get_cell_status` and `open_workbench(tab="bench")` to inspect `/dev/ttyACM*`, `cameras` (`wrist` `:8785`, `overhead` OAK-D `:8787`, `side` iPhone Pro LiDAR `:8788`/`:8789`), `iphoneParticipant` (`fps`, `centerDepthMm`, `standMovedMm`), `servoTelemetry` (STS3215 load %, temps, voltages, `contactResistanceDetected` - `0 PL/SIL`), `kinematics.jointHeadroom`, bridges (`:8785`, opt-in `:8080`), passive `roboticsEcosystem`, and single-bus-owner serial port locks.
- **2. Inspect Faults & Signatures:** Check `.robot-gate/trust_ladder.json`, `.robot-gate/fault.json`, `.robot-gate/gate_receipt.json`, `.robot-gate/sim_handoff.json`, and `.robot-gate/audit_log.jsonl`. If `fault.json` exists, call `software_hold` immediately and require physical inspection. For signature or chain mismatches, invoke `cell-auditor` or run `uvx --from "robot-gate>=0.5.3" robot-gate verify`.
- **3. Report:** Return a concise root-cause checklist with safe next commands (e.g. `uvx --from "robot-gate>=0.5.3" robot-gate serve --host 127.0.0.1 --port 8785`). Remind the operator that software diagnostics carry **0 PL/SIL** credit and never replace a hardwired **ISO 13850** E-stop.
