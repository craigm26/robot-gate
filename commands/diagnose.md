---
description: Run read-only L0_OBSERVE diagnostics on arms, USB serial ports, cameras, iPhone Pro LiDAR, STS3215 servo loads, joint headroom, bridges, signed Cell Swap Memory packs, SHA-256 adapters, signatures, and fault logs.
argument-hint: "[hardware | bridges | cameras | lidar | servos | memory | models | calibration | signatures | faults]"
---

# Read-Only Robot Cell Diagnostics (`L0_OBSERVE`)

Focus: `$ARGUMENTS`

- **Strict Invariant:** Stay in **`L0_OBSERVE`** throughout. Never send torque-enable packets, raw Feetech/STS3215 serial commands, direct `DeviceLayer` writes, or `ros2 topic pub` actuation.
- **1. Snapshot & Open Bench:** Call `get_cell_status` and `open_workbench(tab="bench")` to inspect `/dev/ttyACM*`, `cameras` (`wrist` `:8785`, `overhead` OAK-D `:8787`, `side` iPhone Pro LiDAR `:8788`/`:8789`), `iphoneParticipant` (`fps`, `centerDepthMm`, `standMovedMm`), `servoTelemetry` (STS3215 load %, temps, voltages, `contactResistanceDetected` - `0 PL/SIL`), `kinematics.jointHeadroom`, compact `cellMemory` (active `.graftmem.json` pack, signature validity, active adapter, T1 hit rate), bridges (`:8785`, opt-in `:8080`, optional loopback T2 VLM `:11434`/`:8000`/`:8081`), passive `roboticsEcosystem`, and single-bus-owner serial port locks.
- **2. Inspect Faults, Signatures & Cell Memory:** Check `.robot-gate/trust_ladder.json`, `.robot-gate/fault.json`, `.robot-gate/gate_receipt.json`, `.robot-gate/sim_handoff.json`, `.robot-gate/audit_log.jsonl`, and (if present) `.robot-gate/memory/cell_memory.graftmem.json`. If `fault.json` exists, call `software_hold` immediately and require physical inspection. For signature, `.graftmem.json`, adapter SHA-256, or audit chain checks, call `cell_memory(action="verify")`, invoke `cell-auditor`, or run `uvx --from "robot-gate>=0.5.3" robot-gate verify`, `robot-gate memory verify --require-pq`, `robot-gate model verify --require-pq`, or `graft-verify memory`.
- **3. Report:** Return a concise root-cause checklist with the next command for each. When the gate does not answer, run `robot-gate status --dir <cell> --json` and give the person its one next step. It knows the cell's own service; do not start a second gate. Remind the operator that software diagnostics, Cell Swap Memory, and local VLMs/adapters carry **0 PL/SIL** credit, never widen `ROBOT.md` bounds or override `DENY`, and never replace a hardwired **ISO 13850** E-stop.
