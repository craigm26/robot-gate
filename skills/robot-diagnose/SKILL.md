---
name: robot-diagnose
description: Run read-only L0_OBSERVE diagnostics on robot arms, USB serial ports, cameras, iPhone Pro LiDAR side bridge, STS3215 servo loads and joint headroom, local bridges, calibration, signed manifests, and fault logs without moving motors.
---

# Robot Hardware & Cell Diagnostics (`L0_OBSERVE`)

Troubleshoot serial ports, cameras, LiDAR, servo load/joint-stop blocks, bridges, signatures, calibration, or faults strictly read-only.

## Strict Diagnostic Invariant

Stay in **`L0_OBSERVE`** throughout. Never send torque-enable packets, goal positions, raw Feetech/STS3215 writes, direct `DeviceLayer` writes, or `ros2 topic pub` actuation commands.

## Workflow

1. **Snapshot Status & Open Bench:** Call `get_cell_status` and `open_workbench(tab="bench")` to inspect USB devices (`/dev/ttyACM*`, `/dev/ttyUSB*`), `cameras` (`wrist` `:8785`, `overhead` OAK-D `:8787`, `side` iPhone Pro LiDAR `:8788`/`:8789`), `iphoneParticipant` (`connected`, `hasLidar`, `fps`, `centerDepthMm`, `standMovedMm`, `standStable`), `servoTelemetry` (STS3215 `maxLoadPct`, per-servo `loadPct`/`followingErrorDeg`, `tempC`, `voltageV`, `contactResistanceDetected` - `0 PL/SIL`), `kinematics.jointHeadroom`, compact `cellMemory` (active `.graftmem.json` pack, `signatureValid`, `activeAdapterId`, `t1HitRatePct`, `lastTierUsed`), and passive `roboticsEcosystem`.
2. **Check Local Hardware Nodes & Single-Bus-Owner Locks (Read-Only):** Inspect `/dev/ttyACM*`, `/dev/ttyUSB*`, `/dev/serial/by-id/*`, `/dev/video*`, and `dialout`/`video` group access. Confirm no competing script (LeRobot, Feetech, `mujoco-playground`) holds the serial port while `robot-gate` (`:8785`) owns the bus. Spot joints against physical stops (e.g. SO-ARM101 `wrist_flex <= +23.5 deg`).
3. **Check Bridges & Optional Sensors (Read-Only):**
   - Core bridge (`GRAFT_CELL_URL`, `http://127.0.0.1:8785/v1/health`). When it does not answer, run `robot-gate status --dir <cell> --json` and give the person its one next step. It knows the cell's own service; do not start a second gate.
   - Optional OAK-D (`GRAFT_DEPTH_URL`, `:8787`), iPhone Pro LiDAR (`GRAFT_LIDAR_URL`, `:8788`/`:8789`, `graft.lidar_sensor/0.1`, check `standMovedMm` drift), strictly opt-in gateway (`GRAFT_GATEWAY_URL`, `:8080/healthz`), and optional loopback-only T2 VLM backends (`127.0.0.1:11434` Ollama, `:8000` vLLM multi-LoRA, `:8081` llama.cpp; confirm strictly loopback and `0 PL/SIL`).
   - Check `roboticsEcosystem` read-only (Google `robotics` plugin, MuJoCo Studio status, `.robot_calibration.json` staleness).
4. **Check Faults, Signatures, Cell Memory & Audit Chain:** Inspect `.robot-gate/trust_ladder.json`, `.robot-gate/fault.json`, `.robot-gate/gate_receipt.json`, `.robot-gate/sim_handoff.json`, `.robot-gate/audit_log.jsonl`, and (if present) `.robot-gate/memory/cell_memory.graftmem.json`. If `.robot-gate/fault.json` exists, call `software_hold` immediately and require physical inspection before clearing. Verify signed manifests and memory/adapter digests read-only via `cell_memory(action="verify")`, `uvx --from "robot-gate>=0.5.3" robot-gate verify`, `robot-gate memory verify --require-pq`, `robot-gate model verify --require-pq`, `graft-verify memory`, or by delegating to `cell-auditor` (also check `run_compliance_check(check="change_status")` for `memory_pack_sha256` / `adapter_sha256` drift).
5. **Report Root Causes:** Return a concise plain-English checklist with the next command for each and remind the operator that software diagnostics, Cell Swap Memory, and local VLMs/adapters carry **0 PL/SIL** credit, never widen signed `ROBOT.md` bounds or override `DENY`, and never replace a hardwired **ISO 13850 E-stop**.
