---
name: bench-record
description: Start a live robot bench observation and signed recording session with wrist, overhead OAK-D, and iPhone Pro LiDAR cameras, STS3215 load telemetry, scene marks, Real-to-Sim comparison, and optional LAN phone viewing.
---

# Bench Record & Live Observation

Start a live bench monitoring and signed recording session (`bench-record.json`) locally or over trusted LAN.

## Workflow

1. **Inspect Cell, Cameras & Open Bench Tab:**
   - Call `get_cell_status` and `open_workbench(tab="bench")` to surface USB serial ports, `cameras` (`wrist` `:8785`, `overhead` OAK-D `:8787`, `side` iPhone Pro LiDAR `:8788`/`:8789` / `graft.lidar_sensor/0.1` via `GraftEyeKit`), `iphoneParticipant` (`fps`, `centerDepthMm`, `standMovedMm`), `servoTelemetry` (STS3215 temps, voltages, load %, contact resistance), and `kinematics.jointHeadroom`.
   - Confirm signed `ROBOT.md` / `envelope.json` and active trust tier (`L0_OBSERVE` default for observation/teleop recording).
2. **Capture Visual Context & Real-to-Sim Comparison (`0 PL/SIL`):**
   - Call `get_scene_marks(captureCamera: "both" | "all", includeDepth: true, includeSideDepth: true, includeServos: true)` before and after checkpoints; use `measureSideGap` on side LiDAR views for mm-level vertical gap checks and `annotate_scene` to mark targets (information only, never signed gate bounds).
   - Export `.robot-gate/sim_handoff.json` from the Workbench Real <-> Sim <-> Live bridge to compare bench runs against MuJoCo Studio (`operate-robot` + optional Google `iteration` clip review).
3. **Launch Bench Recorder & Optional LAN Phone Viewing:**
   - Local signed recording: `robot-gate bench --open` (fallback: `uvx --from "robot-gate>=0.5.3" robot-gate bench --open`).
   - Trusted-LAN phone oversight (only when requested): `agy remote-control start --name "robot"`, then `robot-gate bench --open --lan` (or `uvx --from "robot-gate>=0.5.3" robot-gate bench --open --lan`).
   - Optional iPhone Pro LiDAR side bridge: `node scripts/lidar-sensor-bridge.mjs --host 0.0.0.0 --port 8788 --https-port 8789`.
4. **Evidence, Sleep-Time Consolidation Export & Safety Boundary:**
   - Verify receipts in `open_workbench(tab="receipts")` (`.robot-gate/gate_receipt.json`, SHA-256 `.robot-gate/audit_log.jsonl`) and keep `software_hold` ready.
   - To consolidate signed `bench-record.json`, `.robot-gate/audit_log.jsonl`, and `.robot-gate/memory/*.graftmem.json` sessions into updated T1 `<5 MB` Micro-Heads or T2 VLM LoRA adapters offline/on Colab, run `cell_memory(action="export_dataset")` (or `robot-gate memory export-dataset`) and `./trainer/colab_consolidate.sh --gpu G4 --mode all --model gemma-4-e2b --workspace . --dry-run` (see `cell-memory` skill and [docs/CELL_MEMORY_AND_MODELS.md](../../docs/CELL_MEMORY_AND_MODELS.md)).
   - Keep chat to 2-4 plain-English lines and remind the operator that cameras, LiDAR, servo loads, Cell Swap Memory, trained adapters, and LAN viewing provide **0 PL/SIL** credit, never widen signed `ROBOT.md` bounds or override `DENY`, and never replace physical line-of-sight presence or a hardwired **ISO 13850 E-stop**.
