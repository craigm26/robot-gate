---
name: setup-robot-cell
description: Inspect local robot arms, cameras, iPhone Pro LiDAR, calibration, and optional MuJoCo sim readiness, then scaffold a signed L0_OBSERVE robot cell (ML-DSA-65 + Ed25519) in the visual Cell Scaffolder.
---

# Setup Robot Cell (`L0_OBSERVE` Default)

Initialize a new signed robot workspace (zero-hardware `demo-arm`, or an arm on a bench or at a machine) or inspect an existing signed cell without energizing motors.

## Workflow

1. **Inspect Cell, Hardware & Ecosystem Immediately:**
   - Call `get_cell_status` right away (existing manifests, USB serial buses `/dev/ttyACM*`/`/dev/ttyUSB*`, `cameras` wrist `:8785` / overhead `:8787` / side iPhone LiDAR `:8788`/`:8789`, local bridges, and read-only `roboticsEcosystem`). Do not run a long upfront questionnaire.
   - A folder that already holds a signed cell is refused. Open `open_workbench(tab="bounds")` to change its limits: it says what got wider or tighter, and signs again. Send `replaceExisting: true` only when the person said yes to replacing the cell; the old files are kept in a dated folder. It is always refused while the motors are on.
2. **Preview & Scaffold (`scaffold_robot_cell`):**
   - Call `scaffold_robot_cell(writeNow: false)` first (use operator preset, or default `so-arm101` when USB serial arm detected, or `demo-arm` for zero-hardware sim; pass `mountHeightMm` and `addChassisKeepOut` for elevated/wheeled mounts).
   - On confirmation, write with `writeNow: true`: starts strictly in read-only **`L0_OBSERVE`** (motors locked) on the offline Layer 1 Core (0 MB ML weight bloat) with signed `ROBOT.md` v1.1 (`pqc-hybrid-v1`: ML-DSA-65 + Ed25519), `envelope.json`, `gate.yaml` (all Layer 2 opt-in integrations OFF by default, including `cell_memory`, `local_vlm`, and `micro_head`), `foreseen_changes.yaml`, `hardware_safety_boundary.json`, loopback gateway files, `.robot-gate/trust_ladder.json`, signed `.robot-gate/gate_receipt.json`, and SHA-256 `.robot-gate/audit_log.jsonl`.
   - Only enable Layer 2 memory/model options (`optIn: { cellMemory, localVlm, microHead }` in the Cell Scaffolder checkboxes or `robot-gate init --with-cell-memory --with-local-vlm --with-micro-head`) when explicitly requested by the operator (`0 PL/SIL`; never widens `ROBOT.md` / Envelope 0.2 bounds or overrides `DENY`). Initialize a signed `.graftmem.json` pack later via `cell_memory` or `robot-gate memory init` (see `cell-memory` skill).
3. **Bring-Up & Calibration (Google skills first):**
   - Bring-up and calibration come from Google's `robotics` plugin; Graft does not keep its own. If `roboticsEcosystem.googleRoboticsPlugin.installed` is true: run `so101-bringup` torque-OFF checks ONLY before `robot-gate serve` owns `/dev/ttyACM*`, and `workspace-calibration` to cache `.robot_calibration.json` (real hardware only, never shared with MuJoCo sim). `robot-gate` (`:8785`) owns physical actuation once running.
4. **Open Workbench, Audit & Safety Handoff:**
   - Open `open_workbench(tab="cell")` (Guided mode for beginners, Operator/Engineer for 2D Ortho, 3D World Mesh, Watch Space, and bounds/telemetry).
   - For independent verification, invoke `cell-auditor` or run `uvx --from "robot-gate>=0.5.3" robot-gate verify` (re-sign CLI edits via `robot-gate sign`).
   - Summarize in 2-4 plain-English lines confirming `L0_OBSERVE` (motors locked), **0 PL/SIL** software credit, and the stop means declared in `ROBOT.md` and confirmed by a person (a hardwired **ISO 13850** E-stop where the risk assessment calls for one) before promoting above `L0_OBSERVE`.
