---
name: setup-robot-cell
description: Set up a safe, Ed25519-signed robot workspace starting in read-only Observe mode, detect connected arms or cameras, and open the visual Cell Scaffolder.
---

# Setup Robot Cell

Use this skill when initializing a new robot workspace, onboarding a robot bench (such as `so-arm101`, `ur5e`, `fairino-fr5`, `xarm6`, `asimov-1`, or `demo-arm`), or checking whether a workspace already has a signed `ROBOT.md` cell.

## Workflow

1. **Inspect Cell & Local Hardware Immediately (No Upfront Interrogation)**:
   - Call `get_cell_status` right away. This reads any existing cell files (`ROBOT.md`, `envelope.json`, `gate.yaml`, `.robot-gate/trust_ladder.json`) and performs a fast read-only scan of local USB serial buses (`/dev/ttyACM*`, `/dev/ttyUSB*`), cameras (`/dev/video*`), and local bridge ports (`:8785`, `:8080`).
   - Do not ask a long questionnaire before showing the visual UI.
   - If a signed cell already exists, do not overwrite it silently: open `open_workbench(tab="bounds")` so the operator can inspect or tighten/widen bounds safely.

2. **Open the Visual Cell Scaffolder Preview Card**:
   - When the workspace is not yet initialized, call `scaffold_robot_cell` with `writeNow: false` (preview mode) using the operator's requested preset, or default to `so-arm101` if a USB serial arm was detected, or `demo-arm` for zero-hardware laptops.
   - Let the operator pick or adjust the preset, cell name, and organization directly inside the inline Cell Scaffolder card, or confirm writing with `writeNow: true`.
   - Every scaffolded cell starts strictly in **`L0_OBSERVE`** (read-only Observe mode, where motors stay locked) and writes Ed25519-signed `ROBOT.md`, `envelope.json`, `gate.yaml`, `hardware_safety_boundary.json`, loopback gateway files, `.robot-gate/trust_ladder.json`, `.robot-gate/gate_receipt.json`, and `.robot-gate/audit_log.jsonl`.

3. **Open the Workbench & Keep Chat Brief**:
   - After scaffolding (or to edit keep-out zones on an existing cell), call `open_workbench(tab="cell")` or `open_workbench(tab="bounds")`.
   - Keep your accompanying chat message to 2-4 plain-English lines: note detected devices, confirm the cell is signed in read-only Observe mode (`L0_OBSERVE`, motors locked), and point to the Workbench card.

4. **Optional Read-Only Audit & CLI Verification**:
   - To double-check signatures and hash-chain integrity, invoke the read-only `cell-auditor` subagent or run `robot-gate verify` (fallback if `robot-gate` is not on `PATH`: `uvx --from "robot-gate>=0.5.1" robot-gate verify`).
   - Never hand-edit `ROBOT.md` without re-signing via `open_workbench(tab="bounds")` or `uvx --from "robot-gate>=0.5.1" robot-gate sign`.

5. **Safety Handoff**:
   - Remind the operator clearly that software checks carry **0 PL/SIL** safety credit and a hardwired **ISO 13850 E-stop** is mandatory before promoting above `L0_OBSERVE`.
