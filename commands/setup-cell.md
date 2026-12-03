---
description: Inspect local robot hardware and scaffold a signed L0_OBSERVE robot cell (ML-DSA-65 + Ed25519) in the visual Cell Scaffolder.
argument-hint: "[preset e.g. so-arm101, ur5e, demo-arm] [optional cell name]"
---

# Setup Robot Cell (`L0_OBSERVE` Default)

Use this workflow to initialize a new signed robot workspace or inspect an existing cell safely without energizing motors.

Arguments passed by operator: `$ARGUMENTS`

## Steps

1. **Inspect existing cell & local hardware immediately**:
   - Call `get_cell_status` first to read any existing `ROBOT.md`, `envelope.json`, `gate.yaml`, `.robot-gate/trust_ladder.json`, and scan local USB serial devices, cameras, and loopback bridges (`:8785`, `:8080`).
   - Do not silently overwrite an already signed cell. If a signed cell already exists, open `open_workbench(tab="bounds")` so the operator can review or tighten/widen bounds with automatic re-signing.
2. **Preview or scaffold the cell**:
   - If the workspace is not yet initialized, call `scaffold_robot_cell` with `writeNow: false` first to show the visual Cell Scaffolder card (use the preset from `$ARGUMENTS`, or default to `so-arm101` when a USB serial arm is detected, or `demo-arm` for zero-hardware simulation).
   - Once the operator confirms, write and sign the cell (ML-DSA-65 + Ed25519) (`writeNow: true`). Every new cell starts strictly in read-only **`L0_OBSERVE`** mode (motors locked) with signed `ROBOT.md`, `envelope.json`, `gate.yaml`, `hardware_safety_boundary.json`, loopback gateway files, `.robot-gate/trust_ladder.json`, `.robot-gate/gate_receipt.json`, and `.robot-gate/audit_log.jsonl`.
3. **Open the Workbench & summarize briefly**:
   - Call `open_workbench(tab="cell")` after scaffolding.
   - Keep your summary to 2-4 plain-English lines noting detected devices, confirming read-only `L0_OBSERVE` mode, and reminding the operator that all software checks carry **0 PL/SIL** credit and a hardwired **ISO 13850** E-stop is mandatory before promoting above `L0_OBSERVE`.
