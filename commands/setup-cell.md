---
description: Inspect local robot arms, cameras, iPhone Pro LiDAR, and optional MuJoCo sim readiness, then scaffold a signed L0_OBSERVE robot cell (ML-DSA-65 + Ed25519) in the visual Cell Scaffolder.
argument-hint: "[preset e.g. so-arm101, ur5e, demo-arm] [optional cell name]"
---

# Setup Robot Cell (`L0_OBSERVE` Default)

Arguments: `$ARGUMENTS`

1. **Inspect existing cell & devices:** Call `get_cell_status` immediately to scan existing manifests, USB serial ports, cameras (`wrist` `:8785`, `overhead` `:8787`, `side` iPhone Pro LiDAR `:8788`/`:8789`), local bridges, and passive `roboticsEcosystem`. A folder that already holds a signed cell is refused; open `open_workbench(tab="bounds")` to change its limits. Send `replaceExisting: true` only when the person said yes to replacing it (the old files are kept in a dated folder). It is always refused while the motors are on.
2. **Preview & scaffold (`scaffold_robot_cell`):** In an empty folder, call `scaffold_robot_cell(writeNow: false)` using `$ARGUMENTS` (or default `so-arm101` if a USB arm is detected, else `demo-arm`; set `mountHeightMm` / `addChassisKeepOut` for elevated mounts). On confirmation, write with `writeNow: true`: starts strictly in read-only **`L0_OBSERVE`** (motors locked) with the limits the card showed, signed `ROBOT.md` v1.1 (`pqc-hybrid-v1`: ML-DSA-65 + Ed25519), `envelope.json`, `gate.yaml` (opt-in integrations OFF), `hardware_safety_boundary.json`, signed receipt, and SHA-256 audit log. `robot-gate` (`:8785`) owns physical actuation.
3. **Open Workbench & summarize:** Call `open_workbench(tab="cell")` (Guided / Operator / Engineer modes across 2D Ortho & 3D World Mesh). Summarize detected devices in 2-4 lines, confirming `L0_OBSERVE`, **0 PL/SIL** software credit, and the stop means declared in `ROBOT.md` and confirmed by a person (a hardwired **ISO 13850** E-stop where the risk assessment calls for one) before promoting above `L0_OBSERVE`.
