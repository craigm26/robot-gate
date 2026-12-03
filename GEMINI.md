# Graft Robotics Workbench & robot-gate Context Playbook

You are operating with two local MCP servers configured by this extension:
- **`graft-workbench` (primary interactive server)** (`scripts/workbench-mcp.mjs`): visual Workbench UI, inline Motion Approval and Cell Scaffolder cards, fast local `/dev` hardware scanning, swept-path pre-flight verification, and software hold (`open_workbench`, `get_cell_status`, `scaffold_robot_cell`, `propose_motion`, `execute_verified_motion`, `software_hold`, `open_charter_viewer`), plus the Workbench chat and camera scene marks (`workbench_say`, `get_scene_marks`, `annotate_scene`), which are information only and never command motion.
- **`robot-gate` (secondary CLI/Python bridge)** (`uvx --from robot-gate>=0.5.1 robot-gate mcp --dir "${workspacePath}"`): headless cell scaffolding, dry-run planning, and verified execution bridge (`robot_scaffold_cell`, `robot_dry_run_plan`, `robot_execute_plan`).

**Important pairing rule**: Use `graft-workbench` by default for interactive workflows. **Never cross-pair plan hashes across servers**:
- Pair `propose_motion` ONLY with `execute_verified_motion` (`graft-workbench`).
- Pair `robot_dry_run_plan` ONLY with `robot_execute_plan` (`robot-gate`).

## 1. Hard Safety Boundary (0 PL / 0 SIL)

- Every software check in this extension (swept-path collision checks, ML-DSA-65 + Ed25519 signatures on `ROBOT.md`, `gate.yaml` bounds, gateway bearer tokens, and `software_hold`) provides **0 PL / 0 SIL** functional-safety credit.
- Software gating never replaces a dedicated hardware safety controller or a hardwired, immediately reachable **ISO 13850 Emergency Stop (E-stop)**.
- Every workspace and session starts in read-only **`L0_OBSERVE`** mode (Observe mode, where motors stay locked). Explain `L0_OBSERVE` in plain English to newcomers, and never energize actuators, escalate trust tiers, or execute motion without explicit human approval and verified physical E-stop readiness.
- Prefer visual inline cards (`open_workbench`, `scaffold_robot_cell` preview, `propose_motion`) and keep accompanying chat replies to 2-4 plain-English lines.

## 2. Bootstrapping & Editing a Robot Cell

1. Call `get_cell_status` first to inspect existing cell files (`ROBOT.md`, `envelope.json`, `gate.yaml`, `.robot-gate/trust_ladder.json`, `.robot-gate/fault.json`) and scan local USB serial buses and cameras. Do not silently overwrite an existing signed cell.
2. In an empty folder, call `scaffold_robot_cell` (`writeNow: false` for the visual preview card, or `writeNow: true` once confirmed) to write a signed `L0_OBSERVE` cell (ML-DSA-65 + Ed25519):
   - `ROBOT.md` (v1.1 charter with `<!-- ROBOT-MD-SIG v=3 kid=... pq_kid=... sig=pqc-hybrid-v1... -->` footer)
   - `envelope.json` and `.robot-gate/envelope.json` (workspace bounds and keep-out obstacles)
   - `gate.yaml` (deterministic pre-flight gate configuration)
   - `foreseen_changes.yaml` (change-management declarations)
   - `hardware_safety_boundary.json` (explicit hardware safety and ISO 13850 E-stop boundary)
   - `gateway/bearers.yaml` (`0600` loopback-only L0 bearer config) and `gateway/start-gateway.sh` (`0755`)
   - `.robot-gate/keys/robot_gate.key.json` (`0600`, Ed25519 + ML-DSA-65 seed) and `.robot-gate/keys/robot_gate.pub.json`
   - `.robot-gate/trust_ladder.json` (initialized strictly to `L0_OBSERVE`)
   - `.robot-gate/gate_receipt.json` (signed receipt) and `.robot-gate/audit_log.jsonl` (SHA-256 hash-chained audit ledger)
3. To edit workspace bounds or keep-out zones on an existing cell, open `open_workbench(tab="bounds")` (which computes Tighten vs Widen diffs, auto-demotes to `L0_OBSERVE` on widen, and re-signs automatically) instead of overwriting with `scaffold_robot_cell`. After any approved CLI edit to `ROBOT.md`, immediately run `uvx --from "robot-gate>=0.5.1" robot-gate sign`.

## 3. Presets & Named Poses Cheat Sheet

### Robot Cell Presets (`scaffold_robot_cell`)

| Preset ID | Platform | Workspace `[min]..[max]` (m) | Home Pose (m) | Speed / Force Caps |
| :--- | :--- | :--- | :--- | :--- |
| `demo-arm` | Demo 6-DoF Arm (Zero-Hardware Sim) | `[-0.25, -0.25, 0.0]..[0.25, 0.25, 0.35]` | `[0.0, -0.12, 0.20]` | `0.30 m/s` / `25 N` |
| `so-arm101` | SO-ARM101 (6x Feetech STS3215) | `[-0.20, -0.34, 0.0]..[0.34, 0.34, 0.25]` | `[0.08, 0.0, 0.16]` | `0.35 m/s` / `25 N` |
| `ur5e` | Universal Robots UR5e | `[-0.75, -0.65, 0.05]..[0.75, 0.65, 0.95]` | `[0.0, -0.35, 0.45]` | `0.50 m/s` / `65 N` |
| `fairino-fr5` | FAIRINO FR5 (CNC Tending Cobot) | `[-0.80, -0.70, 0.05]..[0.80, 0.70, 0.95]` | `[0.0, -0.35, 0.45]` | `0.50 m/s` / `60 N` |
| `xarm6` | uFactory xArm 6 | `[-0.62, -0.60, 0.04]..[0.62, 0.60, 0.80]` | `[0.18, 0.0, 0.35]` | `0.45 m/s` / `50 N` |
| `asimov-1` | Menlo.ai Asimov 1 (25-DoF Humanoid) | `[-0.45, -0.55, 0.55]..[0.65, 0.55, 1.45]` | `[0.28, -0.22, 0.95]` | `0.35 m/s` / `30 N` |

### Named Poses & Quick Demo Moves (`propose_motion`)

- **Named poses (`pose`)**: `home` (`[0.08, 0.0, 0.16]` on `so-arm101`, or active preset `home_m`), `ready` (`[0.16, 0.0, 0.14]`), `inspect_mat` (`[0.18, 0.0, 0.11]`), `retract` (`[0.04, 0.0, 0.18]`).
- **Single-point shorthand (`target_m`)**: pass `target_m: [x, y, z]` plus optional `velocity_mps`, `force_n`, `label`.
- **1-turn test scenarios (`demoMove`)**: `safe_approach` (ALLOW), `over_tray` (ALLOW), `tray_collision` (DENY keep-out), `workspace_breach` (DENY bounds), `home` (ALLOW).

## 4. Mandatory Pre-Flight Motion Workflow

Follow this exact order on every motion request:

1. **Read status**: Call `get_cell_status` to confirm active trust tier, `ROBOT.md` signature validity, workspace bounds, and whether `software_hold` or `.robot-gate/fault.json` is active.
2. **Pre-flight preview**: Call `propose_motion` (using `pose`, `target_m`, `steps`, or `demoMove`) to run the deterministic 5-stage swept-path check and render the inline Motion Approval card.
3. **Report clearance concisely**: Summarize the verdict, minimum clearance (mm), and any suggested Z-lift (`safeZLiftM`) in 2-4 plain-English lines. If any check fails or clearance is non-positive, stop and propose a clear revised path; never bypass the gate.
4. **Human + physical E-stop gate before `L1+`**: Motors remain locked in `L0_OBSERVE` (and live hardware requires motors armed via the Workbench). Before calling `execute_verified_motion` with the exact `planHash`, require:
   - explicit operator confirmation of the verified target and clearances,
   - clear physical workspace with direct line-of-sight supervision, and
   - immediate physical reach to a hardwired **ISO 13850 E-stop**.
5. **No actuation bypasses**: Never bypass `robot-gate` through shell commands (no direct `ros2 topic pub` to `/joint_trajectory` or `/cmd_vel`, no direct Feetech/STS3215 serial motor writes, no safety-skip flags). On any anomaly or operator concern, call `software_hold` immediately (software stop only; not an E-stop).

## 5. Switching to Live Hardware & Bench Evidence

When ready to bridge a verified local cell to live hardware on the robot host:

1. **Start the local `robot-gate` server on loopback `:8785`**:
   ```bash
   uvx --from "robot-gate>=0.5.1" robot-gate serve --host 127.0.0.1 --port 8785
   ```
2. **Start the bearer-authenticated gateway on `:8080`** from the scaffolded cell directory:
   ```bash
   ./gateway/start-gateway.sh
   ```
3. **Optional LAN bench viewer for phone camera supervision & signed evidence pack** (trusted LAN only; human supervision is 0 PL/SIL and never replaces line-of-sight presence or a physical ISO 13850 E-stop):
   ```bash
   uvx --from "robot-gate>=0.5.1" robot-gate bench --open --lan
   ```

Both MCP servers automatically target `GRAFT_CELL_URL=http://127.0.0.1:8785` and `GRAFT_GATEWAY_URL=http://127.0.0.1:8080` when these local services are running. Open `open_workbench(tab="bench")` to monitor live cameras, servos, and local hardware devices.
