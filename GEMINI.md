# Graft Robotics - Gemini CLI Context Playbook

This extension configures two local MCP servers:

- **`graft-workbench` (primary, `scripts/workbench-mcp.mjs`)**: 33 MCP tools (**14 model + 19 app-only**) serving the 3-mode Workbench (**Guided** / **Operator** / **Engineer**) with **2D Ortho** & **3D World Mesh**, inline Motion Approval & Cell Scaffolder cards, `watch_space`, active iPhone Pro LiDAR side sensing, live STS3215 servo load telemetry, and offline compliance tooling (`open_workbench`, `get_cell_status`, `scaffold_robot_cell`, `open_charter_viewer`, `propose_motion`, `execute_verified_motion`, `software_hold`, `watch_space`, `workbench_say`, `get_scene_marks`, `annotate_scene`, `run_compliance_check`, `check_annex_m_contact`, `export_compliance_bundle`).
- **`robot-gate` (secondary Python CLI bridge)**: headless tools (`robot_scaffold_cell`, `robot_dry_run_plan`, `robot_execute_plan`) via `uvx --from "robot-gate>=0.5.3" robot-gate mcp --dir "${workspacePath}"`.

**Strict hash-pairing rule**: never cross-pair plan hashes across servers (`propose_motion` pairs only with `execute_verified_motion`; `robot_dry_run_plan` pairs only with `robot_execute_plan`).

## 1. Hard Safety Boundary (`0 PL/SIL`) & `L0_OBSERVE` Default

- Every software check (swept-path/whole-arm collision, physical joint stop checks, ML-DSA-65 + Ed25519 `ROBOT.md` & `envelope.json` signatures, `gate.yaml` rules, scene marks, OAK-D/iPhone LiDAR depth, STS3215 load/contact-resistance sensing, simulation rollouts, and `software_hold`) provides **0 PL/SIL** functional-safety credit.
- Software gating never replaces a dedicated hardware safety controller, physical guarding, risk assessment, or a hardwired, immediately reachable **ISO 13850** Emergency Stop (E-stop).
- Every workspace starts strictly in read-only **`L0_OBSERVE`** mode (motors locked). Explain `L0_OBSERVE` plainly to newcomers, keep replies to 2-4 concise lines alongside visual cards, and never energize actuators or escalate trust tiers without explicit human confirmation, clear physical workspace line-of-sight, and verified **ISO 13850** E-stop reach.

## 2. Bootstrapping & Editing a Signed Cell

1. Call `get_cell_status` first to inspect existing manifests, USB serial ports, cameras (`wrist`, `overhead`, `side`), `iphoneParticipant`, `servoTelemetry`, `kinematics`, and passive `roboticsEcosystem`. Do not overwrite an existing signed cell.
2. In an empty folder, call `scaffold_robot_cell` (`writeNow: false` for preview across 28 presets such as `demo-arm`, `so-arm101`, `ur5e`, `fairino-fr5`, `xarm6`, `asimov-1`, with optional `mountHeightMm` and `addChassisKeepOut`; `writeNow: true` once confirmed) to write a signed `L0_OBSERVE` cell (`pqc-hybrid-v1`: ML-DSA-65 + Ed25519; `ROBOT.md` v1.1, `envelope.json`, `gate.yaml` with opt-in integrations OFF, `foreseen_changes.yaml`, `hardware_safety_boundary.json`, loopback gateway files, `.robot-gate/keys/robot_gate.key.json`, `.robot-gate/trust_ladder.json`, signed `.robot-gate/gate_receipt.json`, and SHA-256 hash-chained `.robot-gate/audit_log.jsonl`).
3. Edit bounds via `open_workbench(tab="bounds")` (Tighten vs Widen diff, auto-demotes to `L0_OBSERVE` on widen, auto-re-signs). After any approved CLI edit to `ROBOT.md`, immediately run `uvx --from "robot-gate>=0.5.3" robot-gate sign`.

## 3. Verified Motion, Watch Space & Active Sensors

1. **Inspect & mark:** Call `get_cell_status` and `get_scene_marks` (`captureCamera: "both" | "all"`, `includeDepth`, `includeSideDepth`, `measureSideGap`, `includeServos`); mark targets with `annotate_scene` (information only, `0 PL/SIL`).
2. **Pre-flight preview (`propose_motion`, zero actuation):** Use the highest-level zero-IK input: `target_mark` + `action` (`hover` | `pick` | `place` | `inspect`, optional `approach_m`/`gripper_pct`), `relative_m: [dx, dy, dz]`, `pose` (`home` | `ready` | `inspect_mat` | `retract`), `joints_deg` / `joint_deltas_deg` / `gripper_pct` (3D FK + 5-stage Envelope 0.2 + physical joint stops such as SO-ARM101 `wrist_flex <= +23.5 deg`), `target_m`, `steps`, or `demoMove` (`safe_approach`, `over_tray`, `tray_collision`, `workspace_breach`, `home`).
3. **Gate & execute:** Report verdict, clearance (mm), and `safeZLiftM` in 2-4 lines. On `DENY`, stop and revise. Execute an `ALLOW` plan in `L1+` (motors armed) only via `execute_verified_motion(planHash, humanConfirmed: true, estopVerified: true)`. Verify post-move with `get_scene_marks` and `servoTelemetry` (STS3215 load / contact-resistance sensing, `0 PL/SIL`).
4. **Watch Space (`watch_space`):** Configure standing orders starting in `shadow_l0` (zero torque), test via `action: "simulate"`, or poll live OAK-D / scene marks / active iPhone LiDAR (`[iPHONE]`/`[LiDAR]`). Hand intrusion fails closed (`HOLD_HAND_INTRUSION`).
5. **Single-Bus-Owner & Opt-In Composition:** `robot-gate` (`:8785`) owns physical servo actuation. Never bypass via shell (`ros2 topic pub /joint_trajectory` or `/cmd_vel`, raw Feetech/STS3215 writes, or safety-skip flags). When Google's `robotics` plugin or MuJoCo Studio is present, use it strictly for perception, calibration, planning, and simulation rehearsal via `.robot-gate/sim_handoff.json`. Call `software_hold` on any anomaly (`0 PL/SIL`, not an **ISO 13850** E-stop).

## 4. Local Hardware & Sensor Bridges

- Cell bridge (`:8785`, `GRAFT_CELL_URL`): `uvx --from "robot-gate>=0.5.3" robot-gate serve --host 127.0.0.1 --port 8785`
- Optional OAK-D Lite depth (`:8787`, `GRAFT_DEPTH_URL`): `python sidecars/oakd-depth/oakd_depth.py`
- Optional iPhone Pro LiDAR / Side Cam (`:8788`/`:8789`, `GRAFT_LIDAR_URL`, `graft.lidar_sensor/0.1`, `ios/GraftEyeKit`): `node scripts/lidar-sensor-bridge.mjs --host 0.0.0.0 --port 8788 --https-port 8789`
- Strictly opt-in bearer gateway (`:8080`, `GRAFT_GATEWAY_URL`): `./gateway/start-gateway.sh`
- Optional LAN bench viewer (`0 PL/SIL` observation only): `uvx --from "robot-gate>=0.5.3" robot-gate bench --open --lan`
