# Graft Robotics - Claude Code Operating Instructions

Mandatory operating invariants for the Graft Robotics Workbench MCP Apps server (`scripts/workbench-mcp.mjs`), `robot-gate` CLI, `graft-core`, and `graft-verify`.

## 1. Hard Safety Boundary & `L0_OBSERVE` Default

- **0 PL/SIL Credit:** Every software check (swept-path/whole-arm collision, joint safe stops, ML-DSA-65 + Ed25519 `ROBOT.md`/`envelope.json` signatures, hooks, scene marks, OAK-D/iPhone LiDAR depth, STS3215 servo load sensing, simulation rollouts, and `software_hold`) provides **0 PL/SIL** functional-safety credit and never replaces a hardware safety controller, physical guarding, risk assessment, or a hardwired **ISO 13850** E-stop within reach.
- **Factual Records Only:** Compliance checks and exported bundles state verifiable facts; manufacturers and integrators make all conformity and modification determinations.
- **Read-Only `L0_OBSERVE` Default:** Every session and newly scaffolded cell starts in `L0_OBSERVE` (motors locked). Explain `L0_OBSERVE` plainly to newcomers. Never arm hardware, escalate trust tiers (`L1_ATOMIC+`), or execute motion without explicit human confirmation, clear workspace line-of-sight, and a verified hardwired **ISO 13850** E-stop.

## 2. Two-Step Zero-IK Motion Protocol

Beginners never write IK or raw joint/XYZ coordinates. Follow this loop for every motion request:

1. Call `get_cell_status` to inspect trust tier, `ROBOT.md` signature validity (`pqc-hybrid-v1`: ML-DSA-65 + Ed25519), Stage 1-4 receipt latch, SPOC state, `kinematics` (`armLinks3D`, `jointLimitsDeg`, `jointHeadroom`, `gripperPct`), `cameras` (`wrist`, `overhead`, `side`), `iphoneParticipant`, `servoTelemetry`, passive `roboticsEcosystem`, `.robot-gate/fault.json`, and `software_hold`.
2. For physical tabletop goals, call `get_scene_marks` (`captureCamera: "both" | "all"`, `includeDepth`, `includeSideDepth`, `measureSideGap`, `includeServos`) and label targets via `annotate_scene`.
3. Call `propose_motion` (zero actuation) with the cleanest input: `target_mark` + `action` (`hover` | `pick` | `place` | `inspect`, optional `approach_m`/`gripper_pct`), `relative_m: [dx, dy, dz]`, `pose` (`home` | `ready` | `inspect_mat` | `retract`), `joints_deg` / `joint_deltas_deg` / `gripper_pct` (3D FK + 5-stage Envelope 0.2 + physical stops, e.g. SO-ARM101 `wrist_flex <= +23.5 deg`), `target_m`, `steps`, or `demoMove`.
4. Summarize the Motion Approval card in 2-4 plain-English lines (verdict, clearance mm, joint headroom, colliding link or `safeZLiftM`). On `DENY`, stop and revise; never bypass the gate.
5. Execute an `ALLOW` plan in `L1+` (motors armed) only via `execute_verified_motion(planHash, humanConfirmed: true, estopVerified: true)`. Never cross-pair hashes with the optional Python MCP server (`propose_motion` <-> `execute_verified_motion`; `robot_dry_run_plan` <-> `robot_execute_plan`).
6. After physical motion settles, call `get_scene_marks(captureCamera: "both" | "all", includeServos: true)` to verify visually and check STS3215 contact-resistance telemetry; cap retries at `<= 3`.

## 3. Single-Bus-Owner, Opt-In Composition & Delegation

- **Single-Bus-Owner:** `robot-gate` (`:8785`) always owns physical servo actuation. Never bypass via `Bash` or shell: no `ros2 topic pub /joint_trajectory` or `/cmd_vel`, no raw Feetech/STS3215 serial writes, no direct `DeviceLayer` writes, no safety-skip flags.
- **Strictly Opt-In Google `robotics` Composition:** When `roboticsEcosystem.googleRoboticsPlugin.installed` is true, reuse it for perception, calibration math, planning, and MuJoCo simulation ONLY (`rgb-object-localization`, `workspace-calibration`, `visual-servoing`, `pick-and-place`, `motion-planning`, `mujoco-studio-sidecar`, `mujoco-playground` `mode="sim"`, `sim2real-gauntlet`, `iteration`, torque-OFF `so101-bringup`). Sync Real <-> Sim via `.robot-gate/sim_handoff.json`, then route live moves back through `propose_motion` -> `execute_verified_motion`.
- **Delegation & Hold:** Delegate read-only manifest/compliance audits to `cell-auditor`. Maintain one signed `ROBOT.md` cell and SPOC lease per physical robot. On any fault or anomaly, call `software_hold` immediately (`0 PL/SIL`, not an **ISO 13850** E-stop).

## 4. Cryptographic `ROBOT.md` Integrity & Audit Chain

- Never hand-edit `ROBOT.md` or `envelope.json` without immediately re-signing (`pqc-hybrid-v1`: ML-DSA-65 + Ed25519). Prefer `open_workbench(tab="bounds")` (Tighten vs Widen diffs, auto-demotes to `L0_OBSERVE` on widen, auto-re-signs); after approved CLI edits run `robot-gate sign` (`uvx --from "robot-gate>=0.5.3" robot-gate sign`).
- Missing or invalid signatures hard-block actuation. Signed receipts live at `.robot-gate/gate_receipt.json` and the SHA-256 hash-chained ledger at `.robot-gate/audit_log.jsonl`.

## 5. MCP Surface Map (33 Tools, 3 Modes, Active Sensors)

`scripts/workbench-mcp.mjs` (`io.modelcontextprotocol/ui`) exposes **14 model + 19 app-only = 33 MCP tools** across 3 Workbench modes (**Guided** / **Operator** / **Engineer**) and **2D Ortho** & **3D World Mesh**:

- **Cell & Charter:** `open_workbench`, `get_cell_status`, `scaffold_robot_cell` (28 presets), `open_charter_viewer`
- **Verified Motion & Hold:** `propose_motion`, `execute_verified_motion`, `software_hold`
- **Watch Space & Visual Context (info only, `0 PL/SIL`):** `watch_space` (standing orders starting in `shadow_l0` with fail-closed hand intrusion, 3D fit checks, and `[iPHONE]`/`[LiDAR]` participant tags), `workbench_say`, `get_scene_marks`, `annotate_scene`. Marks, depth, and chat never command motion or become signed gate bounds.
- **Compliance & Annex M:** `run_compliance_check` (10 checks: `summary`, `boundary`, `change_status`, `spoc_status`, `cra_hardening`, `verify_audit`, `registry_check`, `passport_verify`, `sensor_fabric`, `interop_lease`), `check_annex_m_contact` (29 ISO 10218-2:2025 Annex M regions; fails closed on transient `skull_forehead`/`face`/`neck_larynx`), `export_compliance_bundle` (`eu_compliance_pack`, `pld_evidence`, `eu_shadow_report`, `digital_instructions`, `cra_sbom`).
- **Active Sensor & Load Sensing (`0 PL/SIL`):** `iphoneParticipant` (`:8788`/`:8789`, `graft.lidar_sensor/0.1`, `GraftEyeKit` ARKit LiDAR + 2-point gap measure + stand drift) and `servoTelemetry` (STS3215 `maxLoadPct`, per-servo `loadPct`/`followingErrorDeg`, `contactResistanceDetected`, `gripperObjectDetected`).

## 6. Offline Spec Core, Strictly Opt-In Stack & Local Services

- **Offline Core Active:** `bounded-embodiment` (`graft.envelope/0.2`, RFC 8785 JCS, `pqc-hybrid-v1`: ML-DSA-65 + Ed25519), `ROBOT.md/1.1`, `graft-core`, `graft-verify`. Optional layers (`robot-md-gateway`, `robot-md`, `RCAN`, `RRF`, `castor-hal`) default OFF (`robot-gate stack --dir . --json`). See [docs/OPEN_SOURCE_STACK.md](docs/OPEN_SOURCE_STACK.md).
- **Local Loopback Services:** cell bridge `:8785` (`uvx --from "robot-gate>=0.5.3" robot-gate serve --host 127.0.0.1 --port 8785`), optional OAK-D depth `:8787` (`sidecars/oakd-depth/oakd_depth.py`), optional iPhone LiDAR bridge `:8788`/`:8789` (`node scripts/lidar-sensor-bridge.mjs`), opt-in gateway `:8080` (`./gateway/start-gateway.sh`), optional Python MCP (`uvx --from "robot-gate>=0.5.3" robot-gate mcp --dir .`), bench viewer (`robot-gate bench --open --lan`). Client setup: [docs/CLAUDE_DESKTOP.md](docs/CLAUDE_DESKTOP.md).
