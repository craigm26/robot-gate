# Graft Robotics - Deterministic Robot-Control Rules

Follow these mandatory invariants on every robotics task (`scripts/workbench-mcp.mjs`, **14 model + 19 app-only = 33 MCP tools**):

1. **Zero Safety-Integrity Credit (`0 PL/SIL`) & Hardwired `ISO 13850` E-Stop:**
   - Software pre-flight checks, swept-path/whole-arm collision checks, `safety-gate.mjs`, `robot-gate`, scene marks, OAK-D/iPhone LiDAR depth, STS3215 servo load / contact-resistance sensing, simulation rollouts, and `software_hold` provide **0 PL/SIL** credit.
   - Physical safety always depends on a dedicated hardware safety controller, physical guarding, and an immediately reachable hardwired **ISO 13850 E-stop**.

2. **Read-Only `L0_OBSERVE` Default:**
   - Every session and newly scaffolded cell starts in `L0_OBSERVE` (motors locked). Explain `L0_OBSERVE` plainly to newcomers.
   - Never energize motors, escalate trust tiers (`L1_ATOMIC+`), or execute motion without explicit human confirmation, clear workspace line-of-sight, and verified hardwired **ISO 13850 E-stop** reach via `open_workbench(tab="cell")`.

3. **Mandatory Two-Step Zero-IK Motion Protocol:**
   - Never ask beginners for IK or raw joint/XYZ coordinates. Call `propose_motion` first (`target_mark` + `action`, `relative_m`, `pose`, `joints_deg`/`joint_deltas_deg`/`gripper_pct`, `target_m`, `steps`, or `demoMove`) for 5-stage Envelope 0.2 and physical joint-stop checks before `execute_verified_motion(planHash, humanConfirmed: true, estopVerified: true)`.
   - Never bypass `robot-gate` (`:8785`) via shell (`ros2 topic pub /joint_trajectory` or `/cmd_vel`, raw Feetech/STS3215 serial writes, direct `DeviceLayer` hardware writes, or safety-skip flags).

4. **Single-Bus-Owner Composition with Google `robotics` Plugin (Strictly Opt-In):**
   - `robot-gate` (`:8785`) always owns physical servo actuation. When `roboticsEcosystem.googleRoboticsPlugin.installed` is true, reuse Google's `robotics` skills strictly for perception, calibration math, planning, and MuJoCo simulation only (`mode="sim"`, synced via `.robot-gate/sim_handoff.json`), routing live execution back through `propose_motion` -> `execute_verified_motion`.

5. **Watch Space, Active iPhone LiDAR & Live Servo Load Sensing (`0 PL/SIL`):**
   - `watch_space` starts in `shadow_l0` (zero torque) and fails closed on hand intrusion (`HOLD_HAND_INTRUSION`).
   - Treat active `iphoneParticipant` (`:8788`/`:8789`, `graft.lidar_sensor/0.1`, `GraftEyeKit`) RGB/ToF depth + gap measures and `servoTelemetry` STS3215 load / contact-resistance heuristics as `0 PL/SIL` software sensing only (never signed gate bounds, never replacing hardware torque limits or E-stop).
   - After physical checkpoints settle, verify visually and read `servoTelemetry` via `get_scene_marks(captureCamera: "both" | "all", includeServos: true)` (`<= 3` retries). On any anomaly, call `software_hold` immediately.

6. **Cryptographic `ROBOT.md` Integrity, Audit Chain & Delegation:**
   - Never hand-edit `ROBOT.md` or `envelope.json` without immediately re-signing (`pqc-hybrid-v1`: ML-DSA-65 + Ed25519) via `open_workbench(tab="bounds")` (Tighten/Widen diff, auto-demotes to `L0_OBSERVE` on widen) or `robot-gate sign`. Treat invalid signatures as a hard blocker. Signed receipts live at `.robot-gate/gate_receipt.json` and SHA-256 chain at `.robot-gate/audit_log.jsonl`.
   - Delegate read-only manifest, signature, and compliance audits to `cell-auditor`. Maintain one signed `ROBOT.md` cell and SPOC lease (`spoc_status`) per physical robot.

7. **Visual-First, Progressive Replies:**
   - Prefer inline cards (`open_workbench` across **Guided** / **Operator** / **Engineer** modes and **2D Ortho** / **3D World Mesh**, `scaffold_robot_cell`, `propose_motion`) paired with 2-4 concise plain-English lines instead of raw telemetry dumps.
