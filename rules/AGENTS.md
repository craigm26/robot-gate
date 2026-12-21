# Graft Robotics - Deterministic Robot-Control Rules

Follow these mandatory invariants on every robotics task (`scripts/workbench-mcp.mjs`, **16 model + 22 app-only = 38 MCP tools**, stdio + opt-in `--http` Streamable HTTP):

1. **Zero Safety-Integrity Credit (`0 PL/SIL`), Monotonic Invariant & Hardwired `ISO 13850` E-Stop:**
   - Software pre-flight checks, swept-path/whole-arm collision checks, `safety-gate.mjs`, `robot-gate`, Cell Swap Memory (`.graftmem.json`), T1 Micro-Heads, opt-in JEPA latent encoders and world models (`jepa_world_model`, `jepa_360_encoder`), T2 Local VLMs/LoRA adapters, SmolVLA skills, scene marks, OAK-D/iPhone LiDAR depth, Qwiic thermal arrays, STS3215 servo load / contact-resistance sensing, simulation rollouts, and `software_hold` provide **0 PL/SIL** credit.
   - Memory entries and weight adapters can **never** widen signed `ROBOT.md` / Envelope 0.2 bounds or override a deterministic `DENY` / `ESCALATE_L1_HUMAN`. Layer 1 Core stays offline with 0 MB weight bloat (`cell_memory`, `local_vlm`, `micro_head` default `enabled: false` in `gate.yaml`).
   - Physical safety always depends on a dedicated hardware safety controller, physical guarding, and an immediately reachable hardwired **ISO 13850 E-stop**.

2. **Read-Only `L0_OBSERVE` Default:**
   - Every session and newly scaffolded cell starts in `L0_OBSERVE` (motors locked). Explain `L0_OBSERVE` plainly to newcomers.
   - Never energize motors, escalate trust tiers (`L1_ATOMIC+`), or execute motion without explicit human confirmation, clear workspace line-of-sight, and the stop means declared in `ROBOT.md` and confirmed by a person (a hardwired **ISO 13850** E-stop where the risk assessment calls for one), checked via `open_workbench(tab="cell")`. Only a person at the robot sets the stop means (`robot-gate stop-means set`).

3. **Mandatory Two-Step Zero-IK Motion Protocol:**
   - Never ask beginners for IK or raw joint/XYZ coordinates. Call `propose_motion` first (`target_mark` + `action`, `relative_m`, `pose`, `joints_deg`/`joint_deltas_deg`/`gripper_pct`, `target_m`, `steps`, or `demoMove`) for 5-stage Envelope 0.2 and physical joint-stop checks before `execute_verified_motion(planHash, humanConfirmed: true, estopVerified: true)`.
   - Never bypass `robot-gate` (`:8785`) via shell (`ros2 topic pub /joint_trajectory` or `/cmd_vel`, raw Feetech/STS3215 serial writes, direct `DeviceLayer` hardware writes, or safety-skip flags).

4. **Single-Bus-Owner Composition with Google `robotics` Plugin (Strictly Opt-In):**
   - `robot-gate` (`:8785`) always owns physical servo actuation. When `roboticsEcosystem.googleRoboticsPlugin.installed` is true, reuse Google's `robotics` skills strictly for perception, calibration math, planning, and MuJoCo simulation only (`mode="sim"`, synced via `.robot-gate/sim_handoff.json`), routing live execution back through `propose_motion` -> `execute_verified_motion`.

5. **4-Tier Latency Cascade, Cell Swap Memory, Watch Space, Active iPhone LiDAR & Live Servo Load Sensing (`0 PL/SIL`):**
   - `watch_space` starts in `shadow_l0` (zero torque), fails closed on hand intrusion (`HOLD_HAND_INTRUSION`), and runs the opt-in 4-tier Latency Cascade: T0 deterministic gate -> T1 signed `.graftmem.json` Cell Swap Memory (`cell_memory`), `<5 MB` int8/ONNX Micro-Head, and opt-in SHA-256 pinned loopback JEPA adapters (`jepa_world_model`, `jepa_360_encoder`, `jepa_sidecar`; zero raw pixels across the decision boundary, `<= 4096 B`) -> T2 loopback-only local VLM (`ollama` `:11434`, `vllm` multi-LoRA `:8000`, `llama_cpp` `:8081`) -> T3 opt-in frontier escalation. Verified T2/T3 detections and hazard vetoes ratchet into T1 memory; memory, JEPA predictions, and adapters never widen bounds or override `DENY`. See `docs/JEPA_WORLD_MODEL_PRINCIPLE.md`.
   - Treat active `iphoneParticipant` (`:8788`/`:8789`, `graft.lidar_sensor/0.1`, `GraftEyeKit`) RGB/ToF depth + gap measures and `servoTelemetry` STS3215 load / contact-resistance heuristics as `0 PL/SIL` software sensing only (never signed gate bounds, never replacing hardware torque limits or E-stop).
   - After physical checkpoints settle, verify visually and read `servoTelemetry` via `get_scene_marks(captureCamera: "both" | "all", includeServos: true)` (`<= 3` retries). On any anomaly, call `software_hold` immediately.

6. **Cryptographic Integrity (`ROBOT.md`, `.graftmem.json`), Adapter Pinning, Audit Chain & Delegation:**
   - Never hand-edit `ROBOT.md`, `envelope.json`, or `.robot-gate/memory/*.graftmem.json` without immediately re-signing (`pqc-hybrid-v1`: ML-DSA-65 + Ed25519) via `open_workbench(tab="bounds")` (Tighten/Widen diff, auto-demotes to `L0_OBSERVE` on widen), `robot-gate sign`, or `cell_memory` / `robot-gate memory`. Pin adjustable weights by 64-hex SHA-256 (`robot-gate model register` / `verify`) and verify `.graftmem.json` offline across Python (`robot-gate memory verify --require-pq`) and Rust (`graft-verify memory`). Treat invalid signatures or digest mismatches as a hard blocker. Signed receipts live at `.robot-gate/gate_receipt.json` and SHA-256 chain at `.robot-gate/audit_log.jsonl`.
   - Delegate read-only manifest, memory pack, signature, and compliance audits to `cell-auditor`. Maintain one signed `ROBOT.md` cell and SPOC lease (`spoc_status`) per physical robot.

7. **Visual-First, Progressive Replies:**
   - Prefer inline cards (`open_workbench` across **Guided** / **Operator** / **Engineer** modes and **2D Ortho** / **3D World Mesh**, `scaffold_robot_cell`, `propose_motion`) paired with 2-4 concise plain-English lines instead of raw telemetry dumps.
