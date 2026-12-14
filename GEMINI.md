# Graft Robotics - Gemini CLI Context Playbook

This extension configures two local MCP servers:

- **`graft-workbench` (primary, `scripts/workbench-mcp.mjs`)**: **38 MCP tools** (**16 model + 22 app-only**) over stdio or opt-in Streamable HTTP (`--http`), serving the 3-mode Workbench (**Guided** / **Operator** / **Engineer** + `Demo` tab) with **2D Ortho** & **3D World Mesh**, the lightweight **DuckOps Multi-Robot Demo Stage** (`open_demo_stage`), inline Motion Approval & Cell Scaffolder cards, signed Cell Swap Memory & Adjustable Weights (`cell_memory`), `watch_space` 4-tier Latency Cascade, active iPhone Pro LiDAR side sensing, live STS3215 servo load telemetry, and offline audit tooling (`open_workbench`, `open_demo_stage`, `get_cell_status`, `scaffold_robot_cell`, `open_charter_viewer`, `propose_motion`, `execute_verified_motion`, `software_hold`, `cell_memory`, `watch_space`, `workbench_say`, `get_scene_marks`, `annotate_scene`, `run_compliance_check`, `check_annex_m_contact`, `export_compliance_bundle`).
- **`robot-gate` (secondary Python CLI bridge)**: **29 headless tools** (including `robot_scaffold_cell`, `robot_dry_run_plan`, `robot_execute_plan`, `cell_memory_status`, `cell_memory_remember`, `cell_memory_recall`, `cell_memory_swap`, `cell_memory_adapters`, `cell_memory_export`) via `uvx --from "robot-gate>=0.5.3" robot-gate mcp --dir "${workspacePath}"`.

**Strict hash-pairing rule**: never cross-pair plan hashes across servers (`propose_motion` pairs only with `execute_verified_motion`; `robot_dry_run_plan` pairs only with `robot_execute_plan`).

## 1. Hard Safety Boundary (`0 PL/SIL`) & `L0_OBSERVE` Default

- Every software check (swept-path/whole-arm collision, physical joint stop checks, ML-DSA-65 + Ed25519 `ROBOT.md`, `envelope.json`, and `.graftmem.json` signatures, `gate.yaml` rules, Cell Swap Memory, T1 Micro-Heads, T2 Local VLMs/LoRA adapters, SmolVLA skills, scene marks, OAK-D/iPhone LiDAR depth, STS3215 load/contact-resistance sensing, simulation rollouts, and `software_hold`) provides **0 PL/SIL** functional-safety credit.
- **Monotonic Boundary & Offline Layer 1 Core:** Memory packs and weight adapters never widen signed `ROBOT.md` / Envelope 0.2 bounds or override deterministic `DENY`. Layer 1 core runs offline with 0 MB weight bloat; Layer 2 `gate.yaml` integrations (`cell_memory`, `local_vlm`, `micro_head`) default to `enabled: false`.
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
4. **4-Tier Latency Cascade, Cell Swap Memory (`cell_memory`) & Watch Space (`watch_space`):**
   - **T0 Deterministic Gate** (`graft-core` Envelope 0.2 + hand intrusion) -> **T1 Signed Cell Swap Memory** (`graft.cell_memory/0.1` at `.robot-gate/memory/cell_memory.graftmem.json`, `pqc-hybrid-v1` ML-DSA-65 + Ed25519 + RFC 8785 JCS + `pack_sha256`, + `<5 MB` int8/ONNX Micro-Head) -> **T2 Loopback Local VLM + Adjustable LoRA** (`ollama`, `vllm` multi-LoRA, or `llama_cpp`, default `gemma4:e2b`) -> **T3 Opt-In Frontier Escalation**.
   - Use `cell_memory` (`status | remember | recall | swap | list_packs | register_adapter | activate_adapter | verify | export_dataset | set_cascade`) to manage swappable `.graftmem.json` packs and SHA-256 pinned adapters, verify offline with `robot-gate memory verify --require-pq` or `graft-verify memory`, and consolidate offline/Colab weights via `./trainer/colab_consolidate.sh --gpu G4 --mode all --model gemma-4-e2b` (see [docs/CELL_MEMORY_AND_MODELS.md](docs/CELL_MEMORY_AND_MODELS.md)).
   - `watch_space` starts in `shadow_l0` (zero torque), tests via `action: "simulate"`, polls live OAK-D / scene marks / active iPhone LiDAR (`[iPHONE]`/`[LiDAR]`), skips VLM calls on T1 memory hits, auto-ratchets verified detections/hazard vetoes into T1 memory, and fails closed on hand intrusion (`HOLD_HAND_INTRUSION`).
5. **Single-Bus-Owner & Opt-In Composition:** `robot-gate` (`:8785`) owns physical servo actuation. Never bypass via shell (`ros2 topic pub /joint_trajectory` or `/cmd_vel`, raw Feetech/STS3215 writes, or safety-skip flags). When Google's `robotics` plugin or MuJoCo Studio is present, use it strictly for perception, calibration, planning, and simulation rehearsal via `.robot-gate/sim_handoff.json`. Call `software_hold` on any anomaly (`0 PL/SIL`, not an **ISO 13850** E-stop).

## 4. Local Hardware, Sensor & Optional Model Bridges

- Cell bridge (`:8785`, `GRAFT_CELL_URL`, includes `/api/memory*`): `uvx --from "robot-gate>=0.5.3" robot-gate serve --host 127.0.0.1 --port 8785`
- Optional OAK-D Lite depth (`:8787`, `GRAFT_DEPTH_URL`): `python sidecars/oakd-depth/oakd_depth.py`
- Optional iPhone Pro LiDAR / Side Cam (`:8788`/`:8789`, `GRAFT_LIDAR_URL`, `graft.lidar_sensor/0.1`, `ios/GraftEyeKit`): `node scripts/lidar-sensor-bridge.mjs --host 0.0.0.0 --port 8788 --https-port 8789`
- Optional T2 loopback-only local VLM backends (`0 PL/SIL`, strictly opt-in): Ollama (`http://127.0.0.1:11434`), vLLM multi-LoRA (`http://127.0.0.1:8000`), llama.cpp (`http://127.0.0.1:8081`) - inspect commands via `robot-gate model pull-spec`
- Strictly opt-in bearer gateway (`:8080`, `GRAFT_GATEWAY_URL`): `./gateway/start-gateway.sh`
- Optional LAN bench viewer (`0 PL/SIL` observation only): `uvx --from "robot-gate>=0.5.3" robot-gate bench --open --lan`
