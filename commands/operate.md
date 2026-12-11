---
description: Run a plain-English robot goal (look, nudge, pick, place, Watch Space, or MuJoCo sim rehearsal) via Graft Robotics signed gates, active iPhone LiDAR and STS3215 load sensing, and opt-in Google robotics skills.
argument-hint: "<plain-English goal, e.g. 'pick up the red block', 'watch the table', or 'rehearse in sim first'>"
---

# Plain-English Robot Operation & Real-to-Sim-to-Real Loop

Goal: `$ARGUMENTS`

- **Boundary (`0 PL/SIL`, Monotonic Invariant & Single-Bus-Owner):** Software checks, Cell Swap Memory (`.graftmem.json`), T1 Micro-Heads, T2 Local VLMs/LoRA adapters, marks, OAK-D/iPhone LiDAR depth, STS3215 contact-resistance sensing, sim rollouts, and `software_hold` carry **0 PL/SIL** credit, never widen signed `ROBOT.md` / Envelope 0.2 bounds or override deterministic `DENY`, and never replace a hardwired **ISO 13850** E-stop. `robot-gate` (`:8785`) owns physical actuation; reuse Google's installed `robotics` plugin strictly for perception, calibration, planning, and MuJoCo sim only.
- **1. Inspect & capture:** Call `get_cell_status` (includes compact `cellMemory`) and `get_scene_marks(captureCamera: "both" | "all", includeDepth: true, includeSideDepth: true, includeServos: true)` (if uninitialized, run `scaffold_robot_cell(writeNow: false)` first). Use `annotate_scene` to mark targets and `measureSideGap` on side iPhone LiDAR views when needed.
- **2. Watch Space, 4-Tier Cascade or Sim Rehearsal (optional):** For standing orders ("watch the table"), configure `watch_space` starting in `shadow_l0` (fail-closed on hand intrusion, `[iPHONE]`/`[LiDAR]` active participant, opt-in T1 signed `.graftmem.json` swap memory hits skipping VLM, loopback T2 `ollama|vllm|llama_cpp`, auto-ratchet into `cell_memory`). For sim rehearsal, use `.robot-gate/sim_handoff.json` with MuJoCo Studio (`[MuJoCo Studio](sidecar://robotics/mujoco_studio/)`, `mode="sim"`) or Workbench **SIM** mode.
- **3. Propose (`propose_motion`, zero actuation):** Call `propose_motion` via `target_mark` + `action`, `relative_m`, `pose`, `joints_deg`/`joint_deltas_deg`/`gripper_pct`, or `steps` (include `cascadeProvenance` when sourced from T1/T2/T3). Summarize the Motion Approval card in 2-4 lines; stop and revise on `DENY`.
- **4. Execute & verify:** In `L0_OBSERVE`, direct the operator to `open_workbench(tab="cell")` to confirm workspace clearance + hardwired **ISO 13850** E-stop, promote to `L1_ATOMIC` (`L1_ATOMIC_ASSIST` in the trust API), and arm hardware. Execute `ALLOW` plans via `execute_verified_motion(planHash, humanConfirmed: true, estopVerified: true)`, then re-check cameras and `servoTelemetry` via `get_scene_marks` (`<= 3` retries; `software_hold` on anomaly).
