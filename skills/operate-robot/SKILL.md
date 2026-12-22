---
name: operate-robot
description: Execute plain-English robot goals (look, nudge, pick, place, Watch Space standing orders, or MuJoCo sim rehearsal) inside signed software limits (0 PL/SIL) from beginner through multi-robot workflows by composing Graft Robotics signed gates, active iPhone Pro LiDAR and STS3215 load sensing, and opt-in Google robotics skills.
---

# Operate Robot: Zero-IK, Watch Space & Real-to-Sim-to-Real Loop

Handle plain-English robot goals ("pick up the red block", "nudge left", "rehearse in sim first", "watch the table") without asking beginners for IK or raw joint/XYZ coordinates.

## Non-Negotiable Invariants

- **Single-Bus-Owner (`:8785`):** `robot-gate` always owns physical servo actuation. When Google's `robotics` plugin (`~/.gemini/config/plugins/robotics`) is installed, reuse it strictly for perception, calibration math, planning, and MuJoCo simulation ONLY (never raw serial/Feetech/STS3215 writes, `ros2 topic pub` actuation, or `mujoco-playground` `mode="real"` direct hardware writes).
- **0 PL/SIL, Monotonic Safety Invariant & `L0_OBSERVE` Default:** All software checks, Cell Swap Memory (`.graftmem.json`), T1 Micro-Heads, T2 Local VLMs/LoRA adapters, SmolVLA skills, scene marks, OAK-D/iPhone LiDAR depth, STS3215 load/contact-resistance sensing, sim rollouts, and `software_hold` carry **0 PL/SIL** credit, never widen signed `ROBOT.md` / Envelope 0.2 bounds or override deterministic `DENY`, and never replace the stop means declared in `ROBOT.md` and confirmed by a person (a hardwired **ISO 13850** E-stop where the risk assessment calls for one). Every cell starts in `L0_OBSERVE` (motors locked) and requires explicit human confirmation of that stop means before `execute_verified_motion`.

## 6-Step Reactive Loop

1. **Inspect Cell, Cameras, Active iPhone LiDAR & Servo Telemetry:**
   - Call `get_cell_status` (`ROBOT.md` signature, trust tier, `mount`, `kinematics`, `cameras`, `iphoneParticipant`, `servoTelemetry`, `watchSpace`, compact `cellMemory`, passive `roboticsEcosystem`). If uninitialized, call `scaffold_robot_cell(writeNow: false)` first (set `mountHeightMm` for wheeled chassis/pedestal mounts).
   - Call `get_scene_marks(captureCamera: "both" | "all", includeDepth: true, includeSideDepth: true, includeServos: true)` for zero-shell live wrist (`:8785`), OAK-D (`:8787`), and iPhone Pro LiDAR (`:8788`/`:8789`, `graft.lidar_sensor/0.1`, `GraftEyeKit`) frames plus live STS3215 servo loads. Use `measureSideGap: { a, b }` on side LiDAR views for mm-level vertical clearance checks. If the arm blocks the view, propose `pose="inspect_mat"` or `"ready"`.
2. **Localize & Mark (`0 PL/SIL` Info Only):**
   - Save named marks via `annotate_scene` (e.g. `red_block`, `open_box`) while the gripper is empty and unoccluded.
   - Prefer Google's `robotics` plugin when `roboticsEcosystem.googleRoboticsPlugin.installed` is true: compose `rgb-object-localization`, `workspace-calibration` (never share `.robot_calibration.json` between sim and real), `visual-servoing`, `pick-and-place`, and `motion-planning`. Built-in vision, OAK-D/LiDAR depth and operator marks are the fallback when it is not installed (frozen: no new features; see `docs/GOOGLE_ROBOTICS_OVERLAP.md`).
3. **Optional Real-to-Sim Rehearsal:**
   - For clutter or `"rehearse in sim first"`, read `.robot-gate/sim_handoff.json` (exported via Workbench Real <-> Sim <-> Live) or signed `ROBOT.md` + `envelope.json`. With Google's `robotics` plugin, rehearse via `mujoco-studio-sidecar` (`[MuJoCo Studio](sidecar://robotics/mujoco_studio/)`), `mujoco-playground` (`mode="sim"`), `sim2real-gauntlet` (T0-T4 CRN), and `iteration`; otherwise rehearse in Graft Workbench **SIM** mode (fallback, frozen).
4. **Propose Verified Motion (`propose_motion`, Zero Actuation):**
   - Pick the simplest input: `target_mark` + `action` (`hover` | `pick` | `place` | `inspect`, `approach_m=0.06`), `relative_m: [dx, dy, dz]`, `pose` (`home` | `ready` | `inspect_mat` | `retract`), `joints_deg` / `joint_deltas_deg` / `gripper_pct` (3D FK + Envelope 0.2 + physical stops e.g. SO-ARM101 `wrist_flex <= +23.5 deg`), or `target_m` / `steps`. Pass `cascadeProvenance` when the target came from T1 Cell Swap Memory or T2/T3 perception so the Motion Approval card shows the provenance pill alongside `Gated by graft-core Envelope 0.2 · 0 PL/SIL`.
   - Summarize the Motion Approval card in 2-4 plain-English lines. On `DENY`, stop and revise using `hitBox`, `safeZLiftM`, or joint headroom.
5. **Approve on the Phone & Execute:**
   - When the cell is at L0 or its motors are locked, read the gate's next step in the `get_cell_status` text and repeat it with its place. On a real cell a person turns the motors on from the phone (HearAura, Robot tab, Go live: a card, hold it, then Face ID). A real gate refuses promote and arm from the Workbench, so offer those buttons only for a practice cell.
   - To run an `ALLOW` plan, call `execute_verified_motion(planHash)`. On a real cell a card then waits on the phone for 30 seconds: tell the person at once, call it again with the same `planHash`, and read `approval.state` (`waiting`, `moved`, `refused_on_phone`, `expired`, ...). Say "moved" only when it is `moved`. A plan with several waypoints is one card for each. On a practice cell it is a simulation; send `humanConfirmed` and `estopVerified` only when the person has said so.
6. **Visual + Servo Contact-Resistance Verification & Reactive Recovery:**
   - After each checkpoint settles, call `get_scene_marks(captureCamera: "both" | "all", includeServos: true)` to visually verify the outcome and inspect `servoTelemetry` (`maxLoadPct`, per-servo `loadPct`/`followingErrorDeg`, `contactResistanceDetected`, `gripperObjectDetected` - `0 PL/SIL` software sensing for table/box contact or grasp confirmation).
   - Route refusals by `recovery` / `denyCodes` (`SOFTWARE_ESTOP_LATCHED`, `HARD_RECEIPT_LATCH_DISARMED`, `HARDWARE_DRIFT`, `WORKSPACE_BOUNDS_VIOLATION`, `JOINT_LIMIT_VIOLATION`). If occluded or slipped, open and retract, re-mark, and cap retries at `<= 3`. On unexpected contact, high load, drift, or fault, call `software_hold` immediately.

## Watch Space (`watch_space`) & 4-Tier Latency Cascade

- Default mode is **`shadow_l0`** (zero motor torque): runs the opt-in **4-tier Latency Cascade** (`T0` deterministic hand/policy/fit/Envelope 0.2 gate -> `T1` signed `.graftmem.json` Cell Swap Memory via `cell_memory` + `<5 MB` Micro-Head where `<1 ms` CPU hits skip the VLM -> `T2` loopback-only local VLM across `localVlmBackend: "ollama" | "vllm" | "llama_cpp"` default `gemma4:e2b` with optional `localVlmAdapter` -> `T3` opt-in frontier escalation). Verified T2/T3 allow detections and hazard vetoes auto-ratchet into T1 memory when `autoRatchetMemory` is enabled, while active participants (`[OAK-D]`, `[iPHONE]`/`[LiDAR]` via `cameraSource: "overhead" | "wrist" | "side"`) feed 5-stage Envelope 0.2 checks (`SHADOW_WOULD_ACT`, `SKIP_TOO_BIG_FOR_BOX`, `SKIP_BLOCKED_CLASS`, `HOLD_HAND_INTRUSION`).
- Test without hardware via `watch_space(action="simulate", scenario="fitting_brick" | "oversized_box" | "blocked_mug" | "hand_intrusion" | "clear")`, or poll live sensors via `action="tick"`. Use `cell_memory` to swap task packs or manage SHA-256 pinned adapters (see `cell-memory` skill).
- Hand intrusion immediately fails closed (`HOLD_HAND_INTRUSION`, clears `lastPlan`). Escalate `shadow_l0` -> `assist_l1` -> `autonomous_l3` (time-boxed lease) only after clean shadow logs and Trust Ladder promotion; `watch_space` and Cell Swap Memory never energize motors directly and never override deterministic `DENY` (**0 PL/SIL**; physical **ISO 13850 E-stop** and hardware safeguarding always required).

## Progressive Depth & Multi-Robot Delegation

- **Guided / Operator / Engineer Workbench Modes:** Match depth without weakening gates (**Guided**: plain-English goals, `pose`/`target_mark`/`relative_m`; **Operator**: 2D Ortho & 3D World Mesh joint sliders, Watch Space, Camera/LiDAR PiP, Servo Load strip; **Engineer**: `bounds` Tighten/Widen re-signing, `joints_deg`/`steps`, Charter/Receipts, MuJoCo `sim2real-gauntlet`, `compliance-audit`).
- **Delegation:** Use `cell-auditor` for read-only audits; keep simulation agents separate from actuation; maintain one signed `ROBOT.md` cell, one `robot-gate` bus owner, and verified SPOC (`spoc_status` / `interop_lease`) per physical robot.
