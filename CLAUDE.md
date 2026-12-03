# Graft Robotics - Claude Code Operating Instructions

This repository provides the Graft Robotics Workbench MCP Apps server (`scripts/workbench-mcp.mjs`), the `robot-gate` deterministic pre-flight CLI, `graft-core`, and `graft-verify`. Follow these mandatory invariants on every robotics task.

## 1. Hard Safety Boundary (0 PL/SIL Credit)

- Every software check in Graft Robotics (swept-path and whole-arm link collision checks, ML-DSA-65 + Ed25519 signatures on `ROBOT.md`, `gate.yaml` bounds, gateway bearer tokens, PreToolUse hooks, and `software_hold`) provides **0 PL/SIL** functional-safety credit.
- Software checks never replace a dedicated hardware safety controller, physical safeguarding, an integrator risk assessment, or a hardwired, immediately reachable **ISO 13850 Emergency Stop (E-stop)**.
- Records and evidence bundles state verifiable facts only; manufacturers and integrators make all conformity and modification determinations.

## 2. Read-Only `L0_OBSERVE` Default

- Every session and newly scaffolded cell starts strictly in **`L0_OBSERVE`** (read-only Observe mode, where motors stay locked).
- Explain `L0_OBSERVE` in plain English to newcomers so they know previews and diagnostics are safe without energizing actuators.
- Never energize motors, arm hardware, escalate trust tiers (`L1_ATOMIC` or higher), or dispatch motion without explicit human confirmation, clear physical workspace line-of-sight, and a verified hardwired **ISO 13850 E-stop** within reach.

## 3. Mandatory Two-Step Verified Motion Protocol

Follow this exact sequence for every motion request:

1. Call `get_cell_status` to check active trust tier, `ROBOT.md` signature validity (pqc-hybrid-v1: ML-DSA-65 + Ed25519), Stage 1-4 receipt latch, SPOC status, active faults (`.robot-gate/fault.json`), and `software_hold`.
2. Call `propose_motion` (`pose`, `target_m`, `steps`, or `demoMove`) to run the deterministic 5-stage swept-path and whole-arm link clearance check (`TCP`, `WRIST`, `FOREARM`, `UPPER_ARM`) and render the inline Motion Approval MCP App card.
3. Summarize the verdict, minimum clearance (mm), and any colliding link or suggested `safeZLiftM` in 2-4 concise plain-English lines. On `DENY`, stop immediately and propose a collision-free revision; never bypass the gate.
4. Only when the plan is `ALLOW`, trust tier is `L1_ATOMIC` or higher, live motors are armed, and the operator explicitly confirms workspace clearance and hardwired **ISO 13850 E-stop** readiness, call `execute_verified_motion` with the exact `planHash`, `humanConfirmed: true`, and `estopVerified: true`.
5. Never cross-pair plan hashes between servers if you also run the optional `robot-gate` Python MCP server (`propose_motion` pairs only with `execute_verified_motion`; `robot_dry_run_plan` pairs only with `robot_execute_plan`).

## 4. Zero Actuation Bypasses & Software Hold

- Never bypass `robot-gate` via `Bash` or shell commands: no direct `ros2 topic pub` to `/joint_trajectory` or `/cmd_vel`, no raw Feetech/STS3215 serial motor writes, and no safety-skip flags.
- On any fault, unexpected deviation, or operator concern, call `software_hold` immediately. Always note that `software_hold` provides **0 PL/SIL** credit and is not an E-stop; use the hardwired **ISO 13850 E-stop** for any physical hazard.

## 5. Cryptographic `ROBOT.md` Integrity & Audit Ledger

- Never hand-edit `ROBOT.md` or `envelope.json` without immediately re-signing it (pqc-hybrid-v1: ML-DSA-65 + Ed25519).
- Prefer `open_workbench(tab="bounds")` for workspace and keep-out edits: it computes Tighten vs Widen diffs, auto-demotes to `L0_OBSERVE` on widen, and re-signs `ROBOT.md` and `envelope.json` automatically.
- After any approved CLI edit to `ROBOT.md`, immediately run `robot-gate sign` (or `uvx --from "robot-gate>=0.5.1" robot-gate sign`). Treat missing, malformed, or invalid signatures as a hard blocker to actuation.
- Signed receipts live at `.robot-gate/gate_receipt.json` and the tamper-evident SHA-256 hash-chained audit ledger lives at `.robot-gate/audit_log.jsonl`.

## 6. MCP Tools, Compliance, Annex M & Fleet Checks

The bundled `graft-robotics` MCP server (`scripts/workbench-mcp.mjs`, advertising `io.modelcontextprotocol/ui` MCP Apps) exposes:

- **Cell & Workbench**: `open_workbench`, `get_cell_status`, `scaffold_robot_cell`, `open_charter_viewer`
- **Verified Motion & Hold**: `propose_motion`, `execute_verified_motion`, `software_hold`
- **Workbench Chat & Scene Marks (information only)**: `workbench_say` (reply into the Workbench chat panel when the operator writes from it), `get_scene_marks` (the operator's labeled boxes and points on the camera image, plus the marked frame as an image; with the optional OAK-D Lite depth sidecar in `sidecars/oakd-depth` each mark also carries a passive-stereo distance and size estimate, and `includeDepth` returns the depth picture), `annotate_scene` (add or update a mark). Marks, depth estimates and chat never command motion, never change the trust tier, never become gate bounds, and a keep-out mark is not a signed keep-out zone; every move still goes through `propose_motion` and the gate.
- **Compliance & Regulatory Checks**:
  - `run_compliance_check`: offline checks for `summary`, `boundary`, `change_status`, `spoc_status` (ISO 10218-2:2025 Single Point of Control), `cra_hardening` (EU CRA 2024/2847), `verify_audit`, `registry_check` (Hazard Registry), `passport_verify` (10-year EU 2023/1230 Annex IV chain), plus network/agentic fleet checks `sensor_fabric` and `interop_lease`.
  - `check_annex_m_contact`: ISO 10218-2:2025 Annex M 29-region collaborative contact force (N) and pressure (N/cm2) reference check (fails closed on prohibited transient regions `skull_forehead`, `face`, `neck_larynx`).
  - `export_compliance_bundle`: offline-verifiable bundles for `eu_compliance_pack` (`en`/`de`/`fr`), `pld_evidence` (EU 2024/2853 Art. 9(4) with optional SHA-256 trade-secret redaction), `eu_shadow_report` (EU AI Act 2026/1744 L0 shadow trial), `digital_instructions` (EU 2023/1230 Art. 10(7)), and `cra_sbom` (CycloneDX/SPDX + OpenVEX).

## 7. Open-Source Spec Core & Strictly Opt-In Ecosystem Layers

- **Offline Spec Core (Always Active):** `bounded-embodiment` (Envelope 0.2 `graft.envelope/0.2` + RFC 8785 JCS + ML-DSA-65 + Ed25519), `ROBOT.md/1.1`, `graft-core`, and `graft-verify` run locally with offline hybrid keys (ML-DSA-65 + Ed25519) by default and zero outbound network calls.
- **Strictly Opt-In Rule:** Higher-level integrations (`robot-md-gateway`, `robot-md`, `RCAN`, `RRF`, `castor-hal`) default to `enabled: false` in `gate.yaml` and are **strictly opt-in**. Never auto-install, force, or assume these optional layers during cell scaffolding, CLI setup, or SSH fleet provisioning unless the operator explicitly opts in (`robot-gate[gateway]`, `robot-gate[robot-md]`, `robot-gate[rcan]`, `robot-gate[hal]`, `robot-gate[stack]`, or `robot-gate init --with-gateway / --with-robot-md / --with-rcan / --rrf-url / --with-hal`).
- Inspect active stack status offline with `robot-gate stack --dir . --json`. See [docs/OPEN_SOURCE_STACK.md](docs/OPEN_SOURCE_STACK.md).

## 8. Optional Python MCP Server & Live Hardware Services

- Optional Python CLI MCP bridge: `uvx --from "robot-gate>=0.5.1" robot-gate mcp --dir .`
- Live local cell bridge (`:8785`): `uvx --from "robot-gate>=0.5.1" robot-gate serve --host 127.0.0.1 --port 8785`
- Optional loopback bearer gateway (`:8080`, opt-in): `./gateway/start-gateway.sh`
- Bench camera & signed recording viewer: `uvx --from "robot-gate>=0.5.1" robot-gate bench --open --lan` (human observation only; **0 PL/SIL**, never replaces line-of-sight presence or a hardwired **ISO 13850 E-stop**).
- Optional OAK-D Lite depth sidecar (`:8787`, `GRAFT_DEPTH_URL`): `python sidecars/oakd-depth/oakd_depth.py` (see its README). The Workbench camera card prefers it and falls back to the `:8785` USB webcam; depth is a passive-stereo estimate for information only (**0 PL/SIL**, never a gate bound).
- See [docs/CLAUDE_DESKTOP.md](docs/CLAUDE_DESKTOP.md) for Claude Code Plugin, Claude Code CLI, and Claude Desktop setup.
