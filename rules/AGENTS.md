# Graft Robotics - Deterministic Robot-Control Rules

Follow these mandatory invariants whenever working with robotics hardware, `ROBOT.md` cells, motion planning, or the Graft Robotics Workbench:

1. **Zero Safety-Integrity Credit (`0 PL/SIL`)**:
   - Software pre-flight checks, swept-path collision checks, `safety-gate.mjs`, `robot-gate`, and LLM reasoning provide **0 PL / 0 SIL** safety credit.
   - Never claim or imply that software gating satisfies functional-safety hardware requirements. Physical safety always depends on a hardwired **ISO 13850 E-stop** and dedicated hardware safety controller.

2. **Start in `L0_OBSERVE` (Read-Only Observe Mode by Default)**:
   - Every new session and newly scaffolded cell starts in `L0_OBSERVE` (read-only Observe mode, where motors remain locked).
   - Explain `L0_OBSERVE` in plain English to newcomers so they know previews are safe and motors stay locked until they explicitly verify workspace clearance and a physical ISO 13850 E-stop and promote to `L1_ATOMIC` via the Workbench Trust Ladder (`open_workbench(tab="cell")`).
   - Never energize motors, command actuator torque, or escalate trust tiers without explicit human approval and verified physical readiness.

3. **Mandatory Two-Step Verified Motion Protocol**:
   - Always call `propose_motion` first (using `pose`, `target_m`, `steps`, or `demoMove`) to run deterministic swept-path clearance, workspace bounds, keep-out, and velocity/force checks before calling `execute_verified_motion` (with the exact returned `planHash`).
   - Never bypass `robot-gate` via `run_command` (no direct `ros2 topic pub` to `/joint_trajectory` or `/cmd_vel`, no raw Feetech/STS3215 serial motor writes, and no safety-skip flags).

4. **Verify Physical ISO 13850 E-Stop Before Actuation**:
   - Before requesting approval for `execute_verified_motion` or guiding the operator to raise the trust tier or arm motors in the Workbench (`open_workbench(tab="cell")`), confirm the operator has immediate physical access to a hardwired ISO 13850 E-stop and a clear workspace.
   - On any fault, unexpected deviation, or operator concern, call `software_hold` immediately (noting it is a software stop only, not an E-stop).

5. **Preserve Cryptographic `ROBOT.md` Integrity & Signed Receipts**:
   - Never hand-edit `ROBOT.md` without immediately re-signing it (ML-DSA-65 + Ed25519). Direct workspace/keep-out edits to the Workbench Bounds editor (`open_workbench(tab="bounds")`), which automatically computes Tighten vs Widen diffs, re-signs `ROBOT.md` and `envelope.json`, and auto-demotes to `L0_OBSERVE` on widen. For approved CLI edits, run `robot-gate sign` (or `uvx --from "robot-gate>=0.5.1" robot-gate sign`) immediately.
   - Treat missing, invalid, or mismatched signatures as a hard blocker to actuation.
   - Signed receipts live at `.robot-gate/gate_receipt.json` and the SHA-256 hash-chained audit ledger lives at `.robot-gate/audit_log.jsonl`.

6. **Visual-First & Plain-English Communication**:
   - Prefer inline visual cards (`open_workbench`, `scaffold_robot_cell` preview, `propose_motion`) over dumping raw joint arrays, occupancy tables, or verbose JSON telemetry into chat.
   - Whenever a visual card renders, keep chat commentary to 2-4 concise plain-English lines highlighting the key status, clearance, or next safe step. Avoid internal algorithm jargon.
