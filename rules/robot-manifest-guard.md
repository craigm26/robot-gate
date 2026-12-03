---
trigger: glob
globs: "ROBOT.md, envelope.json, gate.yaml"
description: "Enforce ML-DSA-65 + Ed25519 signing, workspace keep-out clearance invariants, and L0_OBSERVE defaults whenever reading or editing ROBOT.md, envelope.json, or gate.yaml."
---

# Robot Cell Manifest Guard

When inspecting or modifying `ROBOT.md`, `envelope.json`, or `gate.yaml`:

1. **`ROBOT.md` Cryptographic Integrity**:
   - Never edit kinematics, joint limits, speed caps, or trust rules in `ROBOT.md` and leave the manifest unsigned or stale.
   - For workspace bounds or keep-out zone edits, prefer opening the Workbench Bounds editor (`open_workbench(tab="bounds")`) instead of re-scaffolding over an existing cell. The Bounds editor automatically computes Tighten vs Widen diffs, auto-demotes to `L0_OBSERVE` on any widen, and re-signs `ROBOT.md` and `envelope.json`.
   - After any approved CLI/file edit to `ROBOT.md`, immediately re-sign using `robot-gate sign` (or `uvx --from "robot-gate>=0.5.1" robot-gate sign`) and verify the signature (both halves) before any motion proposal.

2. **`envelope.json` Keep-Out & Clearance Invariants**:
   - Preserve positive keep-out buffer margins around benches, cameras, fixtures, and human work zones, and keep table/floor Z-plane hard stops intact.
   - Never widen workspace bounds or shrink keep-out zones unless explicitly instructed by the operator, and re-verify with a dry-run `propose_motion`.

3. **`gate.yaml` Safe Defaults & Signed Evidence**:
   - Keep default startup tier set to `L0_OBSERVE` (read-only Observe mode) and keep signature verification, `.robot-gate/gate_receipt.json` signing, and `.robot-gate/audit_log.jsonl` SHA-256 hash-chaining enabled.
   - Bind the local bridge to `127.0.0.1:8785` by default; expose LAN access only when the operator explicitly requests bench viewing (`robot-gate bench --open --lan`).
   - Remind the operator that software gate rules provide **0 PL/SIL** credit and never replace a physical ISO 13850 E-stop.

4. **Visual-First Review & Post-Edit Read-Only Audit**:
   - Prefer `open_workbench(tab="charter")` or `open_workbench(tab="bounds")` with 2-4 plain-English summary lines instead of pasting raw manifest dumps into chat.
   - After modifying any of these three manifests, recommend invoking the `cell-auditor` read-only subagent to validate signatures (ML-DSA-65 + Ed25519), keep-out geometry, and `.robot-gate/audit_log.jsonl` hash-chain continuity prior to motion.
