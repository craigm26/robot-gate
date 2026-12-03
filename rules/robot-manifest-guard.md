---
trigger: glob
globs: "ROBOT.md, envelope.json, gate.yaml"
description: "Enforce ML-DSA-65 + Ed25519 signing, keep-out clearance invariants, and L0_OBSERVE defaults whenever reading or editing ROBOT.md, envelope.json, or gate.yaml."
---

# Robot Cell Manifest Guard

When reading or modifying `ROBOT.md`, `envelope.json`, or `gate.yaml`:

1. **Hybrid Cryptographic Integrity (`ROBOT.md`, `envelope.json`):** Never leave manifests unsigned or stale. Prefer `open_workbench(tab="bounds")` (computes Tighten vs Widen diffs, auto-demotes to `L0_OBSERVE` on widen, and re-signs automatically with `pqc-hybrid-v1`: ML-DSA-65 + Ed25519). After any approved CLI edit, immediately run `robot-gate sign` (`uvx --from "robot-gate>=0.5.3" robot-gate sign`) and verify before proposing motion.
2. **Keep-Out & Clearance Invariants (`envelope.json`):** Preserve positive keep-out margins around benches, cameras, fixtures, and human work zones plus floor/table Z-plane limits. Never widen bounds or shrink keep-outs without explicit operator approval and a fresh `propose_motion` dry-run.
3. **Safe Defaults & Evidence (`gate.yaml`):** Keep startup tier `L0_OBSERVE`, `pqc-hybrid-v1` (ML-DSA-65 + Ed25519) verification, `.robot-gate/gate_receipt.json` signing, `.robot-gate/audit_log.jsonl` SHA-256 chaining, opt-in `integrations.*` OFF unless requested, and loopback bind `127.0.0.1:8785` (LAN only on explicit `robot-gate bench --open --lan`). Remind the operator that software rules provide **0 PL/SIL** credit and never replace a hardwired **ISO 13850** E-stop.
4. **Visual Review & Post-Edit Audit:** Prefer `open_workbench(tab="charter" | "bounds")` with 2-4 plain-English lines over raw dumps, and run the read-only `cell-auditor` subagent after any edit prior to motion.
