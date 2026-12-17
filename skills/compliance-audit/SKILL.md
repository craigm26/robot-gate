---
name: compliance-audit
description: Run offline Graft Robotics regulatory checks (ISO 10218:2025, Annex M 29-region contact, SPOC, EU 2023/1230, CRA 2024/2847, PLD 2024/2853 Art. 9(4), EU AI Act 2026/1744 L0 shadow report, Art. 10(7) instructions, Change Check, 10-year Annex IV passport, Hazard Registry) and export signed evidence bundles.
---

# Graft Robotics Compliance & Evidence Audit

Run offline-verifiable compliance checks and export signed technical documentation bundles for any robot cell.

## Mandatory Boundary

- Every check and bundle produced by `robot-gate` and Graft Workbench provides **0 PL/SIL** functional-safety credit and never replaces a hardwired **ISO 13850 E-stop**, safety PLC/relays, physical guarding, or an ISO 12100 risk assessment.
- Records state verifiable facts only; manufacturers, integrators, or their consultants make all conformity, functional-safety, and modification determinations.
- Change records list changes outside the safety-related control system (AI models, prompts, task programs, software limits, tools) to support the integrator's own Art. 3(16) decision. They are not the Annex III 1.2.1(f) tracing log, which belongs to the safety-related control system, and they never decide whether a change is a substantial modification.

## Workflow

1. **Inspect Cell First:** Call `get_cell_status` to confirm cell path, `ROBOT.md` signature validity (`pqc-hybrid-v1`: ML-DSA-65 + Ed25519), SHA-256 audit chain integrity, Stage 1-4 receipt latch, and SPOC state.
2. **Run Regulatory Checks (`run_compliance_check`):**
   - Start with `run_compliance_check(check="summary")` across `boundary` (`hardware_safety_boundary.json`), `change_status` (`foreseen_changes.yaml`), `spoc_status` (ISO 10218-2:2025 Single Point of Control), `cra_hardening` (CRA 2024/2847 + ISO 10218 Cl. 5.1.16/5.2.16), `verify_audit` (SHA-256 chain), `registry_check` (Hazard Registry), and `passport_verify` (10-year EU 2023/1230 Annex IV chain).
   - Use `sensor_fabric` and `interop_lease` for network/multi-robot coordination; always confirm `spoc_status` + `interop_lease` before multi-agent work. Treat perception, LiDAR, servo load sensing, and MuJoCo sim strictly as `0 PL/SIL` inputs.
3. **Evaluate Contact Limits (`check_annex_m_contact`):** Check any of the **29 ISO 10218-2:2025 Annex M body regions** for quasi-static or transient force (N) and pressure (N/cm2). Transient impact is prohibited on `skull_forehead`, `face`, and `neck_larynx` and fails closed.
4. **Export Evidence Bundles (`export_compliance_bundle`):**
   - `eu_compliance_pack` (`en`/`de`/`fr`): ISO 10218:2025 & EU 2023/1230 ZIP dossier
   - `pld_evidence` (`redactSecrets: true` default): Directive (EU) 2024/2853 Art. 9(4) incident bundle with SHA-256 redaction tombstones
   - `eu_shadow_report`: EU AI Act 2026/1744 & BetrSichV zero-motion `L0_OBSERVE` shadow-trial report
   - `digital_instructions` (`en`/`de`/`fr`): EU 2023/1230 Art. 10(7) digital boundary instructions
   - `cra_sbom`: CRA 2024/2847 CycloneDX + SPDX SBOM and OpenVEX bundle
5. **Report Clearly:** Lead with a 1-line factual verdict, list PASS/WARN/FAIL checks with exact paths, and stay in `L0_OBSERVE` until hardware checks are complete.
