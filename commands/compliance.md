---
description: Run offline ISO 10218:2025, Annex M 29-region contact, SPOC, CRA, EU 2023/1230, and PLD compliance checks or export signed evidence bundles.
argument-hint: "[summary | annex-m <region> <force_n> | export <bundle> | check <name>]"
---

# Graft Robotics Compliance & Evidence Audit

Run offline-verifiable compliance checks, ISO 10218-2:2025 Annex M contact checks, and evidence bundle exports for the active robot cell.

Arguments passed by operator: `$ARGUMENTS`

## Mandatory Boundary

- Every check and exported bundle provides **0 PL/SIL** functional-safety credit and never replaces a hardwired **ISO 13850** E-stop, hardware safety controller, physical guarding, or formal ISO 12100 risk assessment.
- Records state verifiable facts only; manufacturers and integrators make all conformity and modification determinations.

## Steps

1. **Read current cell status**:
   - Call `get_cell_status` to confirm the active cell directory, `ROBOT.md` signature status (ML-DSA-65 + Ed25519), SHA-256 audit chain integrity, Stage 1-4 receipt latch, and SPOC authority state.
2. **Dispatch the requested check or export**:
   - Default or `summary`: call `run_compliance_check(check="summary")` across `boundary`, `change_status`, `spoc_status`, `cra_hardening`, `verify_audit`, `registry_check`, and `passport_verify`.
   - Individual check (`boundary`, `change_status`, `spoc_status`, `cra_hardening`, `verify_audit`, `registry_check`, `passport_verify`, `sensor_fabric`, `interop_lease`): call `run_compliance_check(check=...)`.
   - Collaborative contact check: call `check_annex_m_contact(body_region=..., force_n=..., pressure_n_cm2=..., transient=...)` across the 29 ISO 10218-2:2025 Annex M body regions (note that transient contact is prohibited on `skull_forehead`, `face`, and `neck_larynx` and fails closed).
   - Evidence bundle export: call `export_compliance_bundle(bundle=...)` for `eu_compliance_pack` (`en`/`de`/`fr`), `pld_evidence` (EU 2024/2853 Art. 9(4) with `redactSecrets: true` by default), `eu_shadow_report` (EU AI Act 2026/1744 L0 shadow trial), `digital_instructions` (EU 2023/1230 Art. 10(7)), or `cra_sbom` (CRA 2024/2847 SBOM + OpenVEX).
3. **Present factual results clearly**:
   - Lead with a 1-line factual verdict, summarize PASS/WARN/FAIL checks with exact artifact paths, and keep the cell in read-only `L0_OBSERVE` until hardware safety checks are complete.
