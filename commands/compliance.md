---
description: Run offline ISO 10218:2025, Annex M 29-region contact, SPOC, CRA, EU 2023/1230, and PLD compliance checks or export signed evidence bundles.
argument-hint: "[summary | annex-m <region> <force_n> | export <bundle> | check <name>]"
---

# Graft Robotics Compliance & Evidence Audit

Arguments: `$ARGUMENTS`

- **Boundary (`0 PL/SIL`):** Every check and exported bundle provides **0 PL/SIL** credit and never replaces the stop means declared in `ROBOT.md` (a hardwired **ISO 13850** E-stop where the risk assessment calls for one), a hardware safety controller, or an ISO 12100 risk assessment. Exported bundles state the declared stop means, and for `none` the reason and who decided. Records state verifiable facts; manufacturers and integrators make all conformity determinations.
- **Change records:** They list changes outside the safety-related control system (AI models, prompts, task programs, software limits, tools) to support the integrator's own Art. 3(16) decision. They are not the Annex III 1.2.1(f) tracing log, which belongs to the safety-related control system, and they never decide whether a change is a substantial modification.
- **1. Inspect cell:** Call `get_cell_status` to confirm cell path, `ROBOT.md` signature (`pqc-hybrid-v1`: ML-DSA-65 + Ed25519), SHA-256 audit chain, Stage 1-4 latch, and SPOC state.
- **2. Dispatch check or export:**
  - `summary` (default) or named check (`boundary`, `change_status`, `spoc_status`, `cra_hardening`, `verify_audit`, `registry_check`, `passport_verify`, `sensor_fabric`, `interop_lease`): call `run_compliance_check(check=...)`.
  - Contact limit: call `check_annex_m_contact(body_region, force_n, pressure_n_cm2, transient)` across the 29 ISO 10218-2:2025 Annex M regions (transient contact on `skull_forehead`, `face`, `neck_larynx` fails closed).
  - Bundle export: call `export_compliance_bundle(bundle=...)` for `eu_compliance_pack` (`en`/`de`/`fr`), `pld_evidence` (`redactSecrets: true`), `eu_shadow_report`, `digital_instructions`, or `cra_sbom`.
- **3. Report:** Lead with a 1-line factual verdict and PASS/WARN/FAIL artifact paths; stay in `L0_OBSERVE` until hardware checks finish.
