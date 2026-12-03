---
name: compliance-audit
description: Run Graft Robotics regulatory and technical compliance checks (ISO 10218:2025, Annex M 29-region contact limits, SPOC authority, EU Machinery Regulation 2023/1230, CRA 2024/2847 SBOM/hardening, PLD 2024/2853 Art. 9(4) redacted evidence export, EU AI Act 2026/1744 L0 shadow report, Art. 10(7) digital instructions, Change Check, 10-year Annex IV passport, and Hazard Registry).
---

# Graft Robotics Compliance & Evidence Audit

Run offline-verifiable compliance checks and generate signed technical documentation bundles for any robot cell workspace.

## Mandatory Safety & Regulatory Boundary

- Every check and artifact produced by `robot-gate` and Graft Workbench provides **0 PL / 0 SIL** functional-safety credit.
- Software gating never replaces a hardwired **ISO 13850 Emergency Stop (E-stop)**, ISO 13849-1 safety relays or safety PLC, physical guarding, or a formal ISO 12100 risk assessment.
- Records state verifiable facts. Manufacturers, integrators, or their consultants make conformity and substantial-modification determinations. Never claim a cell is "certified", "safety-rated", or "not a substantial modification".

## Workflow

1. **Inspect cell state first:**
   - Call `get_cell_status` to confirm the active cell directory, `ROBOT.md` signature validity (ML-DSA-65 + Ed25519), SHA-256 audit chain status, Stage 1-4 receipt latch, and SPOC status.
2. **Run compliance readiness checks (`run_compliance_check`):**
   - Start with `run_compliance_check(check="summary")` for an all-in-one readout across:
     - `boundary` (`hardware_safety_boundary.json` ISO 13850 / 0 PL/SIL declaration)
     - `change_status` (Change Check factual diff against `foreseen_changes.yaml`)
     - `spoc_status` (ISO 10218-2:2025 Single Point of Control authority lease)
     - `cra_hardening` (EU CRA 2024/2847 + ISO 10218 Cl. 5.1.16/5.2.16 hardening)
     - `verify_audit` (offline SHA-256 audit chain integrity)
     - `registry_check` (offline Physical-AI Hazard & Boundary Signature Registry)
     - `passport_verify` (10-year EU 2023/1230 Annex IV lineage chain)
   - Run individual checks (`sensor_fabric`, `interop_lease`, etc.) when drilling down.
3. **Evaluate collaborative contact limits (`check_annex_m_contact`):**
   - Check any of the **29 ISO 10218-2:2025 Annex M body regions** (`skull_forehead`, `face`, `neck_larynx`, `chest`, `hand_palm_dominant`, etc.) for quasi-static or transient force (N) and pressure (N/cm2).
   - Note that transient elevated contact is prohibited for `skull_forehead`, `face`, and `neck_larynx` and fails closed.
4. **Export offline-verifiable evidence bundles (`export_compliance_bundle`):**
   - `eu_compliance_pack`: ISO 10218:2025 & EU Machinery Regulation (EU) 2023/1230 ZIP dossier (`lang`: `en`, `de`, `fr`)
   - `pld_evidence`: Directive (EU) 2024/2853 (PLD) Art. 9(4) incident evidence export (pass `redactSecrets: true` for SHA-256 trade-secret redaction tombstones)
   - `eu_shadow_report`: EU AI Act (2026/1744) & BetrSichV 48-hour zero-motion `L0_OBSERVE` shadow-trial report
   - `digital_instructions`: EU 2023/1230 Art. 10(7) downloadable digital boundary instructions (`en`, `de`, `fr`)
   - `cra_sbom`: EU CRA (EU) 2024/2847 CycloneDX + SPDX SBOM and OpenVEX bundle
5. **Present findings plainly:**
   - Lead with a 1-line factual status summary, list concrete PASS/WARN/FAIL checks with file paths, and keep the cell in `L0_OBSERVE` until the operator completes hardware checks.
