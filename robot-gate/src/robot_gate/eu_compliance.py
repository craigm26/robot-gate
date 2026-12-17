"""EU Machinery Regulation (EU) 2023/1230 structured dossier artifacts and Hardware Safety Boundary.

Generates strictly factual, offline-verifiable artifacts for `--profile eu-2023-1230`:
  - `annex_iv/annex_iv_index.json` and `annex_iv/ANNEX_IV_CHECKLIST.md`
    (Annex IV Part A technical file index mapping bundled hashed evidence vs manufacturer items)
  - `annex_v/EU_DoC_PartA_DRAFT.json` and `annex_v/EU_DoC_PartA_DRAFT.md`
    (Annex V Part A EU Declaration of Conformity, clearly labeled DRAFT FOR MANUFACTURER / INTEGRATOR COMPLETION)
  - `annex_v/EU_DoI_PartB_DRAFT.json` and `annex_v/EU_DoI_PartB_DRAFT.md`
    (Annex V Part B EU Declaration of Incorporation, clearly labeled DRAFT FOR MANUFACTURER / INTEGRATOR COMPLETION)
  - `risk/iso12100_risk_register.csv` and `risk/iso12100_risk_register.json`
    (Safexpert-importable columns separating hardware PL/SIL safety functions from 0-PL/SIL software gate)
  - `hardware_safety_boundary.json`
    (Schema, loader, validator, and template capturing certified safety PLC, ISO 13850 E-stop,
    ISO 13849-1 PL/Cat, SISTEMA SHA-256 reference, and explicit 0-PL/SIL non-safety-component declaration)

Guardrails (CHARTER.md):
  - Entity: Craig Merry, sole proprietor, Carmichael, California. Product: Graft Robotics.
  - Software claims 0 PL/SIL credit and is NOT an ISO 13850 hardware E-stop.
  - Records state facts; humans and consultants decide whether a change is a substantial modification.
  - Plain writing: zero em-dashes in generated copy.
"""

from __future__ import annotations

import csv
import io
import json
import re
import time
from pathlib import Path
from typing import Any

from . import SAFETY_BOUNDARY_STATEMENT

EU_PROFILE_NAME = "eu-2023-1230"
HARDWARE_BOUNDARY_SCHEMA_VERSION = "0.1-draft"
HARDWARE_BOUNDARY_FILENAME = "hardware_safety_boundary.json"

GRAFT_VENDOR_STATEMENT = (
    "Graft Robotics (Craig Merry, sole proprietor, Carmichael, California) supplies open-source "
    "software pre-flight checks and signed record tooling. Graft software is not a safety component "
    "under Regulation (EU) 2023/1230 Article 3(3) or Annex II, claims 0 PL and 0 SIL risk-reduction "
    "credit, and is not an ISO 13850 emergency stop. It works alongside hardwired emergency stops, "
    "safety relays or a safety PLC, physical guarding, and a formal risk assessment completed by "
    "the manufacturer or system integrator."
)

NON_SAFETY_COMPONENT_DECLARATION = (
    "Graft Robotics software (robot-gate, robot-md-gateway, graft-core) is not a safety component "
    "under Regulation (EU) 2023/1230. It claims 0 Performance Level (PL) credit and 0 Safety "
    "Integrity Level (SIL) credit, and it is not an ISO 13850 hardware emergency stop. All "
    "safety-related risk reduction relies on the hardwired ISO 13850 stop circuit, ISO 13849-1 "
    "safety relays or safety PLC, safeguarding, and formal ISO 12100 risk assessment documented below."
)

DRAFT_BANNER = "DRAFT FOR MANUFACTURER / INTEGRATOR COMPLETION"

_SHA256_RE = re.compile(r"^(?:sha256:)?[0-9a-fA-F]{64}$")
_VALID_STOP_CATEGORIES = {"0", "1"}
_VALID_TARGET_PLS = {"PLa", "PLb", "PLc", "PLd", "PLe", "SIL1", "SIL2", "SIL3", "UNSPECIFIED"}

SAFEXPERT_CSV_COLUMNS: tuple[str, ...] = (
    "hazard_id",
    "lifecycle_phase",
    "hazard_origin_iso12100",
    "hazardous_situation",
    "hazardous_event",
    "harm",
    "severity_s",
    "frequency_f",
    "avoidance_p",
    "initial_risk_level",
    "risk_reduction_layer",
    "hardware_safety_function_pl_sil",
    "software_preflight_control",
    "software_pl_sil_credit",
    "residual_risk_status",
    "verification_evidence_path",
    "verification_evidence_sha256",
    "owner_action_required",
)


class HardwareBoundaryError(ValueError):
    """Raised when hardware_safety_boundary.json fails schema or safety-boundary validation."""


def build_hardware_safety_boundary_template(
    *,
    embodiment: str = "so_arm101",
    organization: str = "REPLACE: Manufacturer or System Integrator Legal Name",
    rrn: str | None = None,
    cell_id: str | None = None,
) -> dict[str, Any]:
    """Build a draft hardware_safety_boundary.json template for manufacturer/integrator completion."""
    return {
        "schema_version": HARDWARE_BOUNDARY_SCHEMA_VERSION,
        "status": "draft_template",
        "cell_id": cell_id or f"{embodiment}-cell-1",
        "embodiment": embodiment,
        "rrn": rrn,
        "organization": organization,
        "updated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "software_pl_sil_credit": 0,
        "zero_pl_sil_credit": True,
        "non_safety_component_declaration": NON_SAFETY_COMPONENT_DECLARATION,
        "canonical_safety_boundary": SAFETY_BOUNDARY_STATEMENT,
        "safety_plc": {
            "manufacturer": "REPLACE: e.g. Pilz / Siemens / Sick",
            "model": "REPLACE: e.g. PNOZmulti 2 PNOZ m B0",
            "firmware_version": "REPLACE: firmware revision",
            "certificate_ref": "REPLACE: TUV / DGUV / Notified Body certificate number",
        },
        "estop_circuit": {
            "circuit_id": "REPLACE: e.g. ES-CELL-01",
            "standard": "ISO 13850",
            "stop_category": "0",
            "hardwired_independent_of_host": True,
            "actuators_power_removed": True,
            "notes": "Hardwired emergency stop circuit removes actuator energy independently of host OS and robot-gate.",
        },
        "functional_safety": {
            "standard": "ISO 13849-1:2023",
            "target_pl": "PLd",
            "category": "Cat 3",
            "sistema_report_ref": "REPLACE: e.g. SISTEMA-CELL-01-revA.pdf",
            "sistema_sha256": None,
        },
        "risk_assessment": {
            "standard": "ISO 12100:2010",
            "document_ref": "REPLACE: e.g. RA-2027-014",
            "revision": "rev A",
            "assessor": "REPLACE: Responsible safety engineer or consultant",
            "date": time.strftime("%Y-%m-%d", time.gmtime()),
        },
    }


def find_hardware_boundary_placeholders(data: Any) -> list[str]:
    """Return dotted paths for unfilled REPLACE: placeholders (or status=draft_template) in a boundary doc."""
    found: list[str] = []

    def _walk(node: Any, prefix: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                path = f"{prefix}.{k}" if prefix else str(k)
                _walk(v, path)
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, f"{prefix}[{idx}]")
        elif isinstance(node, str):
            if "REPLACE:" in node:
                found.append(prefix or "value")

    if isinstance(data, dict):
        if str(data.get("status") or "").strip().lower() == "draft_template":
            found.append("status=draft_template")
        _walk(data, "")
    return found


def validate_hardware_safety_boundary(
    data: Any,
    *,
    require_completed: bool = False,
) -> tuple[bool, list[str]]:
    """Validate a hardware_safety_boundary.json mapping. Fails closed on non-zero software PL/SIL credit."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return False, ["hardware_safety_boundary.json root must be a JSON object"]

    if str(data.get("schema_version") or "") != HARDWARE_BOUNDARY_SCHEMA_VERSION:
        errors.append(
            f"schema_version must be '{HARDWARE_BOUNDARY_SCHEMA_VERSION}', got {data.get('schema_version')!r}"
        )

    credit = data.get("software_pl_sil_credit")
    if isinstance(credit, bool) or credit != 0:
        errors.append("software_pl_sil_credit must be 0 (Graft software claims 0 PL/SIL risk-reduction credit)")
    if "zero_pl_sil_credit" in data and data.get("zero_pl_sil_credit") is not True:
        errors.append("zero_pl_sil_credit must be true")

    decl = data.get("non_safety_component_declaration")
    if not isinstance(decl, str) or not decl.strip():
        errors.append("non_safety_component_declaration must be a non-empty string")
    else:
        low = decl.lower()
        if "0" not in low or ("pl" not in low and "sil" not in low):
            errors.append("non_safety_component_declaration must state 0 PL/SIL credit")

    plc = data.get("safety_plc")
    if not isinstance(plc, dict):
        errors.append("safety_plc must be an object")
    else:
        for req in ("manufacturer", "model"):
            if not isinstance(plc.get(req), str) or not str(plc.get(req)).strip():
                errors.append(f"safety_plc.{req} must be a non-empty string")

    estop = data.get("estop_circuit")
    if not isinstance(estop, dict):
        errors.append("estop_circuit must be an object")
    else:
        if not isinstance(estop.get("circuit_id"), str) or not estop["circuit_id"].strip():
            errors.append("estop_circuit.circuit_id must be a non-empty string")
        if str(estop.get("stop_category")) not in _VALID_STOP_CATEGORIES:
            errors.append(f"estop_circuit.stop_category must be one of {sorted(_VALID_STOP_CATEGORIES)}")
        if estop.get("hardwired_independent_of_host") is not True:
            errors.append("estop_circuit.hardwired_independent_of_host must be true")
        if estop.get("actuators_power_removed") is not True:
            errors.append("estop_circuit.actuators_power_removed must be true")

    fs = data.get("functional_safety")
    if not isinstance(fs, dict):
        errors.append("functional_safety must be an object")
    else:
        if str(fs.get("target_pl")) not in _VALID_TARGET_PLS:
            errors.append(f"functional_safety.target_pl must be one of {sorted(_VALID_TARGET_PLS)}")
        if not isinstance(fs.get("category"), str) or not str(fs.get("category")).strip():
            errors.append("functional_safety.category must be a non-empty string")
        s_sha = fs.get("sistema_sha256")
        if s_sha is not None and (not isinstance(s_sha, str) or not _SHA256_RE.fullmatch(s_sha.strip())):
            errors.append("functional_safety.sistema_sha256 must be null or a 64-hex SHA-256 digest")

    if require_completed:
        placeholders = find_hardware_boundary_placeholders(data)
        if placeholders:
            errors.append(
                f"hardware_safety_boundary.json has unfilled template placeholders: {', '.join(placeholders[:6])}"
            )

    return (len(errors) == 0), errors


def load_hardware_safety_boundary(
    workspace_root: Path,
    explicit_path: Path | str | None = None,
) -> tuple[dict[str, Any] | None, Path | None, list[str]]:
    """Locate, load, and validate hardware_safety_boundary.json if present."""
    candidates: list[Path] = []
    if explicit_path is not None:
        candidates.append(Path(explicit_path).expanduser().resolve())
    else:
        candidates.extend(
            [
                workspace_root / HARDWARE_BOUNDARY_FILENAME,
                workspace_root / ".robot-gate" / HARDWARE_BOUNDARY_FILENAME,
            ]
        )
    chosen = next((p for p in candidates if p.is_file()), None)
    if chosen is None:
        if explicit_path is not None:
            return None, None, [f"hardware safety boundary file not found: {explicit_path}"]
        return None, None, []
    try:
        parsed = json.loads(chosen.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        return None, chosen, [f"failed to parse {chosen.name}: {exc}"]
    ok, errs = validate_hardware_safety_boundary(parsed)
    return (parsed if ok else parsed), chosen, errs


def _find_bundle_entry(bundle_files: dict[str, dict[str, Any]], suffix: str) -> tuple[str | None, str | None]:
    for rel, meta in sorted(bundle_files.items()):
        if rel == suffix or rel.endswith("/" + suffix) or rel == f"evidence/{suffix}":
            return rel, str(meta.get("sha256") or "")
    return None, None


def _bundle_entries_matching(
    bundle_files: dict[str, dict[str, Any]],
    *,
    category: str | None = None,
    prefix: str | None = None,
) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for rel, meta in sorted(bundle_files.items()):
        if category is not None and meta.get("category") != category:
            continue
        if prefix is not None and not rel.startswith(prefix):
            continue
        out.append({"path": rel, "sha256": str(meta.get("sha256") or "")})
    return out


def build_annex_iv_index(
    manifest_body: dict[str, Any],
    bundle_files: dict[str, dict[str, Any]],
    change_history: dict[str, Any],
    hardware_boundary: dict[str, Any] | None,
    *,
    profile: str | None = None,
) -> dict[str, Any]:
    """Build annex_iv/annex_iv_index.json mapping EU 2023/1230 Annex IV Part A items to hashed pack evidence."""
    ws = manifest_body.get("workspace") or {}
    eu_ctrl = ((manifest_body.get("clauses") or {}).get("eu_2023_1230_machinery_regulation") or {}).get("controls") or {}

    robot_md_path, robot_md_sha = _find_bundle_entry(bundle_files, "ROBOT.md")
    envelope_path, envelope_sha = _find_bundle_entry(bundle_files, "envelope.json")
    hw_prof_path, hw_prof_sha = _find_bundle_entry(bundle_files, "hardware_profile.json")
    receipt_path, receipt_sha = _find_bundle_entry(bundle_files, "gate_receipt.json")
    audit_path, audit_sha = _find_bundle_entry(bundle_files, "audit_log.jsonl")
    foreseen_path, foreseen_sha = _find_bundle_entry(bundle_files, "foreseen_changes.yaml")
    boundary_path, boundary_sha = _find_bundle_entry(bundle_files, HARDWARE_BOUNDARY_FILENAME)
    passport_path, passport_sha = _find_bundle_entry(bundle_files, "GRAFT_CELL_PASSPORT.json")

    change_record_files = _bundle_entries_matching(bundle_files, category="change_record")
    skill_files = _bundle_entries_matching(bundle_files, category="skill")
    policy_files = _bundle_entries_matching(bundle_files, category="policy")

    def _ev(path: str | None, sha: str | None) -> list[dict[str, str]]:
        return [{"path": path, "sha256": sha}] if path and sha else []

    items: list[dict[str, Any]] = [
        {
            "annex_iv_ref": "Annex IV Part A (a)",
            "title": "Complete description of the machinery and its intended use",
            "owner": "graft_evidence_plus_integrator",
            "status": "evidence_bundled" if robot_md_path else "manufacturer_must_supply",
            "graft_evidence": _ev(robot_md_path, robot_md_sha) + _ev(passport_path, passport_sha),
            "manufacturer_must_supply": [
                "Full physical machinery specification, intended use statement, and foreseeable misuse boundaries",
                "Mechanical installation drawings and cell layout",
            ],
        },
        {
            "annex_iv_ref": "Annex IV Part A (b)",
            "title": "Risk assessment documentation (ISO 12100) and applied protective measures",
            "owner": "manufacturer_or_integrator",
            "status": "draft_provided" if profile == EU_PROFILE_NAME else "manufacturer_must_supply",
            "graft_evidence": (
                [{"path": "risk/iso12100_risk_register.csv", "note": "Draft risk register template separating hardware PL/SIL from 0-PL/SIL software"}]
                if profile == EU_PROFILE_NAME
                else []
            )
            + _ev(boundary_path, boundary_sha),
            "manufacturer_must_supply": [
                "Signed ISO 12100 / ISO 10218-2 cell risk assessment and residual risk sign-off",
                "SISTEMA / ISO 13849-1 Performance Level calculation report for every hardware safety function",
            ],
        },
        {
            "annex_iv_ref": "Annex IV Part A (c)",
            "title": "Design and manufacturing drawings, control circuit diagrams, and safety hardware schematics",
            "owner": "manufacturer_or_integrator",
            "status": "manufacturer_must_supply",
            "graft_evidence": _ev(boundary_path, boundary_sha),
            "manufacturer_must_supply": [
                "Electrical schematics, hardwired ISO 13850 E-stop wiring diagrams, and safety PLC I/O map",
                "Pneumatic/hydraulic schematics and mechanical guarding drawings",
            ],
        },
        {
            "annex_iv_ref": "Annex IV Part A (d)",
            "title": "Descriptions and explanations needed to understand operation of the machinery",
            "owner": "graft_evidence_plus_integrator",
            "status": "evidence_bundled" if (robot_md_path and envelope_path) else "manufacturer_must_supply",
            "graft_evidence": _ev(robot_md_path, robot_md_sha) + _ev(envelope_path, envelope_sha) + skill_files,
            "manufacturer_must_supply": [
                "End-to-end cell operating description covering hardware safety interlocks and recovery procedures",
            ],
        },
        {
            "annex_iv_ref": "Annex IV Part A (e)",
            "title": "List of harmonised standards and technical specifications applied",
            "owner": "manufacturer_or_integrator",
            "status": "draft_provided" if profile == EU_PROFILE_NAME else "manufacturer_must_supply",
            "graft_evidence": (
                [{"path": "annex_v/EU_DoC_PartA_DRAFT.json", "note": "Draft standards list for manufacturer confirmation"}]
                if profile == EU_PROFILE_NAME
                else []
            ),
            "manufacturer_must_supply": [
                "Confirmed list of applied harmonised standards (OJEU references) and any partially applied clauses",
            ],
        },
        {
            "annex_iv_ref": "Annex IV Part A (f)",
            "title": "Test reports, calculation results, and verification evidence",
            "owner": "graft_evidence_plus_integrator",
            "status": "evidence_bundled" if receipt_path else "manufacturer_must_supply",
            "graft_evidence": _ev(receipt_path, receipt_sha) + _ev(hw_prof_path, hw_prof_sha) + _ev(audit_path, audit_sha),
            "manufacturer_must_supply": [
                "Hardware E-stop stopping-time measurement and safety-function validation test reports (ISO 13849-2)",
                "EMC, electrical safety (IEC 60204-1), and noise/vibration test reports as applicable",
            ],
        },
        {
            "annex_iv_ref": "Annex IV Part A (g)",
            "title": "Instructions for use (Art. 10(7) digital/paper requirements and operator languages)",
            "owner": "manufacturer_or_integrator",
            "status": "manufacturer_must_supply",
            "graft_evidence": [],
            "manufacturer_must_supply": [
                "Complete operator and maintenance manual in the official language(s) of the destination EU Member State(s)",
                "10-year downloadable/printable digital instructions permalink and 1-month free paper copy fulfillment process",
            ],
        },
        {
            "annex_iv_ref": "Annex IV Part A (h)",
            "title": "EU Declaration of Conformity (Annex V Part A) or Declaration of Incorporation (Part B)",
            "owner": "manufacturer_or_integrator",
            "status": "draft_provided" if profile == EU_PROFILE_NAME else "manufacturer_must_supply",
            "graft_evidence": (
                [
                    {"path": "annex_v/EU_DoC_PartA_DRAFT.md", "note": DRAFT_BANNER},
                    {"path": "annex_v/EU_DoI_PartB_DRAFT.md", "note": DRAFT_BANNER},
                ]
                if profile == EU_PROFILE_NAME
                else []
            ),
            "manufacturer_must_supply": [
                "Completed and signed EU Declaration of Conformity (or Incorporation) issued by the legal manufacturer",
            ],
        },
        {
            "annex_iv_ref": "Annex IV Part A (m) / (n)",
            "title": "Source code / programming logic and software configuration evidence for bounded behavior",
            "owner": "graft_evidence_plus_integrator",
            "status": "evidence_bundled" if (envelope_path and (skill_files or policy_files)) else "manufacturer_must_supply",
            "graft_evidence": _ev(envelope_path, envelope_sha) + skill_files + policy_files + _ev(foreseen_path, foreseen_sha),
            "manufacturer_must_supply": [
                "Safety PLC validated application program and checksum (separate from Graft 0-PL/SIL software)",
                "AI/planner model card and training/validation dataset documentation where applicable",
            ],
        },
        {
            "annex_iv_ref": "Art. 3(16) / Change Check Evidence",
            "title": "Signed change history and declared foreseen changes (factual evidence only)",
            "owner": "graft_evidence_plus_integrator",
            "status": "evidence_bundled" if change_record_files else "manufacturer_must_supply",
            "graft_evidence": _ev(foreseen_path, foreseen_sha) + change_record_files,
            "manufacturer_must_supply": [
                "Signed risk-assessment review deciding whether any change outside declared foreseen rules is a substantial modification",
                "Legal determination with safety consultant on Annex III 1.2.1(f) retention scope (robot-gate change records sit outside the safety-related control system and are not the 1.2.1(f) tracing log)",
            ],
        },
    ]

    return {
        "schema_version": "0.1-draft",
        "regulation": "Regulation (EU) 2023/1230",
        "effective_date": "2027-01-20",
        "profile": profile or "standard",
        "generated_at_utc": manifest_body.get("generated_at_utc"),
        "workspace": {
            "name": ws.get("name"),
            "embodiment": ws.get("embodiment"),
            "organization": ws.get("organization"),
            "fingerprint": ws.get("fingerprint"),
        },
        "vendor_boundary": {
            "vendor": "Craig Merry, sole proprietor, Carmichael, California (Graft Robotics)",
            "software_pl_sil_credit": 0,
            "statement": GRAFT_VENDOR_STATEMENT,
        },
        "hardware_safety_boundary": {
            "present": hardware_boundary is not None,
            "status": hardware_boundary.get("status") if isinstance(hardware_boundary, dict) else "absent",
            "path": boundary_path,
            "sha256": boundary_sha,
        },
        "change_history": {
            "present": bool(change_history.get("present")),
            "chain_valid": bool(change_history.get("chain_valid")),
            "chain_error": change_history.get("chain_error"),
            "record_count": int(change_history.get("record_count", 0)),
            "open_review_count": int(change_history.get("open_review_count", 0)),
            "open_review_seqs": list(change_history.get("open_review_seqs") or []),
            "verdict_counts": dict(change_history.get("verdict_counts") or {}),
            "foreseen_changes_sha256": change_history.get("foreseen_changes_sha256"),
            "foreseen_status": (change_history.get("foreseen") or {}).get("status"),
            "foreseen_declared_by": (change_history.get("foreseen") or {}).get("declared_by"),
            "foreseen_declared_on": (change_history.get("foreseen") or {}).get("declared_on"),
            "foreseen_risk_assessment_ref": (change_history.get("foreseen") or {}).get("risk_assessment_ref"),
            "statement": change_history.get("statement"),
            "note": (
                "Each change record states factual alignment against declared foreseen changes and "
                "pre-flight gate results. Humans and safety consultants decide whether any change "
                "is a substantial modification under Article 3(16)."
            ),
            "records": list(change_history.get("records") or []),
        },
        "eu_controls_snapshot": {
            "annex_iii_software_traceability": (eu_ctrl.get("annex_iii_software_traceability") or {}).get("status"),
            "ai_self_evolving_behavior_bounding": (eu_ctrl.get("ai_self_evolving_behavior_bounding") or {}).get("status"),
            "substantial_modification_change_control": (eu_ctrl.get("substantial_modification_change_control") or {}).get("status"),
        },
        "annex_iv_items": items,
    }


def render_annex_iv_checklist_md(annex_iv_index: dict[str, Any]) -> str:
    """Render annex_iv/ANNEX_IV_CHECKLIST.md with clear Graft vs Manufacturer responsibility split."""
    ws = annex_iv_index.get("workspace") or {}
    ch = annex_iv_index.get("change_history") or {}
    lines = [
        "# EU Machinery Regulation (EU) 2023/1230: Annex IV Technical File Checklist",
        "",
        f"**Status:** {DRAFT_BANNER}",
        f"**Workspace:** `{ws.get('name', 'unknown')}` | **Embodiment:** `{ws.get('embodiment', 'unknown')}` | **Organization:** {ws.get('organization', 'Unspecified')}",
        f"**Generated UTC:** `{annex_iv_index.get('generated_at_utc', '')}`",
        "",
        "## Scope and Hardware Safety Boundary (0 PL/SIL Software Credit)",
        "",
        GRAFT_VENDOR_STATEMENT,
        "",
        "## Annex IV Part A Mapping",
        "",
        "| Annex IV Item | Title | Status | Owner | Bundled Evidence | Manufacturer / Integrator Action |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for item in annex_iv_index.get("annex_iv_items") or []:
        ev_list = item.get("graft_evidence") or []
        ev_str = ", ".join(
            f"`{e['path']}` ({str(e.get('sha256', ''))[:12]})" if e.get("sha256") else f"`{e['path']}`"
            for e in ev_list
        ) or "None (manufacturer supplies)"
        mfg_str = "; ".join(item.get("manufacturer_must_supply") or [])
        lines.append(
            f"| {item['annex_iv_ref']} | {item['title']} | `{item['status']}` | `{item['owner']}` | {ev_str} | {mfg_str} |"
        )

    lines.extend(
        [
            "",
            "## Factual Change History Summary",
            "",
            f"- Chain integrity: `{'VALID' if ch.get('chain_valid') else 'INVALID'}` ({ch.get('record_count', 0)} record(s))",
            f"- Open reviews: `{ch.get('open_review_count', 0)}`",
            f"- Foreseen changes SHA-256: `{ch.get('foreseen_changes_sha256') or 'none'}`",
            f"- Declared by: `{ch.get('foreseen_declared_by') or 'not declared'}` (ref: `{ch.get('foreseen_risk_assessment_ref') or 'none'}`)",
            "",
            "Note: Change records state factual alignment with the signed `foreseen_changes.yaml` file and pre-flight check outcomes. Humans and safety consultants decide whether a change is a substantial modification under Article 3(16) and determine Annex III 1.2.1(f) retention obligations. These change records are not the Annex III 1.2.1(f) tracing log, which belongs to the safety-related control system.",
            "",
        ]
    )
    recs = ch.get("records") or []
    if recs:
        lines.extend(
            [
                "| Seq | UTC Timestamp | Verdict | Confirmed / Approver | Foreseen SHA-256 | Prev Record SHA-256 | Factual Predicate |",
                "| --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for r in recs:
            actor = r.get("confirmed_by") or r.get("rejected_by") or r.get("approver_id") or "-"
            fsha = str(r.get("foreseen_changes_sha256") or "-")[:16]
            psha = str(r.get("prev_record_sha256") or "-")[:16]
            lines.append(
                f"| #{r['seq']} | `{r.get('at', '')}` | `{r.get('verdict', '')}` | `{actor}` | `{fsha}` | `{psha}` | {r.get('factual_predicate', '')} |"
            )
    else:
        lines.append("No change records recorded in `.robot-gate/changes/` yet. Run `robot-gate change` to initialize the baseline.")
    lines.append("")
    return "\n".join(lines)


def build_annex_v_doc_draft(
    manifest_body: dict[str, Any],
    bundle_files: dict[str, dict[str, Any]],
    hardware_boundary: dict[str, Any] | None,
    *,
    rrn: str | None = None,
) -> tuple[dict[str, Any], str]:
    """Build EU 2023/1230 Annex V Part A EU Declaration of Conformity draft (JSON + Markdown)."""
    ws = manifest_body.get("workspace") or {}
    _, robot_md_sha = _find_bundle_entry(bundle_files, "ROBOT.md")
    _, envelope_sha = _find_bundle_entry(bundle_files, "envelope.json")
    _, boundary_sha = _find_bundle_entry(bundle_files, HARDWARE_BOUNDARY_FILENAME)
    hb = hardware_boundary or {}
    plc = hb.get("safety_plc") if isinstance(hb.get("safety_plc"), dict) else {}
    fs_sec = hb.get("functional_safety") if isinstance(hb.get("functional_safety"), dict) else {}
    estop = hb.get("estop_circuit") if isinstance(hb.get("estop_circuit"), dict) else {}

    doc: dict[str, Any] = {
        "schema_version": "0.1-draft",
        "document_status": DRAFT_BANNER,
        "annex_ref": "Regulation (EU) 2023/1230 Annex V Part A",
        "title": "EU Declaration of Conformity of Machinery and Related Products (DRAFT)",
        "generated_at_utc": manifest_body.get("generated_at_utc"),
        "manufacturer": {
            "legal_name": ws.get("organization") or "[MANUFACTURER TO COMPLETE]",
            "address": "[MANUFACTURER TO COMPLETE: Full EU or third-country registered address]",
            "authorised_representative_eu": "[IF APPLICABLE: Name and EU address]",
        },
        "technical_file_compiler_eu": {
            "name": "[MANUFACTURER TO COMPLETE: Natural or legal person established in the EU]",
            "address": "[MANUFACTURER TO COMPLETE]",
        },
        "machinery_identification": {
            "generic_denomination": "Industrial robot cell / machinery system",
            "embodiment": ws.get("embodiment"),
            "workspace_name": ws.get("name"),
            "rrn": rrn,
            "serial_or_batch_number": "[MANUFACTURER TO COMPLETE]",
            "robot_md_sha256": robot_md_sha,
            "envelope_sha256": envelope_sha,
        },
        "conformity_statement_template": (
            "[MANUFACTURER TO COMPLETE AND SIGN] The manufacturer declares under sole responsibility "
            "that the machinery described above fulfils all relevant provisions of Regulation (EU) 2023/1230."
        ),
        "applied_standards_to_confirm": [
            {"standard": "EN ISO 12100:2010", "scope": "General principles for design, risk assessment and risk reduction", "status": "[MANUFACTURER TO CONFIRM]"},
            {"standard": "ISO 10218-1:2025 / ISO 10218-2:2025", "scope": "Robotics safety requirements for industrial robots and robot systems", "status": "[MANUFACTURER TO CONFIRM]"},
            {"standard": "EN ISO 13849-1:2023", "scope": "Safety-related parts of control systems", "status": "[MANUFACTURER TO CONFIRM]"},
            {"standard": "EN ISO 13850:2015", "scope": "Emergency stop function", "status": "[MANUFACTURER TO CONFIRM]"},
            {"standard": "EN 60204-1:2018", "scope": "Electrical equipment of machines", "status": "[MANUFACTURER TO CONFIRM]"},
        ],
        "notified_body": {
            "required": "[MANUFACTURER TO DETERMINE under Annex I Part A / Part B]",
            "name_and_number": "[IF APPLICABLE: Notified Body name and 4-digit ID]",
            "eu_type_examination_certificate": "[IF APPLICABLE: Certificate number]",
        },
        "hardware_safety_boundary_reference": {
            "boundary_file": HARDWARE_BOUNDARY_FILENAME,
            "boundary_sha256": boundary_sha,
            "safety_plc_model": plc.get("model", "[MANUFACTURER TO COMPLETE]"),
            "estop_circuit_id": estop.get("circuit_id", "[MANUFACTURER TO COMPLETE]"),
            "target_pl": fs_sec.get("target_pl", "[MANUFACTURER TO COMPLETE]"),
            "sistema_sha256": fs_sec.get("sistema_sha256"),
        },
        "software_boundary_disclaimer": GRAFT_VENDOR_STATEMENT,
        "signatory": {
            "place_and_date": "[MANUFACTURER TO COMPLETE]",
            "name_and_function": "[MANUFACTURER TO COMPLETE]",
            "signature": "[UNSIGNED DRAFT]",
        },
    }

    md_lines = [
        f"# {DRAFT_BANNER}",
        "",
        "## EU Declaration of Conformity (Regulation (EU) 2023/1230, Annex V, Part A)",
        "",
        "> **IMPORTANT:** This is a draft template pre-populated with factual hashes from the workspace.",
        "> " + GRAFT_VENDOR_STATEMENT,
        "> Graft Robotics does not sign, issue, or certify an EU Declaration of Conformity.",
        "",
        "1. **Machinery / Product Identification**",
        f"   - Workspace / Cell: `{ws.get('name', 'unknown')}`",
        f"   - Embodiment: `{ws.get('embodiment', 'unknown')}`",
        f"   - RRN: `{rrn or '[OPTIONAL / NOT SET]'}`",
        "   - Serial / Batch Number: `[MANUFACTURER TO COMPLETE]`",
        f"   - `ROBOT.md` SHA-256: `{robot_md_sha or 'not present'}`",
        f"   - `envelope.json` SHA-256: `{envelope_sha or 'not present'}`",
        "2. **Manufacturer**",
        f"   - Legal Name: `{doc['manufacturer']['legal_name']}`",
        f"   - Registered Address: `{doc['manufacturer']['address']}`",
        "3. **Person Authorised to Compile the Technical Documentation (established in the EU)**",
        f"   - Name & Address: `{doc['technical_file_compiler_eu']['name']}` / `{doc['technical_file_compiler_eu']['address']}`",
        "4. **Hardware Safety Boundary Reference (Separate from 0-PL/SIL Graft Software)**",
        f"   - Safety PLC: `{doc['hardware_safety_boundary_reference']['safety_plc_model']}`",
        f"   - Hardwired ISO 13850 E-Stop Circuit ID: `{doc['hardware_safety_boundary_reference']['estop_circuit_id']}`",
        f"   - ISO 13849-1 Target PL: `{doc['hardware_safety_boundary_reference']['target_pl']}`",
        f"   - SISTEMA Report SHA-256: `{doc['hardware_safety_boundary_reference']['sistema_sha256'] or '[MANUFACTURER TO COMPLETE]'}`",
        "5. **References to Applied Harmonised Standards (Confirm OJEU Citations)**",
    ]
    for st in doc["applied_standards_to_confirm"]:
        md_lines.append(f"   - `{st['standard']}`: {st['scope']} ({st['status']})")
    md_lines.extend(
        [
            "6. **Notified Body (if applicable under Annex I)**",
            f"   - Determination: `{doc['notified_body']['required']}`",
            f"   - Name & 4-digit ID: `{doc['notified_body']['name_and_number']}`",
            f"   - Certificate: `{doc['notified_body']['eu_type_examination_certificate']}`",
            "7. **Declaration and Signature**",
            f"   - {doc['conformity_statement_template']}",
            "   - Signed for and on behalf of: `[MANUFACTURER TO COMPLETE]`",
            "   - Place and date of issue: `[MANUFACTURER TO COMPLETE]`",
            "   - Name, function, signature: `[UNSIGNED DRAFT]`",
            "",
        ]
    )
    return doc, "\n".join(md_lines)


def build_annex_v_doi_draft(
    manifest_body: dict[str, Any],
    bundle_files: dict[str, dict[str, Any]],
    hardware_boundary: dict[str, Any] | None,
    *,
    rrn: str | None = None,
) -> tuple[dict[str, Any], str]:
    """Build EU 2023/1230 Annex V Part B EU Declaration of Incorporation draft (JSON + Markdown)."""
    ws = manifest_body.get("workspace") or {}
    _, robot_md_sha = _find_bundle_entry(bundle_files, "ROBOT.md")
    _, envelope_sha = _find_bundle_entry(bundle_files, "envelope.json")

    doc: dict[str, Any] = {
        "schema_version": "0.1-draft",
        "document_status": DRAFT_BANNER,
        "annex_ref": "Regulation (EU) 2023/1230 Annex V Part B",
        "title": "EU Declaration of Incorporation of Partly Completed Machinery (DRAFT)",
        "generated_at_utc": manifest_body.get("generated_at_utc"),
        "manufacturer": {
            "legal_name": ws.get("organization") or "[MANUFACTURER TO COMPLETE]",
            "address": "[MANUFACTURER TO COMPLETE]",
        },
        "relevant_technical_doc_compiler_eu": {
            "name": "[MANUFACTURER TO COMPLETE: Established in the EU]",
            "address": "[MANUFACTURER TO COMPLETE]",
        },
        "partly_completed_machinery": {
            "description": "Robot subsystem / arm cell prior to final line integration",
            "embodiment": ws.get("embodiment"),
            "workspace_name": ws.get("name"),
            "rrn": rrn,
            "serial_or_batch_number": "[MANUFACTURER TO COMPLETE]",
            "robot_md_sha256": robot_md_sha,
            "envelope_sha256": envelope_sha,
        },
        "ehsr_applied_and_fulfilled": [
            "[MANUFACTURER TO LIST specific Annex III Essential Health and Safety Requirements applied and fulfilled]"
        ],
        "art_21_prohibition_statement": (
            "The partly completed machinery must not be put into service until the final machinery "
            "into which it is to be incorporated has been declared in conformity with the provisions "
            "of Regulation (EU) 2023/1230."
        ),
        "transmission_undertaking": (
            "[MANUFACTURER TO CONFIRM] Undertaking to transmit, in response to a reasoned request by "
            "national authorities, relevant information on the partly completed machinery without "
            "prejudice to intellectual property rights."
        ),
        "software_boundary_disclaimer": GRAFT_VENDOR_STATEMENT,
        "hardware_safety_boundary_present": hardware_boundary is not None,
        "signatory": {
            "place_and_date": "[MANUFACTURER TO COMPLETE]",
            "name_and_function": "[MANUFACTURER TO COMPLETE]",
            "signature": "[UNSIGNED DRAFT]",
        },
    }

    md_lines = [
        f"# {DRAFT_BANNER}",
        "",
        "## EU Declaration of Incorporation of Partly Completed Machinery (Regulation (EU) 2023/1230, Annex V, Part B)",
        "",
        "> **IMPORTANT:** This is a draft template pre-populated with factual workspace hashes.",
        "> " + GRAFT_VENDOR_STATEMENT,
        "> Graft Robotics does not sign or issue an EU Declaration of Incorporation.",
        "",
        "1. **Partly Completed Machinery Identification**",
        f"   - Workspace / Cell: `{ws.get('name', 'unknown')}`",
        f"   - Embodiment: `{ws.get('embodiment', 'unknown')}`",
        f"   - RRN: `{rrn or '[OPTIONAL / NOT SET]'}`",
        "   - Serial / Batch Number: `[MANUFACTURER TO COMPLETE]`",
        f"   - `ROBOT.md` SHA-256: `{robot_md_sha or 'not present'}`",
        f"   - `envelope.json` SHA-256: `{envelope_sha or 'not present'}`",
        "2. **Manufacturer & EU Documentation Compiler**",
        f"   - Manufacturer: `{doc['manufacturer']['legal_name']}` ({doc['manufacturer']['address']})",
        f"   - EU Compiler (Annex IV Part B): `{doc['relevant_technical_doc_compiler_eu']['name']}`",
        "3. **Essential Health and Safety Requirements (Annex III) Applied and Fulfilled**",
        "   - `[MANUFACTURER TO LIST each applied Annex III EHSR and confirm Annex IV Part B documentation]`",
        "4. **Mandatory Putting-Into-Service Restriction (Article 21 / Annex V Part B)**",
        f"   - {doc['art_21_prohibition_statement']}",
        "5. **Undertaking to National Market Surveillance Authorities**",
        f"   - {doc['transmission_undertaking']}",
        "6. **Signatory Block**",
        "   - Place and date: `[MANUFACTURER TO COMPLETE]`",
        "   - Name, function, signature: `[UNSIGNED DRAFT]`",
        "",
    ]
    return doc, "\n".join(md_lines)


def build_iso12100_risk_register(
    manifest_body: dict[str, Any],
    bundle_files: dict[str, dict[str, Any]],
    hardware_boundary: dict[str, Any] | None,
    change_history: dict[str, Any],
) -> tuple[dict[str, Any], str]:
    """Build Safexpert-importable ISO 12100 risk register (JSON + CSV) separating hardware PL/SIL from 0-PL/SIL software."""
    ws = manifest_body.get("workspace") or {}
    eu_ctrl = ((manifest_body.get("clauses") or {}).get("eu_2023_1230_machinery_regulation") or {}).get("controls") or {}
    bounds = (eu_ctrl.get("ai_self_evolving_behavior_bounding") or {}).get("bounds_summary") or {}

    hb = hardware_boundary or {}
    plc = hb.get("safety_plc") if isinstance(hb.get("safety_plc"), dict) else {}
    fs_sec = hb.get("functional_safety") if isinstance(hb.get("functional_safety"), dict) else {}
    estop = hb.get("estop_circuit") if isinstance(hb.get("estop_circuit"), dict) else {}

    hw_pl = str(fs_sec.get("target_pl") or "PLd (manufacturer to confirm)")
    hw_cat = str(fs_sec.get("category") or "Cat 3 (manufacturer to confirm)")
    plc_label = f"{plc.get('manufacturer', 'Safety PLC')} {plc.get('model', '')}".strip()
    estop_id = str(estop.get("circuit_id") or "ISO 13850 E-Stop (manufacturer to confirm)")

    env_path, env_sha = _find_bundle_entry(bundle_files, "envelope.json")
    rec_path, rec_sha = _find_bundle_entry(bundle_files, "gate_receipt.json")
    aud_path, aud_sha = _find_bundle_entry(bundle_files, "audit_log.jsonl")
    bnd_path, bnd_sha = _find_bundle_entry(bundle_files, HARDWARE_BOUNDARY_FILENAME)
    fs_path, fs_sha = _find_bundle_entry(bundle_files, "foreseen_changes.yaml")

    max_vel = bounds.get("max_tcp_velocity_mps", "declared in ROBOT.md")
    max_force = bounds.get("max_contact_force_n", "declared in ROBOT.md")

    rows: list[dict[str, Any]] = [
        {
            "hazard_id": "HZ-001",
            "lifecycle_phase": "Operation / Teaching",
            "hazard_origin_iso12100": "Mechanical: Crushing, shearing, impact with moving robot arm",
            "hazardous_situation": "Operator enters robot reach or arm approaches keep-out zone during motion",
            "hazardous_event": "Robot TCP exits workspace keep-in or enters exclusion zone",
            "harm": "Crushing or impact injury to operator hands/head",
            "severity_s": "S2",
            "frequency_f": "F2",
            "avoidance_p": "P2",
            "initial_risk_level": "HIGH",
            "risk_reduction_layer": "Hardware certified safeguarding + software pre-flight envelope check",
            "hardware_safety_function_pl_sil": f"Certified perimeter guarding / light curtains + {plc_label} ({hw_pl} / {hw_cat}); hardwired {estop_id}",
            "software_preflight_control": "Graft deterministic Envelope 0.2 keep-in/keep-out check before motion (non-safety pre-flight layer)",
            "software_pl_sil_credit": "0 (NO PL/SIL CREDIT)",
            "residual_risk_status": "MANUFACTURER_TO_ASSESS",
            "verification_evidence_path": env_path or "evidence/envelope.json",
            "verification_evidence_sha256": env_sha or "",
            "owner_action_required": "Complete ISO 10218-2 safeguarding distance and ISO 13849-1 SISTEMA calculation",
        },
        {
            "hazard_id": "HZ-002",
            "lifecycle_phase": "Operation",
            "hazard_origin_iso12100": "Mechanical: Excessive kinetic energy or contact force",
            "hazardous_situation": "Planner or task requests speed or contact force above cell limits",
            "hazardous_event": "Arm moves faster than declared velocity cap or applies excessive force",
            "harm": "Blunt trauma or pinch injury",
            "severity_s": "S2",
            "frequency_f": "F1",
            "avoidance_p": "P2",
            "initial_risk_level": "HIGH",
            "risk_reduction_layer": "Hardware certified SLS/force limiter + software pre-flight cap check",
            "hardware_safety_function_pl_sil": f"Safety-rated drive SLS / torque cutoff on {plc_label} ({hw_pl} / {hw_cat})",
            "software_preflight_control": f"Graft pre-flight check enforces max_tcp_velocity_mps={max_vel} and max_contact_force_n={max_force} (advisory/pre-flight only)",
            "software_pl_sil_credit": "0 (NO PL/SIL CREDIT)",
            "residual_risk_status": "MANUFACTURER_TO_ASSESS",
            "verification_evidence_path": rec_path or "evidence/.robot-gate/gate_receipt.json",
            "verification_evidence_sha256": rec_sha or "",
            "owner_action_required": "Verify hardware-certified speed/force limiting and ISO/TS 15066 / ISO 10218-2 biomechanical limits",
        },
        {
            "hazard_id": "HZ-003",
            "lifecycle_phase": "Emergency / Fault Recovery",
            "hazard_origin_iso12100": "Control system failure: Loss of host OS or software freeze",
            "hazardous_situation": "Host computer or AI planner hangs while actuators remain energized",
            "hazardous_event": "Failure to stop motion on emergency demand",
            "harm": "Severe crushing or impact injury",
            "severity_s": "S2",
            "frequency_f": "F2",
            "avoidance_p": "P2",
            "initial_risk_level": "HIGH",
            "risk_reduction_layer": "Hardware certified ISO 13850 E-stop ONLY (software excluded from safety path)",
            "hardware_safety_function_pl_sil": f"Hardwired ISO 13850 Category {estop.get('stop_category', '0')} E-stop circuit {estop_id} removing actuator power independently of host OS ({hw_pl} / {hw_cat})",
            "software_preflight_control": "None in safety path; Graft software explicitly excluded from emergency stop function",
            "software_pl_sil_credit": "0 (NO PL/SIL CREDIT)",
            "residual_risk_status": "MANUFACTURER_TO_ASSESS",
            "verification_evidence_path": bnd_path or HARDWARE_BOUNDARY_FILENAME,
            "verification_evidence_sha256": bnd_sha or "",
            "owner_action_required": "Perform physical ISO 13850 E-stop validation test and record stopping time in technical file",
        },
        {
            "hazard_id": "HZ-004",
            "lifecycle_phase": "Operation / AI Re-prompting",
            "hazard_origin_iso12100": "Control / AI behavior: Out-of-envelope command from LLM, VLA, or updated prompt",
            "hazardous_situation": "AI planner emits malformed coordinates, unallowlisted tool call, or target outside cell workspace",
            "hazardous_event": "Unintended robot trajectory or tool actuation",
            "harm": "Collision with fixture, workpiece ejection, or operator injury",
            "severity_s": "S2",
            "frequency_f": "F2",
            "avoidance_p": "P1",
            "initial_risk_level": "MEDIUM",
            "risk_reduction_layer": "Hardware safety envelope + deterministic non-AI software pre-flight filter",
            "hardware_safety_function_pl_sil": f"Hardwired joint/workspace stops and {plc_label} safe position monitoring ({hw_pl} / {hw_cat})",
            "software_preflight_control": "Graft deterministic Rust/Python pre-flight gate + hostile-stream regression fuzzing + L0-L3 trust ladder (AI kept outside safety path)",
            "software_pl_sil_credit": "0 (NO PL/SIL CREDIT)",
            "residual_risk_status": "MANUFACTURER_TO_ASSESS",
            "verification_evidence_path": rec_path or "evidence/.robot-gate/gate_receipt.json",
            "verification_evidence_sha256": rec_sha or "",
            "owner_action_required": "Confirm AI planner cannot bypass hardware safety PLC and verify EU 2023/1230 Annex I Part A scope",
        },
        {
            "hazard_id": "HZ-005",
            "lifecycle_phase": "Maintenance / Reconfiguration / Cybersecurity",
            "hazard_origin_iso12100": "Cybersecurity / Unauthorized modification (ISO 10218-1 Cl. 5.1.16, 10218-2 Cl. 5.2.16, EU 2023/1230 Art. 3(16))",
            "hazardous_situation": "Unrecorded edit to limits, tool payload, skills, or network tampering alters cell behavior",
            "hazardous_event": "Cell operates with unverified configuration or unassessed modification",
            "harm": "Unexpected robot behavior leading to collision or dropped payload",
            "severity_s": "S2",
            "frequency_f": "F1",
            "avoidance_p": "P2",
            "initial_risk_level": "MEDIUM",
            "risk_reduction_layer": "Hardware access control (keyed safety PLC) + signed manifest & change-chain verification (ML-DSA-65 + Ed25519)",
            "hardware_safety_function_pl_sil": "Physical/keyed lock and password-protected checksum on certified safety PLC",
            "software_preflight_control": (
                f"signed ROBOT.md (ML-DSA-65 + Ed25519), hard receipt latch, hash-chained audit_log.jsonl, and "
                f"signed Change Check records ({change_history.get('record_count', 0)} record(s), "
                f"chain_valid={change_history.get('chain_valid')})"
            ),
            "software_pl_sil_credit": "0 (NO PL/SIL CREDIT)",
            "residual_risk_status": "MANUFACTURER_TO_ASSESS",
            "verification_evidence_path": fs_path or aud_path or "evidence/.robot-gate/audit_log.jsonl",
            "verification_evidence_sha256": fs_sha or aud_sha or "",
            "owner_action_required": "Review any change record marked 'review' and maintain IEC 62443 / ISO 10218 OT network segmentation",
        },
    ]

    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(SAFEXPERT_CSV_COLUMNS), lineterminator="\n")
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    csv_text = buf.getvalue()

    json_doc: dict[str, Any] = {
        "schema_version": "0.1-draft",
        "document_status": DRAFT_BANNER,
        "standard": "ISO 12100:2010 / ISO 10218-2:2025 / Regulation (EU) 2023/1230",
        "safexpert_compatible_columns": list(SAFEXPERT_CSV_COLUMNS),
        "generated_at_utc": manifest_body.get("generated_at_utc"),
        "workspace": {
            "name": ws.get("name"),
            "embodiment": ws.get("embodiment"),
            "organization": ws.get("organization"),
        },
        "software_pl_sil_credit": 0,
        "boundary_statement": GRAFT_VENDOR_STATEMENT,
        "hazards": rows,
    }
    return json_doc, csv_text


# ---------------------------------------------------------------- GDPR / Betriebsrat privacy scrubber

SUPPORTED_PACK_LANGUAGES: tuple[str, ...] = ("en", "de", "fr")

RAW_MEDIA_EXTENSIONS: frozenset[str] = frozenset(
    {".jpg", ".jpeg", ".png", ".bmp", ".webp", ".gif", ".mp4", ".avi", ".mkv", ".mov"}
)

UNMASKED_PII_KEYS: frozenset[str] = frozenset(
    {
        "email",
        "phone",
        "phone_number",
        "ssn",
        "social_security",
        "personal_id",
        "employee_name",
        "full_name",
        "home_address",
        "date_of_birth",
        "passport_number",
    }
)


def _walk_pii_keys(obj: Any, rel_path: str, prefix: str, findings: list[dict[str, str]]) -> None:
    if isinstance(obj, dict):
        if obj.get("redacted") is True:
            return
        for k, v in obj.items():
            key_low = str(k).strip().lower()
            loc = f"{prefix}.{k}" if prefix else str(k)
            if key_low in UNMASKED_PII_KEYS and v is not None:
                if isinstance(v, dict) and v.get("redacted") is True:
                    continue
                s = str(v).strip()
                if s and not s.startswith("role:") and not s.startswith("sha256:") and not s.startswith("["):
                    findings.append({"path": rel_path, "field": loc, "key": key_low})
            else:
                _walk_pii_keys(v, rel_path, loc, findings)
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            _walk_pii_keys(item, rel_path, f"{prefix}[{i}]", findings)


def scan_workspace_privacy(
    workspace_root: Path,
    evidence_items: list[tuple[Path, str, str]],
    change_history: dict[str, Any],
) -> dict[str, Any]:
    """Scan workspace & evidence for raw camera/video media and unmasked PII (GDPR / BetrVG)."""
    import yaml as _yaml

    root = workspace_root.resolve()
    media_files: list[str] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        if any(part in {".git", "__pycache__", ".venv", "compliance_pack"} for part in p.parts):
            continue
        if p.suffix.lower() in RAW_MEDIA_EXTENSIONS:
            media_files.append(p.resolve().relative_to(root).as_posix())

    pii_findings: list[dict[str, str]] = []
    for abs_p, rel, _cat in evidence_items:
        suf = abs_p.suffix.lower()
        if suf not in {".json", ".yaml", ".yml"}:
            continue
        try:
            raw_text = abs_p.read_text(encoding="utf-8")
            parsed = json.loads(raw_text) if suf == ".json" else _yaml.safe_load(raw_text)
        except Exception:
            continue
        _walk_pii_keys(parsed, rel, "", pii_findings)

    pseudonymized: list[str] = []
    non_pseudonymized: list[str] = []
    seen_actors: set[str] = set()
    for rec in change_history.get("records") or []:
        actor = rec.get("approver_id") or rec.get("confirmed_by") or rec.get("rejected_by")
        if not isinstance(actor, str) or not actor.strip():
            continue
        a = actor.strip()
        if a in seen_actors:
            continue
        seen_actors.add(a)
        if a.startswith("role:"):
            pseudonymized.append(a)
        else:
            non_pseudonymized.append(a)

    status = "CLEAN" if (not media_files and not pii_findings) else "ATTENTION"
    return {
        "status": status,
        "gdpr_reference": "Regulation (EU) 2016/679 Art. 5 & Art. 25; German BetrVG § 87 Abs. 1 Nr. 6",
        "raw_media_excluded_from_pack": True,
        "media_files_detected_count": len(media_files),
        "media_files_detected": media_files[:25],
        "pii_key_findings_count": len(pii_findings),
        "pii_key_findings": pii_findings[:25],
        "pseudonymized_role_tokens": sorted(pseudonymized),
        "non_pseudonymized_approvers": sorted(non_pseudonymized),
        "betrvg_role_tokens_used": len(pseudonymized) > 0,
    }


# ---------------------------------------------------------------- EN / DE / FR executive summaries


def render_executive_summary_md(
    lang: str,
    manifest_body: dict[str, Any],
    change_history: dict[str, Any],
    hardware_boundary: dict[str, Any] | None,
) -> str:
    """Render a localized EN / DE / FR executive summary with 0 em-dashes and explicit 0 PL/SIL boundary."""
    code = str(lang).strip().lower()
    if code not in SUPPORTED_PACK_LANGUAGES:
        raise ValueError(f"Unsupported language '{lang}'. Supported: {list(SUPPORTED_PACK_LANGUAGES)}")

    ws = manifest_body.get("workspace") or {}
    ws_name = str(ws.get("name") or "unknown")
    emb = str(ws.get("embodiment") or "unknown")
    org = str(ws.get("organization") or "Unspecified")
    gen_utc = str(manifest_body.get("generated_at_utc") or "")
    rec_count = int(change_history.get("record_count", 0))
    chain_ok = bool(change_history.get("chain_valid", True))
    open_rev = int(change_history.get("open_review_count", 0))
    f_sha = str(change_history.get("foreseen_changes_sha256") or "none")
    hb = hardware_boundary or {}
    plc = hb.get("safety_plc") if isinstance(hb.get("safety_plc"), dict) else {}
    estop = hb.get("estop_circuit") if isinstance(hb.get("estop_circuit"), dict) else {}
    plc_str = f"{plc.get('manufacturer', 'Not declared')} {plc.get('model', '')}".strip()
    estop_str = str(estop.get("circuit_id") or "Not declared")

    if code == "de":
        return "\n".join(
            [
                "# Zusammenfassung: Maschinenverordnung (EU) 2023/1230",
                "",
                f"**Status:** {DRAFT_BANNER}",
                f"**Zelle / Arbeitsbereich:** `{ws_name}` | **Ausfuehrung:** `{emb}` | **Organisation:** {org}",
                f"**Erstellt (UTC):** `{gen_utc}`",
                "",
                "## Hardware-Sicherheitsgrenze (0 PL/SIL-Anrechnung fuer Software)",
                "",
                "Graft Robotics (Craig Merry, Einzelunternehmer, Carmichael, Kalifornien) stellt deterministische "
                "Pre-Flight-Pruefsoftware und signierte Nachweisaufzeichnungen bereit. Diese Software ist kein "
                "Sicherheitsbauteil im Sinne der Maschinenverordnung (EU) 2023/1230, beansprucht 0 PL- und "
                "0 SIL-Anrechnung und ersetzt keinen hartverdrahteten Not-Halt nach ISO 13850. Alle "
                "sicherheitsgerichteten Funktionen beruhen auf der zertifizierten Sicherheits-SPS, dem "
                "hartverdrahteten Not-Halt-Kreis, trennenden Schutzeinrichtungen und der Risikobeurteilung nach ISO 12100.",
                "",
                f"- Sicherheits-SPS (deklariert): `{plc_str}`",
                f"- ISO 13850 Not-Halt-Kreis: `{estop_str}`",
                "- Software-Anrechnung (PL/SIL): `0`",
                "",
                "## Aenderungsprotokoll (Change Check, Art. 3 Nr. 16)",
                "",
                f"- Kettenintegritaet: `{'GUELTIG' if chain_ok else 'UNGUELTIG'}` ({rec_count} Datensatz/Datensaetze)",
                f"- Offene Pruefungen (review): `{open_rev}`",
                f"- SHA-256 der deklarierten vorgesehenen Aenderungen (`foreseen_changes.yaml`): `{f_sha}`",
                "",
                "Hinweis: Jeder Aenderungsdatensatz dokumentiert ausschliesslich Fakten im Vergleich zu den "
                "vorab deklarierten vorgesehenen Aenderungen. Ob eine wesentliche Veraenderung nach Artikel 3 Nr. 16 "
                "vorliegt, entscheiden ausschliesslich Hersteller, Systemintegrator oder Sicherheitsberater.",
                "",
                "## Datenschutz und Betriebsrat (DSGVO / BetrVG § 87 Abs. 1 Nr. 6)",
                "",
                "Rohbilder und Videodateien werden nicht in dieses Nachweispaket aufgenommen. "
                "Freigaben koennen mit pseudonymisierten Rollen-Tokens (z. B. `role:cell_tech_shift_a`) "
                "signiert werden, um die Datensparsamkeit nach Art. 5 DSGVO zu unterstuetzen.",
                "",
            ]
        )

    if code == "fr":
        return "\n".join(
            [
                "# Resume executif: Reglement Machines (UE) 2023/1230",
                "",
                f"**Statut:** {DRAFT_BANNER}",
                f"**Cellule / Espace de travail:** `{ws_name}` | **Modele:** `{emb}` | **Organisation:** {org}",
                f"**Genere (UTC):** `{gen_utc}`",
                "",
                "## Frontiere de securite materielle (credit 0 PL/SIL pour le logiciel)",
                "",
                "Graft Robotics (Craig Merry, entrepreneur individuel, Carmichael, Californie) fournit un logiciel "
                "deterministe de verification prealable au mouvement et des enregistrements signes. Ce logiciel "
                "n'est pas un composant de securite au sens du Reglement Machines (UE) 2023/1230, ne revendique "
                "aucun credit PL ni SIL (0 PL/SIL) et ne remplace pas un arret d'urgence cable conforme a l'ISO 13850. "
                "La reduction du risque repose sur l'automate de securite, le circuit d'arret d'urgence cable, "
                "les protecteurs physiques et l'appreciation du risque ISO 12100 realisee par le fabricant ou l'integrateur.",
                "",
                f"- Automate de securite declare: `{plc_str}`",
                f"- Circuit d'arret d'urgence ISO 13850: `{estop_str}`",
                "- Credit logiciel (PL/SIL): `0`",
                "",
                "## Historique factuel des modifications (Change Check, Art. 3(16))",
                "",
                f"- Integrite de la chaine: `{'VALIDE' if chain_ok else 'INVALIDE'}` ({rec_count} enregistrement(s))",
                f"- Revues ouvertes (review): `{open_rev}`",
                f"- SHA-256 des modifications prevues (`foreseen_changes.yaml`): `{f_sha}`",
                "",
                "Remarque: chaque enregistrement enonce uniquement des faits par rapport aux modifications "
                "prevues declarees. La qualification d'une modification substantielle au sens de l'article 3(16) "
                "releve exclusivement du fabricant, de l'integrateur ou de son conseil securite.",
                "",
                "## Protection des donnees (RGPD Art. 5 et 25)",
                "",
                "Les images et videos brutes sont exclues de ce dossier. Les approbations peuvent utiliser des "
                "jetons de role pseudonymises (ex. `role:cell_tech_shift_a`) afin de limiter la collecte de donnees personnelles.",
                "",
            ]
        )

    return "\n".join(
        [
            "# Executive Summary: EU Machinery Regulation (EU) 2023/1230",
            "",
            f"**Status:** {DRAFT_BANNER}",
            f"**Workspace:** `{ws_name}` | **Embodiment:** `{emb}` | **Organization:** {org}",
            f"**Generated UTC:** `{gen_utc}`",
            "",
            "## Hardware Safety Boundary (0 PL/SIL Credit for Software)",
            "",
            GRAFT_VENDOR_STATEMENT,
            "",
            f"- Declared Safety PLC: `{plc_str}`",
            f"- Hardwired ISO 13850 E-Stop Circuit: `{estop_str}`",
            "- Software PL/SIL Credit: `0`",
            "",
            "## Factual Change History (Change Check, Art. 3(16))",
            "",
            f"- Chain integrity: `{'VALID' if chain_ok else 'INVALID'}` ({rec_count} record(s))",
            f"- Open reviews: `{open_rev}`",
            f"- Foreseen changes SHA-256 (`foreseen_changes.yaml`): `{f_sha}`",
            "",
            "Note: Change records state factual alignment against declared foreseen changes and pre-flight check "
            "results. The manufacturer, system integrator, or safety consultant decides whether any change "
            "constitutes a substantial modification under Article 3(16).",
            "",
            "## Privacy and Works Council Posture (GDPR / BetrVG)",
            "",
            "Raw camera images and video files are excluded from this compliance pack. Change confirmations "
            "support pseudonymized role tokens (for example `role:cell_tech_shift_a`) for GDPR data minimization.",
            "",
        ]
    )

