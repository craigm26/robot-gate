"""EU AI Act (EU) 2024/1689 and Digital Omnibus Regulation (EU) 2026/1744 Governance Card.

Generates offline-verifiable AI governance documentation for robot cells under `--profile eu-2023-1230`:
  - `ai_governance/ai_system_card.json`
  - `ai_governance/AI_OVERSIGHT_SUMMARY_<LANG>.md` (EN, DE, FR)

Primary-source EUR-Lex citations:
  - Regulation (EU) 2024/1689 (OJ L, 2024/1689, 12.7.2024; https://eur-lex.europa.eu/eli/reg/2024/1689/oj)
  - Regulation (EU) 2026/1744 (Digital Omnibus on AI; adopted 8 July 2026; OJ L, 2026/1744, 24.7.2026;
    in force 27 July 2026; https://eur-lex.europa.eu/eli/reg/2026/1744/oj), relocating Regulation (EU)
    2023/1230 to AI Act Annex I Section B with embedded machinery AI obligations applying 2 August 2028.

Guardrails (CHARTER.md):
  - Entity: Craig Merry, sole proprietor, Carmichael, California. Product: Graft Robotics.
  - Software claims 0 PL/SIL credit and is NOT an ISO 13850 hardware E-stop.
  - Plain writing: zero em-dashes.
"""

from __future__ import annotations

import hashlib
import time
from pathlib import Path
from typing import Any

from . import SAFETY_BOUNDARY_STATEMENT
from .changes import _capture_behaviour
from .eu_compliance import DRAFT_BANNER, GRAFT_VENDOR_STATEMENT, SUPPORTED_PACK_LANGUAGES
from .gate import GateConfig
from .spoc import check_spoc_authority

AI_ACT_SCHEMA_VERSION = "0.1-draft"

PRIMARY_LAW_REFERENCES: tuple[dict[str, str], ...] = (
    {
        "act": "Regulation (EU) 2024/1689 (EU Artificial Intelligence Act)",
        "ojeu": "OJ L, 2024/1689, 12.7.2024",
        "eli": "https://eur-lex.europa.eu/eli/reg/2024/1689/oj",
        "note": "Amended by Regulation (EU) 2026/1744.",
    },
    {
        "act": "Regulation (EU) 2026/1744 (Digital Omnibus on AI)",
        "ojeu": "OJ L, 2026/1744, 24.7.2026",
        "eli": "https://eur-lex.europa.eu/eli/reg/2026/1744/oj",
        "note": (
            "Adopted 8 July 2026, entry into force 27 July 2026. Relocates Regulation (EU) 2023/1230 "
            "from AI Act Annex I Section A to Section B; sets standalone Annex III high-risk AI "
            "application to 2 December 2027 and Annex I product-safety embedded AI (including machinery) "
            "to 2 August 2028."
        ),
    },
    {
        "act": "Regulation (EU) 2023/1230 (EU Machinery Regulation)",
        "ojeu": "OJ L 165, 29.6.2023, pp. 1-102",
        "eli": "https://eur-lex.europa.eu/eli/reg/2023/1230/oj",
        "note": "Full application on 20 January 2027 (repeals Directive 2006/42/EC).",
    },
)


def build_ai_system_card(
    workspace_root: Path,
    config: GateConfig,
    manifest_body: dict[str, Any],
    change_history: dict[str, Any],
    hardware_boundary: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build `ai_governance/ai_system_card.json` capturing behaviour hashes, Art. 12 logging, and Art. 14 oversight."""
    root = workspace_root.resolve()
    ws = manifest_body.get("workspace") or {}
    clauses = manifest_body.get("clauses") or {}
    iso_ctrl = (clauses.get("iso_10218_2025_cybersecurity") or {}).get("controls") or {}
    eu_ctrl = (clauses.get("eu_2023_1230_machinery_regulation") or {}).get("controls") or {}
    audit_c = iso_ctrl.get("tamper_evident_audit_chain") or {}
    ai_b = eu_ctrl.get("ai_self_evolving_behavior_bounding") or {}

    behaviour_path = root / config.behaviour_path
    behaviour_sha256: str | None = None
    if behaviour_path.is_file():
        behaviour_sha256 = hashlib.sha256(behaviour_path.read_bytes()).hexdigest()
    behaviour_state = _capture_behaviour(root, config)
    sources_map = (behaviour_state or {}).get("sources") or {}
    behaviour_sources: list[dict[str, str]] = [
        {"name": str(name), "kind": str(meta.get("kind", "")), "value": str(meta.get("value", ""))}
        for name, meta in sorted(sources_map.items())
        if isinstance(meta, dict)
    ]

    spoc_res = check_spoc_authority(root, requester="ai_planner")

    return {
        "schema_version": AI_ACT_SCHEMA_VERSION,
        "document_status": DRAFT_BANNER,
        "generated_at_utc": manifest_body.get("generated_at_utc") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "workspace": {
            "name": ws.get("name") or root.name,
            "embodiment": ws.get("embodiment") or config.embodiment or "unknown",
            "organization": ws.get("organization") or "Unspecified Organization",
            "fingerprint": ws.get("fingerprint"),
        },
        "regulatory_framework": {
            "primary_law": list(PRIMARY_LAW_REFERENCES),
            "machinery_ai_section": "AI Act Annex I Section B (per Regulation (EU) 2026/1744)",
            "embedded_machinery_ai_application_date": "2028-08-02",
            "standalone_annex_iii_application_date": "2027-12-02",
            "machinery_regulation_application_date": "2027-01-20",
        },
        "architecture_demarcation": {
            "ai_outside_safety_path": True,
            "software_pl_sil_credit": 0,
            "zero_pl_sil_credit": True,
            "is_safety_component": False,
            "is_iso_13850_estop": False,
            "hardware_boundary_present": hardware_boundary is not None,
            "statement": GRAFT_VENDOR_STATEMENT,
            "canonical_safety_boundary": SAFETY_BOUNDARY_STATEMENT,
        },
        "behaviour_sources": {
            "path": config.behaviour_path,
            "present": behaviour_path.is_file(),
            "sha256": behaviour_sha256,
            "error": (behaviour_state or {}).get("error"),
            "sources_count": len(behaviour_sources),
            "sources": behaviour_sources,
        },
        "article_12_event_logging": {
            "audit_log_path": config.audit_path,
            "audit_chain_valid": bool(audit_c.get("valid", False)),
            "audit_record_count": int(audit_c.get("record_count", 0)),
            "audit_head_hash": audit_c.get("head_hash"),
            "change_chain_valid": bool(change_history.get("chain_valid", True)),
            "change_record_count": int(change_history.get("record_count", 0)),
            "change_head_sha256": change_history.get("head_sha256"),
        },
        "article_14_human_oversight": {
            "progressive_trust_ladder": {
                "present": bool(ai_b.get("trust_ladder_present")),
                "chain_valid": bool(ai_b.get("trust_chain_valid")),
                "robots": dict(ai_b.get("robots") or {}),
                "frozen_l3_skills_count": int(ai_b.get("frozen_l3_skills_count", 0)),
            },
            "spoc_authority": {
                "lease_present": spoc_res.lease_present,
                "active_holder": spoc_res.active_holder,
                "ai_planner_allowed": spoc_res.allowed,
                "reason": spoc_res.reason,
            },
            "change_check_human_approval": {
                "open_review_count": int(change_history.get("open_review_count", 0)),
                "foreseen_changes_sha256": change_history.get("foreseen_changes_sha256"),
                "confirmed_decisions": sum(
                    1
                    for r in (change_history.get("records") or [])
                    if isinstance(r, dict) and r.get("verdict") == "confirmed"
                ),
                "approvers": [
                    {
                        "seq": r.get("seq"),
                        "approver_id": r.get("approver_id") or r.get("confirmed_by"),
                        "approver_kid": r.get("approver_kid"),
                        "signed_with": r.get("signed_with"),
                    }
                    for r in (change_history.get("records") or [])
                    if isinstance(r, dict)
                    and r.get("verdict") == "confirmed"
                    and (r.get("approver_id") or r.get("confirmed_by"))
                ],
            },
        },
        "manufacturer_responsibilities": [
            "Determine high-risk AI classification under Regulation (EU) 2024/1689 as amended by Regulation (EU) 2026/1744 and Regulation (EU) 2023/1230 Annex I Part A.",
            "Maintain model cards, training/validation datasets, and risk-management records for any deployed LLM, VLA, or learned policy.",
            "Ensure hardwired ISO 13850 emergency stops and ISO 13849-1 safety PLC enforce all physical safety functions independently of AI planners and Graft software.",
        ],
    }


def render_ai_oversight_summary_md(lang: str, ai_card: dict[str, Any]) -> str:
    """Render localized EN / DE / FR AI oversight summary with 0 em-dashes and explicit 0 PL/SIL credit."""
    code = str(lang or "en").strip().lower()
    if code not in SUPPORTED_PACK_LANGUAGES:
        raise ValueError(f"Unsupported language '{lang}'. Supported: {list(SUPPORTED_PACK_LANGUAGES)}")

    ws = ai_card.get("workspace") or {}
    beh = ai_card.get("behaviour_sources") or {}
    art12 = ai_card.get("article_12_event_logging") or {}
    art14 = ai_card.get("article_14_human_oversight") or {}
    spoc = art14.get("spoc_authority") or {}
    chg = art14.get("change_check_human_approval") or {}

    sources = beh.get("sources") or []
    empty_src_msg = {
        "de": "- Keine Quellen in `behaviour.yaml` deklariert.",
        "fr": "- Aucune source declaree dans `behaviour.yaml`.",
        "en": "- None declared in `behaviour.yaml`.",
    }[code]
    src_lines = [
        f"- `{s['name']}` ({s['kind']}): `{s['value']}`"
        for s in sources
    ] or [empty_src_msg]

    if code == "de":
        return "\n".join(
            [
                "# KI-Governance und menschliche Aufsicht (KI-VO (EU) 2024/1689 & Verordnung (EU) 2026/1744)",
                "",
                f"**Status:** {DRAFT_BANNER}",
                f"**Zelle:** `{ws.get('name')}` | **Ausfuehrung:** `{ws.get('embodiment')}` | **Organisation:** {ws.get('organization')}",
                "",
                "## Rechtsrahmen und Abgrenzung (0 PL/SIL-Anrechnung)",
                "",
                "- Verordnung (EU) 2024/1689 (KI-VO, ABl. L, 2024/1689, 12.7.2024) in der Fassung der Verordnung (EU) 2026/1744 (Digital Omnibus on AI, ABl. L, 2026/1744, 24.7.2026, in Kraft seit 27. Juli 2026).",
                "- Die Verordnung (EU) 2026/1744 ordnet die Maschinenverordnung (EU) 2023/1230 dem Anhang I Abschnitt B der KI-VO zu; Anforderungen an in Maschinen eingebettete KI gelten ab dem 2. August 2028 (eigenstaendige Anhang-III-KI ab 2. Dezember 2027).",
                "- KI-Planer bleiben ausserhalb des sicherheitsgerichteten Regelkreises. Graft Robotics (Craig Merry, Einzelunternehmer, Carmichael, Kalifornien) beansprucht 0 PL/SIL-Anrechnung und ersetzt keinen hartverdrahteten ISO 13850 Not-Halt.",
                "",
                "## Deklarierte Verhaltensquellen (`behaviour.yaml`)",
                "",
                f"- Datei SHA-256: `{beh.get('sha256') or 'nicht vorhanden'}`",
                *src_lines,
                "",
                "## Artikel 12 Protokollierung und Artikel 14 Menschliche Aufsicht",
                "",
                f"- Hash-verkettetes Audit-Log (`audit_log.jsonl`): gueltig=`{art12.get('audit_chain_valid')}`, Eintraege=`{art12.get('audit_record_count')}`",
                f"- Aenderungskette (Change Check): gueltig=`{art12.get('change_chain_valid')}`, Datensaetze=`{art12.get('change_record_count')}`, offene Pruefungen=`{chg.get('open_review_count')}`",
                f"- SPOC-Autoritaet (Single Point of Control): aktiver Inhaber=`{spoc.get('active_holder') or 'keiner'}`, KI-Planer erlaubt=`{spoc.get('ai_planner_allowed')}`",
                "- Stufenmodell L0 bis L3 (Trust Ladder) sowie Freigaben durch benannte Personen oder pseudonymisierte Rollen-Tokens (`role:<token>`).",
                "",
            ]
        )

    if code == "fr":
        return "\n".join(
            [
                "# Gouvernance IA et controle humain (Reglement IA (UE) 2024/1689 & Reglement (UE) 2026/1744)",
                "",
                f"**Statut:** {DRAFT_BANNER}",
                f"**Cellule:** `{ws.get('name')}` | **Modele:** `{ws.get('embodiment')}` | **Organisation:** {ws.get('organization')}",
                "",
                "## Cadre reglementaire et demarcation (credit 0 PL/SIL)",
                "",
                "- Reglement (UE) 2024/1689 (JO L, 2024/1689, 12.7.2024) modifie par le Reglement (UE) 2026/1744 (Digital Omnibus sur l'IA, JO L, 2026/1744, 24.7.2026, en vigueur le 27 juillet 2026).",
                "- Le Reglement (UE) 2026/1744 deplace le Reglement Machines (UE) 2023/1230 vers l'Annexe I Section B du Reglement IA; les obligations pour l'IA embarquee dans les machines s'appliquent le 2 aout 2028 (Annexe III autonome le 2 decembre 2027).",
                "- Les planificateurs IA restent hors de la boucle de securite materielle. Graft Robotics (Craig Merry, entrepreneur individuel, Carmichael, Californie) revendique 0 PL/SIL et ne remplace pas un arret d'urgence cable ISO 13850.",
                "",
                "## Sources de comportement declarees (`behaviour.yaml`)",
                "",
                f"- SHA-256 du fichier: `{beh.get('sha256') or 'absent'}`",
                *src_lines,
                "",
                "## Article 12 Journalisation et Article 14 Controle humain",
                "",
                f"- Journal d'audit chaine (`audit_log.jsonl`): valide=`{art12.get('audit_chain_valid')}`, entrees=`{art12.get('audit_record_count')}`",
                f"- Chaine de modifications (Change Check): valide=`{art12.get('change_chain_valid')}`, enregistrements=`{art12.get('change_record_count')}`, revues ouvertes=`{chg.get('open_review_count')}`",
                f"- Autorite SPOC (Single Point of Control): detenteur actif=`{spoc.get('active_holder') or 'aucun'}`, planificateur IA autorise=`{spoc.get('ai_planner_allowed')}`",
                "- Echelle de confiance progressive L0 a L3 et approbations signees par jeton de role pseudonymise (`role:<token>`).",
                "",
            ]
        )

    return "\n".join(
        [
            "# AI Governance and Human Oversight Summary (EU AI Act 2024/1689 & Reg (EU) 2026/1744)",
            "",
            f"**Status:** {DRAFT_BANNER}",
            f"**Workspace:** `{ws.get('name')}` | **Embodiment:** `{ws.get('embodiment')}` | **Organization:** {ws.get('organization')}",
            "",
            "## Regulatory Framework and Hardware Safety Boundary (0 PL/SIL Credit)",
            "",
            "- Regulation (EU) 2024/1689 (OJ L, 2024/1689, 12.7.2024) as amended by Regulation (EU) 2026/1744 (Digital Omnibus on AI, OJ L, 2026/1744, 24.7.2026, in force 27 July 2026).",
            "- Regulation (EU) 2026/1744 relocates Regulation (EU) 2023/1230 to AI Act Annex I Section B; embedded machinery AI obligations apply on 2 August 2028 (standalone Annex III high-risk AI on 2 December 2027).",
            "- Non-deterministic AI planners remain outside the certified safety path. Graft Robotics (Craig Merry, sole proprietor, Carmichael, California) claims 0 PL/SIL credit and is not an ISO 13850 hardware E-stop.",
            "",
            "## Declared Behaviour Sources (`behaviour.yaml`)",
            "",
            f"- File SHA-256: `{beh.get('sha256') or 'not present'}`",
            *src_lines,
            "",
            "## Article 12 Event Logging and Article 14 Human Oversight",
            "",
            f"- Hash-chained audit log (`audit_log.jsonl`): valid=`{art12.get('audit_chain_valid')}`, records=`{art12.get('audit_record_count')}`",
            f"- Change Check chain: valid=`{art12.get('change_chain_valid')}`, records=`{art12.get('change_record_count')}`, open reviews=`{chg.get('open_review_count')}`",
            f"- SPOC authority lease: active holder=`{spoc.get('active_holder') or 'none'}`, ai_planner allowed=`{spoc.get('ai_planner_allowed')}`",
            "- Progressive trust ladder (L0 to L3) and signed human or role-token (`role:<token>`) review approvals.",
            "",
        ]
    )


__all__ = [
    "AI_ACT_SCHEMA_VERSION",
    "PRIMARY_LAW_REFERENCES",
    "build_ai_system_card",
    "render_ai_oversight_summary_md",
]
