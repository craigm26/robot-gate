"""48-Hour Zero-Motion L0 OBSERVE Shadow-Trial Reporter for EU OEMs, Integrators & BetrSichV Pre-Audit.

Inspects a `robot-gate` workspace offline and emits:
  - `shadow_report.json`
  - `shadow_report.html` (zero external CDN / zero Google Fonts, print-ready)
  - `shadow_report_<LANG>.md` (localized EN / DE / FR)

Strictly factual output (CHARTER.md):
  - Zero readiness percentages, zero moat scores, zero claims that software is safe, certified, or compliant.
  - Explicit 0 PL/SIL credit and hardwired ISO 13850 E-stop / ISO 13849-1 boundary.
  - Zero em-dashes in generated HTML, Markdown, and JSON copy.
  - Entity: Craig Merry, sole proprietor, Carmichael, California (Graft Robotics).
"""

from __future__ import annotations

import html
import json
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import SAFETY_BOUNDARY_STATEMENT, __version__
from .audit import verify_audit_chain
from .changes import summarize_change_history
from .cra_sbom import run_cra_hardening_check
from .eu_compliance import (
    DRAFT_BANNER,
    GRAFT_VENDOR_STATEMENT,
    SUPPORTED_PACK_LANGUAGES,
    load_hardware_safety_boundary,
)
from .gate import GateConfig
from .gate import resolve_key_file as _rkf
from .manifest import load_manifest, verify_manifest_signature
from .spoc import check_spoc_authority

SHADOW_SCHEMA_VERSION = "0.1-draft"


@dataclass(frozen=True)
class ShadowReportResult:
    output_dir: Path
    json_path: Path
    html_path: Path
    md_path: Path
    lang: str
    report: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "output_dir": str(self.output_dir),
            "json_path": str(self.json_path),
            "html_path": str(self.html_path),
            "md_path": str(self.md_path),
            "lang": self.lang,
            "report": self.report,
        }


def _parse_audit_observations(audit_path: Path) -> dict[str, Any]:
    total = 0
    decisions: Counter[str] = Counter()
    events: Counter[str] = Counter()
    deny_reasons: Counter[str] = Counter()
    first_ts: str | None = None
    last_ts: str | None = None

    if audit_path.is_file():
        for line in audit_path.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if not s:
                continue
            try:
                rec = json.loads(s)
            except json.JSONDecodeError:
                continue
            if not isinstance(rec, dict):
                continue
            total += 1
            ts = str(rec.get("ts") or "")
            if ts:
                if first_ts is None or ts < first_ts:
                    first_ts = ts
                if last_ts is None or ts > last_ts:
                    last_ts = ts
            dec = str(rec.get("decision") or "UNKNOWN").upper()
            ev = str(rec.get("event") or "unknown")
            decisions[dec] += 1
            events[ev] += 1
            if dec in {"DENY", "FAIL", "BLOCKED", "REJECTED"}:
                details = rec.get("details") if isinstance(rec.get("details"), dict) else {}
                reason_code = str(
                    details.get("deny_code")
                    or details.get("reason_code")
                    or details.get("code")
                    or details.get("reason")
                    or ev
                ).strip()
                deny_reasons[reason_code or ev] += 1

    return {
        "total_events": total,
        "window_first_utc": first_ts,
        "window_last_utc": last_ts,
        "decision_counts": dict(sorted(decisions.items())),
        "event_counts": dict(sorted(events.items())),
        "would_deny_breakdown": dict(sorted(deny_reasons.items())),
    }


def _open_hardware_boundary_items(hb_doc: dict[str, Any] | None, hb_errors: list[str]) -> list[str]:
    if hb_doc is None:
        return [
            "hardware_safety_boundary.json is absent; run `robot-gate boundary init` and populate certified safety PLC, ISO 13850 E-stop circuit ID, and ISO 13849-1 / SISTEMA report SHA-256."
        ]
    items: list[str] = list(hb_errors)
    raw_str = json.dumps(hb_doc)
    if "REPLACE:" in raw_str or hb_doc.get("status") == "draft_template":
        items.append("Replace all REPLACE: placeholder fields in hardware_safety_boundary.json and set status to 'declared'.")
    fs = hb_doc.get("functional_safety") if isinstance(hb_doc.get("functional_safety"), dict) else {}
    if not fs.get("sistema_sha256"):
        items.append("Attach verified ISO 13849-1 SISTEMA report SHA-256 in functional_safety.sistema_sha256.")
    return items


def _build_pre_audit_table(
    *,
    manifest_signed: bool,
    audit_valid: bool,
    change_history: dict[str, Any],
    spoc_allowed: bool,
    spoc_present: bool,
    hb_doc: dict[str, Any] | None,
    hb_open_items: list[str],
    cra_passed: bool,
) -> list[dict[str, str]]:
    return [
        {
            "area": "BetrSichV Gefaehrdungsbeurteilung / ISO 12100 Risk Assessment",
            "status": "MANUFACTURER_REQUIRED",
            "factual_observation": "Physical cell risk assessment and residual-risk sign-off must be completed by the employer/integrator (Graft supplies 0-PL/SIL pre-flight evidence only).",
        },
        {
            "area": "Hardware Safety Boundary (ISO 13850 E-Stop & ISO 13849-1 Safety PLC)",
            "status": "DECLARED" if (hb_doc is not None and not hb_open_items) else "OPEN_ITEMS",
            "factual_observation": (
                "hardware_safety_boundary.json declared with software_pl_sil_credit=0"
                if (hb_doc is not None and not hb_open_items)
                else f"{len(hb_open_items)} open item(s) before commissioning"
            ),
        },
        {
            "area": "Signed Cell Definition (ROBOT.md, ISO 10218-1 Cl. 5.1.16)",
            "status": "PRESENT_AND_VERIFIED" if manifest_signed else "NOT_VERIFIED",
            "factual_observation": "manifest signature verified" if manifest_signed else "ROBOT.md unsigned or signature invalid",
        },
        {
            "area": "Tamper-Evident Audit Chain (audit_log.jsonl)",
            "status": "INTACT" if audit_valid else "INVALID",
            "factual_observation": "RFC 8785 SHA-256 audit chain intact" if audit_valid else "Audit chain verification failed",
        },
        {
            "area": "Change Check & Foreseen Declaration (MR 2023/1230 Art. 3(16))",
            "status": (
                "CHAIN_INTACT"
                if (change_history.get("present") and change_history.get("chain_valid"))
                else ("NOT_INITIALIZED" if not change_history.get("present") else "CHAIN_BROKEN")
            ),
            "factual_observation": (
                f"{change_history.get('record_count', 0)} record(s), "
                f"open_reviews={change_history.get('open_review_count', 0)}, "
                f"foreseen_status={(change_history.get('foreseen') or {}).get('status', 'absent')}"
            ),
        },
        {
            "area": "Single Point of Control (SPOC, ISO 10218-2:2025)",
            "status": "ACTIVE_LOCK" if (spoc_present and not spoc_allowed) else ("CONFIGURED" if spoc_present else "NOT_CONFIGURED"),
            "factual_observation": "SPOC authority lease present" if spoc_present else "No .robot-gate/spoc_lease.json file present",
        },
        {
            "area": "CRA (EU) 2024/2847 & ISO 10218-2 Cl. 5.2.16 Hardening",
            "status": "NO_FAILURES" if cra_passed else "ACTION_REQUIRED",
            "factual_observation": "All hardening checks passed without FAIL" if cra_passed else "One or more hardening checks reported FAIL",
        },
    ]


def _render_shadow_md(lang: str, report: dict[str, Any]) -> str:
    ws = report["workspace"]
    obs = report["observations"]
    open_hb = report["open_hardware_boundary_items"]
    rows = report["betrsichv_ce_pre_audit_table"]
    deny_map = obs["would_deny_breakdown"]

    if lang == "de":
        title = "# 48-Stunden-Schattenbetrieb (L0 OBSERVE): BetrSichV und EU-CE-Vorpruefbericht"
        sub = "Faktische Beobachtung ohne Roboterbewegung (0 PL/SIL-Anrechnung fuer Software)"
        obs_h = "## Beobachtete Befehle und hypothetische Ablehnungen (Would-Deny)"
        hb_h = "## Offene Punkte der Hardware-Sicherheitsgrenze"
        tbl_h = "## BetrSichV (Gefaehrdungsbeurteilung) und EU-CE-Vorprueftabelle"
    elif lang == "fr":
        title = "# Rapport d'essai en mode observation L0 (48 h): pre-audit CE et BetrSichV"
        sub = "Observation factuelle sans mouvement du robot (credit 0 PL/SIL pour le logiciel)"
        obs_h = "## Commandes observees et refus potentiels (Would-Deny)"
        hb_h = "## Points ouverts de la frontiere de securite materielle"
        tbl_h = "## Tableau de pre-audit CE et BetrSichV"
    else:
        title = "# 48-Hour Zero-Motion L0 OBSERVE Shadow-Trial Report (BetrSichV & EU CE Pre-Audit)"
        sub = "Factual observation report without robot actuation (0 PL/SIL credit for software)"
        obs_h = "## Observed Commands and Would-Deny Breakdown"
        hb_h = "## Open Hardware Safety Boundary Items"
        tbl_h = "## BetrSichV (Gefaehrdungsbeurteilung) and EU CE Pre-Audit Table"

    lines = [
        title,
        "",
        f"**Status:** {DRAFT_BANNER} | {sub}",
        f"**Workspace:** `{ws['name']}` | **Embodiment:** `{ws['embodiment']}` | **Organization:** {ws['organization']}",
        f"**Generated UTC:** `{report['generated_at_utc']}`",
        "",
        "## Hardware Safety Boundary (0 PL/SIL Software Credit)",
        "",
        GRAFT_VENDOR_STATEMENT,
        "",
        obs_h,
        "",
        f"- Total audit events observed: `{obs['total_events']}`",
        f"- Observation window UTC: `{obs['window_first_utc'] or 'n/a'}` to `{obs['window_last_utc'] or 'n/a'}`",
        f"- Decision counts: `{json.dumps(obs['decision_counts'], sort_keys=True)}`",
        "",
    ]
    if deny_map:
        lines.append("| Rule / Reason Code | Count |")
        lines.append("| --- | ---: |")
        for code, cnt in deny_map.items():
            lines.append(f"| `{code}` | {cnt} |")
    else:
        lines.append("No DENY / FAIL / BLOCKED events recorded in the observed window.")

    lines.extend(["", hb_h, ""])
    if open_hb:
        for item in open_hb:
            lines.append(f"- {item}")
    else:
        lines.append("- None: hardware_safety_boundary.json is declared with software_pl_sil_credit=0.")

    lines.extend(["", tbl_h, "", "| Area | Status | Factual Observation |", "| --- | --- | --- |"])
    for r in rows:
        lines.append(f"| {r['area']} | `{r['status']}` | {r['factual_observation']} |")
    lines.append("")
    return "\n".join(lines)


def _render_shadow_html(lang: str, report: dict[str, Any]) -> str:
    e = html.escape
    ws = report["workspace"]
    obs = report["observations"]
    if lang == "de":
        h1_txt = "48-Stunden-Schattenbetrieb (L0 OBSERVE): BetrSichV und EU-CE-Vorpruefbericht"
        banner_hdr = "HARDWARE-SICHERHEITSGRENZE (0 PL/SIL-ANRECHNUNG FUER SOFTWARE):"
        obs_hdr = "Beobachtete Befehle und Would-Deny-Aufschluesselung"
        hb_hdr = "Offene Punkte der Hardware-Sicherheitsgrenze"
        tbl_hdr = "BetrSichV (Gefaehrdungsbeurteilung) und EU-CE-Vorprueftabelle"
        empty_deny = "Keine DENY / FAIL / BLOCKED Ereignisse beobachtet."
        empty_hb = "Keine: hardware_safety_boundary.json mit 0 PL/SIL-Anrechnung deklariert."
    elif lang == "fr":
        h1_txt = "Rapport d'essai en mode observation L0 (48 h): pre-audit CE et BetrSichV"
        banner_hdr = "FRONTIERE DE SECURITE MATERIELLE (CREDIT 0 PL/SIL POUR LE LOGICIEL):"
        obs_hdr = "Commandes observees et detail des refus potentiels (Would-Deny)"
        hb_hdr = "Points ouverts de la frontiere de securite materielle"
        tbl_hdr = "Tableau de pre-audit CE et BetrSichV"
        empty_deny = "Aucun evenement DENY / FAIL / BLOCKED observe."
        empty_hb = "Aucun: hardware_safety_boundary.json declare avec 0 PL/SIL."
    else:
        h1_txt = "48-Hour Zero-Motion L0 OBSERVE Shadow-Trial Report"
        banner_hdr = "HARDWARE SAFETY BOUNDARY (0 PL/SIL SOFTWARE CREDIT):"
        obs_hdr = "Observed Commands &amp; Would-Deny Breakdown"
        hb_hdr = "Open Hardware Safety Boundary Items"
        tbl_hdr = "BetrSichV &amp; EU CE Pre-Audit Table"
        empty_deny = "No DENY / FAIL / BLOCKED events observed."
        empty_hb = "None: hardware_safety_boundary.json declared with 0 PL/SIL software credit."
    deny_rows = "".join(
        f"<tr><td><code>{e(str(k))}</code></td><td class='num'>{int(v)}</td></tr>"
        for k, v in (obs.get("would_deny_breakdown") or {}).items()
    ) or f"<tr><td colspan='2' class='muted'>{e(empty_deny)}</td></tr>"
    table_rows = "".join(
        f"<tr><td>{e(r['area'])}</td><td><code>{e(r['status'])}</code></td><td>{e(r['factual_observation'])}</td></tr>"
        for r in report["betrsichv_ce_pre_audit_table"]
    )
    open_li = "".join(
        f"<li>{e(item)}</li>" for item in report["open_hardware_boundary_items"]
    ) or f"<li>{e(empty_hb)}</li>"

    return f"""<!DOCTYPE html>
<html lang="{e(lang)}">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Graft Robotics: {e(h1_txt)} ({e(str(ws['embodiment']))})</title>
<style>
  body {{ margin: 0; padding: 24px; background: #f5f2eb; color: #181715; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; font-size: 14px; line-height: 1.5; }}
  .wrap {{ max-width: 960px; margin: 0 auto; }}
  .card {{ background: #fffdf9; border: 1px solid #dad2c3; border-radius: 12px; padding: 18px 22px; margin-bottom: 16px; }}
  .banner {{ background: #fdebe4; border: 1.5px solid #e85d2a; border-radius: 10px; padding: 14px 18px; margin-bottom: 16px; }}
  h1 {{ margin: 0 0 6px; font-size: 22px; }}
  h2 {{ margin: 0 0 10px; font-size: 16px; border-bottom: 1px solid #dad2c3; padding-bottom: 6px; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 13px; }}
  th, td {{ text-align: left; padding: 7px 9px; border-bottom: 1px solid #dad2c3; vertical-align: top; }}
  th {{ background: #f5f2eb; font-size: 11px; text-transform: uppercase; }}
  td.num {{ text-align: right; font-variant-numeric: tabular-nums; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 12px; }}
  .muted {{ color: #57524a; }}
  @media print {{ body {{ background: #ffffff; padding: 0; }} .card {{ break-inside: avoid; }} }}
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h1>{e(h1_txt)}</h1>
    <p class="muted">Workspace: <code>{e(str(ws['name']))}</code> | Embodiment: <strong>{e(str(ws['embodiment']))}</strong> | Organization: <strong>{e(str(ws['organization']))}</strong> | Generated UTC: <code>{e(str(report['generated_at_utc']))}</code></p>
  </div>
  <div class="banner">
    <strong>{e(banner_hdr)}</strong>
    <p style="margin:6px 0 0;">{e(GRAFT_VENDOR_STATEMENT)}</p>
  </div>
  <div class="card">
    <h2>{obs_hdr}</h2>
    <p>Total events: <strong>{int(obs['total_events'])}</strong> | Decisions: <code>{e(json.dumps(obs['decision_counts'], sort_keys=True))}</code></p>
    <table><thead><tr><th>Rule / Reason Code</th><th style="text-align:right;">Count</th></tr></thead><tbody>{deny_rows}</tbody></table>
  </div>
  <div class="card">
    <h2>{e(hb_hdr)}</h2>
    <ul>{open_li}</ul>
  </div>
  <div class="card">
    <h2>{tbl_hdr}</h2>
    <table><thead><tr><th>Area</th><th>Status</th><th>Factual Observation</th></tr></thead><tbody>{table_rows}</tbody></table>
  </div>
</div>
</body>
</html>
""".replace(" — ", ": ").replace("—", "-")


def generate_eu_shadow_report(
    workspace_dir: Path | str,
    output_dir: Path | str | None = None,
    *,
    lang: str = "en",
    organization: str | None = None,
    embodiment: str | None = None,
) -> ShadowReportResult:
    """Generate a factual 48-hour L0 OBSERVE shadow-trial report (JSON + zero-CDN HTML + EN/DE/FR MD)."""
    norm_lang = str(lang or "en").strip().lower()
    if norm_lang not in SUPPORTED_PACK_LANGUAGES:
        raise ValueError(f"Unsupported language '{lang}'. Supported: {list(SUPPORTED_PACK_LANGUAGES)}")

    root = Path(workspace_dir).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Workspace directory does not exist: {root}")

    gate_yaml = root / "gate.yaml"
    cfg = GateConfig.load(gate_yaml) if gate_yaml.is_file() else GateConfig()
    out_dir = Path(output_dir).resolve() if output_dir is not None else (root / ".robot-gate" / "shadow_report")
    out_dir.mkdir(parents=True, exist_ok=True)

    manifest_path = root / cfg.manifest_path
    pub_path = _rkf(root / cfg.public_key_path) if cfg.public_key_path else None
    org_name = organization or "Unspecified Organization"
    emb_name = embodiment or cfg.embodiment or "unknown"
    manifest_signed = False
    if manifest_path.is_file():
        try:
            loaded = load_manifest(manifest_path)
            if organization is None and loaded.data.get("organization"):
                org_name = str(loaded.data["organization"])
            emb_name = loaded.get_embodiment(embodiment or cfg.embodiment).name
        except Exception:
            pass
        manifest_signed = verify_manifest_signature(manifest_path, pub_path, expected_kid=cfg.signing_kid).valid

    audit_path = root / cfg.audit_path
    audit_res = verify_audit_chain(audit_path)
    observations = _parse_audit_observations(audit_path)
    change_history = summarize_change_history(root, cfg, public_key_path=pub_path)
    spoc_res = check_spoc_authority(root, requester="ai_planner")
    hb_doc, _hb_path, hb_errors = load_hardware_safety_boundary(root)
    hb_open = _open_hardware_boundary_items(hb_doc, hb_errors)
    cra_report = run_cra_hardening_check(root, cfg)

    table = _build_pre_audit_table(
        manifest_signed=manifest_signed,
        audit_valid=audit_res.valid,
        change_history=change_history,
        spoc_allowed=spoc_res.allowed,
        spoc_present=spoc_res.lease_present,
        hb_doc=hb_doc,
        hb_open_items=hb_open,
        cra_passed=cra_report.passed,
    )

    report: dict[str, Any] = {
        "schema_version": SHADOW_SCHEMA_VERSION,
        "document_status": DRAFT_BANNER,
        "mode": "L0_OBSERVE_ZERO_MOTION",
        "lang": norm_lang,
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "generator_version": __version__,
        "software_pl_sil_credit": 0,
        "zero_pl_sil_credit": True,
        "vendor_boundary": GRAFT_VENDOR_STATEMENT,
        "safety_boundary": SAFETY_BOUNDARY_STATEMENT,
        "workspace": {
            "name": root.name,
            "embodiment": emb_name,
            "organization": org_name,
            "manifest_signed": manifest_signed,
        },
        "observations": observations,
        "audit_chain": {
            "valid": audit_res.valid,
            "record_count": audit_res.record_count,
            "head_hash": audit_res.head_hash,
            "error": audit_res.error,
        },
        "change_history": {
            "present": change_history["present"],
            "chain_valid": change_history["chain_valid"],
            "record_count": change_history["record_count"],
            "open_review_count": change_history["open_review_count"],
            "foreseen_changes_sha256": change_history["foreseen_changes_sha256"],
        },
        "spoc_authority": spoc_res.to_dict(),
        "cra_hardening": cra_report.to_dict(),
        "open_hardware_boundary_items": hb_open,
        "betrsichv_ce_pre_audit_table": table,
    }

    json_path = out_dir / "shadow_report.json"
    html_path = out_dir / "shadow_report.html"
    md_path = out_dir / f"shadow_report_{norm_lang.upper()}.md"

    json_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    html_path.write_text(_render_shadow_html(norm_lang, report), encoding="utf-8")
    md_path.write_text(_render_shadow_md(norm_lang, report), encoding="utf-8")

    return ShadowReportResult(
        output_dir=out_dir,
        json_path=json_path,
        html_path=html_path,
        md_path=md_path,
        lang=norm_lang,
        report=report,
    )


__all__ = [
    "SHADOW_SCHEMA_VERSION",
    "ShadowReportResult",
    "generate_eu_shadow_report",
]
