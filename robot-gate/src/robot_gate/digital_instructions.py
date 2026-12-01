"""EU Machinery Regulation (EU) 2023/1230 Article 10(7) Digital Boundary Instructions Generator.

Produces downloadable, storable, printable, zero-CDN digital boundary instructions in EN, DE, and FR:
  - `DIGITAL_INSTRUCTIONS_<LANG>.md`
  - `DIGITAL_INSTRUCTIONS_<LANG>.html` (zero external CDN / zero Google Fonts, `@media print` ready)

Includes:
  - Versioned cell SHA-256 permalink metadata (`robot_md_sha256`, `workspace_fingerprint`)
  - 10-year online availability notice (Regulation (EU) 2023/1230 Article 10(7))
  - 1-month (30-day) free paper-copy fulfillment block for the manufacturer/integrator
  - Explicit hardwired ISO 13850 E-stop & ISO 13849-1 hardware boundary (0 PL/SIL software credit)
  - Localized EN / DE / FR shift-start pre-flight and E-stop recovery checklists

Guardrails (CHARTER.md):
  - Entity: Craig Merry, sole proprietor, Carmichael, California. Product: Graft Robotics.
  - Zero em-dashes; zero prohibited software safety claims.
"""

from __future__ import annotations

import html
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import __version__
from .eu_compliance import (
    DRAFT_BANNER,
    GRAFT_VENDOR_STATEMENT,
    SUPPORTED_PACK_LANGUAGES,
    load_hardware_safety_boundary,
)
from .fingerprint import compute_fingerprint, sha256_file
from .gate import GateConfig
from .manifest import load_manifest

DIGITAL_INSTRUCTIONS_SCHEMA_VERSION = "0.1-draft"


@dataclass(frozen=True)
class DigitalInstructionsResult:
    output_dir: Path
    md_path: Path
    html_path: Path
    lang: str
    metadata: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "output_dir": str(self.output_dir),
            "md_path": str(self.md_path),
            "html_path": str(self.html_path),
            "lang": self.lang,
            "metadata": self.metadata,
        }


def _copy_for_lang(lang: str) -> dict[str, Any]:
    if lang == "de":
        return {
            "title": "Digitale Betriebs- und Grenzhinweise (Art. 10 Abs. 7 VO (EU) 2023/1230)",
            "subtitle": "Herunterladbare, speicherbare und druckbare Fassung fuer Roboterzellen",
            "boundary_heading": "Hardware-Sicherheitsgrenze (0 PL/SIL-Anrechnung fuer Software)",
            "boundary_body": (
                "Graft Robotics (Craig Merry, Einzelunternehmer, Carmichael, Kalifornien) prueft Zellgrenzen "
                "deterministisch vor Bewegungsbeginn und erstellt signierte Nachweise. Diese Software ist kein "
                "Sicherheitsbauteil, beansprucht 0 PL- und 0 SIL-Anrechnung und ist kein hartverdrahteter "
                "Not-Halt nach ISO 13850. Alle Sicherheitsfunktionen liegen bei der zertifizierten Sicherheits-SPS, "
                "dem hartverdrahteten Not-Halt-Kreis und den physischen Schutzeinrichtungen."
            ),
            "art10_heading": "Artikel 10 Absatz 7 Hinweise (10 Jahre Verfuegbarkeit & Papierkopie)",
            "art10_items": [
                "Format: Herunterladbar, lokal speicherbar und druckbar ohne externe Cloud-Abhaengigkeit.",
                "Verfuegbarkeit: Hersteller/Systemintegrator haelt diese Fassung mindestens 10 Jahre nach Inverkehrbringen online abrufbar.",
                "Kostenlose Papierkopie (Frist 1 Monat / 30 Tage): Auf Anfrage beim Kauf stellt der Hersteller innerhalb eines Monats eine kostenlose gedruckte Ausgabe bereit.",
                "Herstellerkontakt fuer Papierkopien: [HERSTELLER / INTEGRATOR EINTRAGEN: E-Mail und Postanschrift]",
            ],
            "preflight_heading": "Schichtbeginn-Checkliste (Vor Bewegungsfreigabe)",
            "preflight_steps": [
                "Hartverdrahteten ISO 13850 Not-Halt-Taster und Schutzeinrichtungen sichtpruefen.",
                "Sicherstellen, dass weder Teach-Pendant noch Sicherheits-SPS eine exklusive SPOC-Sperre halten (`robot-gate spoc status`).",
                "Pre-Flight-Pruefung ausfuehren (`robot-gate check --live`) und gueltige Quittung bestaetigen.",
                "Offene Aenderungen pruefen (`robot-gate change status`); bei `review` benannte Person oder Rollen-Token (`role:<token>`) hinzuziehen.",
            ],
            "estop_heading": "Wiederanlauf nach hartverdrahtetem ISO 13850 Not-Halt",
            "estop_steps": [
                "Gefahrenbereich visuell pruefen und Ursache des Not-Halts beseitigen.",
                "Hardware-Not-Halt am Pilztaster entriegeln und Sicherheitsrelais / Sicherheits-SPS manuell quittieren.",
                "Nach mechanischem Eingriff oder Teiletausch `robot-gate change` und `robot-gate check --live` erneut ausfuehren.",
                "Bewegung erst nach erfolgreicher Hardware-Quittierung und Pre-Flight-Freigabe fortsetzen.",
            ],
        }
    if lang == "fr":
        return {
            "title": "Instructions numeriques des limites de cellule (Art. 10(7) Reglement (UE) 2023/1230)",
            "subtitle": "Version telechargeable, enregistrable et imprimable sans dependance cloud",
            "boundary_heading": "Frontiere de securite materielle (credit 0 PL/SIL pour le logiciel)",
            "boundary_body": (
                "Graft Robotics (Craig Merry, entrepreneur individuel, Carmichael, Californie) fournit un logiciel "
                "deterministe de verification prealable et des enregistrements signes. Ce logiciel n'est pas un "
                "composant de securite, revendique 0 PL et 0 SIL, et ne remplace pas un arret d'urgence cable "
                "ISO 13850. Les fonctions de securite reposent sur l'automate de securite, le circuit d'arret "
                "d'urgence cable et les protecteurs physiques."
            ),
            "art10_heading": "Mentions Article 10(7) (acces 10 ans & exemplaire papier gratuit)",
            "art10_items": [
                "Format: Telechargeable, enregistrable localement et imprimable hors ligne.",
                "Disponibilite 10 ans: Le fabricant ou l'integrateur maintient cette version accessible en ligne pendant au moins 10 ans apres la mise sur le marche.",
                "Exemplaire papier gratuit (delai 1 mois / 30 jours): Sur demande lors de l'achat, le fabricant fournit gratuitement une copie papier sous un mois.",
                "Contact fabricant pour copie papier: [FABRICANT / INTEGRATEUR A COMPLETER: courriel et adresse postale]",
            ],
            "preflight_heading": "Liste de verification debut de poste (Pre-Flight)",
            "preflight_steps": [
                "Controler visuellement le bouton d'arret d'urgence cable ISO 13850 et les protecteurs de cellule.",
                "Verifier qu'aucun verrou exclusif SPOC n'est actif pour le pupitre ou l'automate de securite (`robot-gate spoc status`).",
                "Executer la verification prealable (`robot-gate check --live`) et confirmer le recu signe.",
                "Verifier l'etat des modifications (`robot-gate change status`); en cas de `review`, obtenir une confirmation signee (`role:<token>`).",
            ],
            "estop_heading": "Procedure de reprise apres arret d'urgence cable ISO 13850",
            "estop_steps": [
                "Inspecter la zone dangereuse et eliminer la cause de l'arret d'urgence.",
                "Deverrouiller le bouton d'arret d'urgence et rearmer manuellement le relais ou l'automate de securite.",
                "Apres toute intervention mecanique ou changement d'outil, executer `robot-gate change` puis `robot-gate check --live`.",
                "Reprendre le cycle uniquement apres rearmement materiel et validation prealable.",
            ],
        }
    return {
        "title": "Digital Boundary Instructions (EU Machinery Regulation 2023/1230, Art. 10(7))",
        "subtitle": "Downloadable, storable, printable offline boundary notice for robot cells",
        "boundary_heading": "Hardware Safety Boundary (0 PL/SIL Credit for Software)",
        "boundary_body": GRAFT_VENDOR_STATEMENT,
        "art10_heading": "Article 10(7) Availability & Paper-Copy Fulfillment Notice",
        "art10_items": [
            "Format: Downloadable, locally storable, and printable with zero external CDN dependencies.",
            "10-Year Online Availability: The manufacturer or system integrator maintains this versioned document online for at least 10 years after placing the machinery on the market.",
            "Free Paper Copy (Within 1 Month / 30 Days): Upon request at the time of purchase, the manufacturer provides a free printed copy within one month.",
            "Manufacturer Paper-Copy Fulfillment Contact: [MANUFACTURER / INTEGRATOR TO COMPLETE: email and postal address]",
        ],
        "preflight_heading": "Shift-Start Pre-Flight Checklist",
        "preflight_steps": [
            "Visually inspect hardwired ISO 13850 E-stop pushbuttons, safety PLC status, and cell guarding.",
            "Verify no exclusive SPOC lock is held by teach pendant or safety PLC (`robot-gate spoc status`).",
            "Run live pre-flight check (`robot-gate check --live`) and confirm signed gate receipt passes.",
            "Check change state (`robot-gate change status`); resolve any open `review` via named approver or pseudonymized role token (`role:<token>`).",
        ],
        "estop_heading": "Hardwired ISO 13850 E-Stop Recovery Procedure",
        "estop_steps": [
            "Inspect the hazard zone and clear the root cause of the emergency stop.",
            "Release the latched ISO 13850 E-stop button and manually reset the hardwired safety relay or safety PLC.",
            "After any mechanical adjustment or tool swap, run `robot-gate change` and `robot-gate check --live`.",
            "Resume automated operation only after hardware safety reset and pre-flight verification pass.",
        ],
    }


def render_digital_instructions(
    *,
    lang: str,
    workspace_name: str,
    embodiment: str,
    organization: str,
    workspace_fingerprint: str,
    robot_md_sha256: str,
    envelope_sha256: str | None = None,
    hardware_boundary: dict[str, Any] | None = None,
    generated_at_utc: str | None = None,
) -> tuple[str, str, dict[str, Any]]:
    """Render `(markdown_text, html_text, metadata_dict)` for EU MR Art. 10(7) digital instructions."""
    code = str(lang or "en").strip().lower()
    if code not in SUPPORTED_PACK_LANGUAGES:
        raise ValueError(f"Unsupported language '{lang}'. Supported: {list(SUPPORTED_PACK_LANGUAGES)}")

    ts = generated_at_utc or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    copy = _copy_for_lang(code)
    short_fp = (workspace_fingerprint or "0" * 16)[:16]
    permalink_slug = f"instructions/{workspace_name}/{embodiment}/{short_fp}/{code}"

    hb = hardware_boundary or {}
    plc = hb.get("safety_plc") if isinstance(hb.get("safety_plc"), dict) else {}
    estop = hb.get("estop_circuit") if isinstance(hb.get("estop_circuit"), dict) else {}
    plc_label = f"{plc.get('manufacturer', '[MANUFACTURER TO COMPLETE]')} {plc.get('model', '')}".strip()
    estop_id = str(estop.get("circuit_id") or "[MANUFACTURER TO COMPLETE]")

    meta: dict[str, Any] = {
        "schema_version": DIGITAL_INSTRUCTIONS_SCHEMA_VERSION,
        "document_status": DRAFT_BANNER,
        "regulation_ref": "Regulation (EU) 2023/1230 Article 10(7) & Annex III 1.7.4",
        "lang": code,
        "generated_at_utc": ts,
        "generator_version": __version__,
        "workspace_name": workspace_name,
        "embodiment": embodiment,
        "organization": organization,
        "workspace_fingerprint_sha256": workspace_fingerprint,
        "robot_md_sha256": robot_md_sha256,
        "envelope_sha256": envelope_sha256,
        "versioned_permalink_slug": permalink_slug,
        "online_retention_years": 10,
        "free_paper_copy_days": 30,
        "software_pl_sil_credit": 0,
        "zero_pl_sil_credit": True,
        "safety_plc": plc_label,
        "estop_circuit_id": estop_id,
    }

    md_lines = [
        f"# {copy['title']}",
        "",
        f"**Status:** {DRAFT_BANNER}",
        f"**{copy['subtitle']}**",
        "",
        f"- **Workspace:** `{workspace_name}` | **Embodiment:** `{embodiment}` | **Organization:** {organization}",
        f"- **Generated UTC:** `{ts}` | **Generator:** `robot-gate {__version__}`",
        f"- **Versioned Permalink Slug (10-Year Archive):** `{permalink_slug}`",
        f"- **Workspace Fingerprint SHA-256:** `{workspace_fingerprint}`",
        f"- **ROBOT.md SHA-256:** `{robot_md_sha256 or 'not present'}`",
        f"- **Envelope SHA-256:** `{envelope_sha256 or 'not present'}`",
        f"- **Safety PLC:** `{plc_label}` | **ISO 13850 E-Stop Circuit:** `{estop_id}`",
        "",
        f"## {copy['boundary_heading']}",
        "",
        copy["boundary_body"],
        "",
        f"## {copy['art10_heading']}",
        "",
        *[f"- {item}" for item in copy["art10_items"]],
        "",
        f"## {copy['preflight_heading']}",
        "",
        *[f"{i}. {step}" for i, step in enumerate(copy["preflight_steps"], start=1)],
        "",
        f"## {copy['estop_heading']}",
        "",
        *[f"{i}. {step}" for i, step in enumerate(copy["estop_steps"], start=1)],
        "",
    ]
    md_text = "\n".join(md_lines)

    e = html.escape
    art10_li = "".join(f"<li>{e(item)}</li>" for item in copy["art10_items"])
    pre_li = "".join(f"<li>{e(step)}</li>" for step in copy["preflight_steps"])
    est_li = "".join(f"<li>{e(step)}</li>" for step in copy["estop_steps"])

    html_text = f"""<!DOCTYPE html>
<html lang="{e(code)}">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{e(copy['title'])} ({e(embodiment)})</title>
<style>
  body {{ margin: 0; padding: 24px; background: #f5f2eb; color: #181715; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; font-size: 14px; line-height: 1.55; }}
  .wrap {{ max-width: 900px; margin: 0 auto; }}
  .card {{ background: #fffdf9; border: 1px solid #dad2c3; border-radius: 12px; padding: 18px 22px; margin-bottom: 16px; }}
  .banner {{ background: #fdebe4; border: 1.5px solid #e85d2a; border-radius: 10px; padding: 14px 18px; margin-bottom: 16px; }}
  h1 {{ margin: 0 0 6px; font-size: 21px; }}
  h2 {{ margin: 0 0 10px; font-size: 16px; border-bottom: 1px solid #dad2c3; padding-bottom: 6px; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 12px; overflow-wrap: anywhere; }}
  .muted {{ color: #57524a; }}
  ul, ol {{ margin: 8px 0 0; padding-left: 20px; }}
  li {{ margin-bottom: 6px; }}
  @media print {{ body {{ background: #ffffff; padding: 0; }} .card {{ break-inside: avoid; }} }}
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <p class="muted" style="margin:0 0 4px;font-size:12px;"><strong>{e(DRAFT_BANNER)}</strong> | Regulation (EU) 2023/1230 Art. 10(7)</p>
    <h1>{e(copy['title'])}</h1>
    <p class="muted" style="margin:0 0 8px;">{e(copy['subtitle'])}</p>
    <p style="margin:0;">Workspace: <code>{e(workspace_name)}</code> | Embodiment: <strong>{e(embodiment)}</strong> | Organization: <strong>{e(organization)}</strong></p>
    <p class="muted" style="margin:6px 0 0;font-size:12px;">
      Permalink slug: <code>{e(permalink_slug)}</code> | Generated UTC: <code>{e(ts)}</code><br />
      Workspace Fingerprint SHA-256: <code>{e(workspace_fingerprint)}</code><br />
      ROBOT.md SHA-256: <code>{e(robot_md_sha256 or 'not present')}</code>
    </p>
  </div>
  <div class="banner">
    <strong>{e(copy['boundary_heading'])}:</strong>
    <p style="margin:6px 0 0;">{e(copy['boundary_body'])}</p>
    <p style="margin:6px 0 0;font-size:12px;">Safety PLC: <code>{e(plc_label)}</code> | ISO 13850 E-Stop Circuit: <code>{e(estop_id)}</code> | Software PL/SIL Credit: <code>0</code></p>
  </div>
  <div class="card">
    <h2>{e(copy['art10_heading'])}</h2>
    <ul>{art10_li}</ul>
  </div>
  <div class="card">
    <h2>{e(copy['preflight_heading'])}</h2>
    <ol>{pre_li}</ol>
  </div>
  <div class="card">
    <h2>{e(copy['estop_heading'])}</h2>
    <ol>{est_li}</ol>
  </div>
</div>
</body>
</html>
""".replace(" — ", ": ").replace("—", "-")

    return md_text, html_text, meta


def generate_digital_instructions(
    workspace_dir: Path | str,
    output_dir: Path | str | None = None,
    *,
    lang: str = "en",
    organization: str | None = None,
    embodiment: str | None = None,
) -> DigitalInstructionsResult:
    """Generate and write EU MR Art. 10(7) Digital Boundary Instructions (`.md` + zero-CDN `.html`)."""
    code = str(lang or "en").strip().lower()
    if code not in SUPPORTED_PACK_LANGUAGES:
        raise ValueError(f"Unsupported language '{lang}'. Supported: {list(SUPPORTED_PACK_LANGUAGES)}")

    root = Path(workspace_dir).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Workspace directory does not exist: {root}")

    gate_yaml = root / "gate.yaml"
    cfg = GateConfig.load(gate_yaml) if gate_yaml.is_file() else GateConfig()
    out_dir = Path(output_dir).resolve() if output_dir is not None else (root / ".robot-gate" / "digital_instructions")
    out_dir.mkdir(parents=True, exist_ok=True)

    manifest_path = root / cfg.manifest_path
    org_name = organization or "Unspecified Organization"
    emb_name = embodiment or cfg.embodiment or "unknown"
    robot_md_sha = sha256_file(manifest_path) if manifest_path.is_file() else ""
    if manifest_path.is_file():
        try:
            loaded = load_manifest(manifest_path)
            if organization is None and loaded.data.get("organization"):
                org_name = str(loaded.data["organization"])
            emb_name = loaded.get_embodiment(embodiment or cfg.embodiment).name
        except Exception:
            pass

    env_path = next((p for p in (root / ".robot-gate" / "envelope.json", root / "envelope.json") if p.is_file()), None)
    env_sha = sha256_file(env_path) if env_path is not None else None
    fp = compute_fingerprint(root, [Path(p) for p in cfg.watched_paths])
    hb_doc, _hb_p, _hb_errs = load_hardware_safety_boundary(root)

    md_text, html_text, meta = render_digital_instructions(
        lang=code,
        workspace_name=root.name,
        embodiment=emb_name,
        organization=org_name,
        workspace_fingerprint=fp.digest,
        robot_md_sha256=robot_md_sha,
        envelope_sha256=env_sha,
        hardware_boundary=hb_doc,
    )

    md_path = out_dir / f"DIGITAL_INSTRUCTIONS_{code.upper()}.md"
    html_path = out_dir / f"DIGITAL_INSTRUCTIONS_{code.upper()}.html"
    md_path.write_text(md_text, encoding="utf-8")
    html_path.write_text(html_text, encoding="utf-8")

    return DigitalInstructionsResult(
        output_dir=out_dir,
        md_path=md_path,
        html_path=html_path,
        lang=code,
        metadata=meta,
    )


__all__ = [
    "DIGITAL_INSTRUCTIONS_SCHEMA_VERSION",
    "DigitalInstructionsResult",
    "generate_digital_instructions",
    "render_digital_instructions",
]
