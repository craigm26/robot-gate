"""1-Click ISO 10218:2025 & EU Machinery Regulation (EU) 2023/1230 Compliance Dossier Generator.

Inspects a `robot-gate` workspace offline and produces a self-contained, tamper-evident
compliance bundle for notified bodies, EHS officers, and insurance underwriters:
  - `compliance_manifest.json` — RFC 8785 JCS canonical SHA-256 digest (`robot_gate.audit.sha256_canonical`)
    with clause-by-clause readiness mapping for:
      * ISO 10218-1:2025 Clause 5.1.16 & ISO 10218-2:2025 Clause 5.2.16 (Safety Cybersecurity)
      * EU Machinery Regulation (EU) 2023/1230 (effective January 20, 2027)
      * ISO 13850 & ISO 13849-1:2023 Mandatory Hardware Boundary Attestation (zero PL/SIL credit)
  - `compliance_dossier.html`  — Warm Workshop printable HTML audit report (zero external CDN deps)
  - `graft-compliance-pack.zip` — Offline-verifiable ZIP bundling manifest, HTML dossier, and hashed
    snapshots of workspace evidence artifacts (strictly excluding ALL private keys).

Offline verification via `verify_compliance_pack(zip_or_dir)` fails closed on any missing,
unexpected, tampered, or private-key-contaminated file.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import html
import json
import os
import re
import time
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import yaml

from . import SAFETY_BOUNDARY_STATEMENT, __version__, pqsig
from .audit import sha256_canonical, verify_audit_chain
from .bounded_bridge import (
    bounded_embodiment_version,
    canonical_json_bytes,
    graft_core_version,
    public_pem_to_jwk,
    rust_kernel_active,
    validate_envelope_doc,
    verify_envelope_signature,
)
from .ai_act import build_ai_system_card, render_ai_oversight_summary_md
from .changes import CHANGES_DIR, GENESIS, record_sha256, summarize_change_history
from .cra_sbom import generate_cyclonedx_sbom, generate_openvex_doc, generate_spdx_sbom
from .digital_instructions import render_digital_instructions
from .eu_compliance import (
    EU_PROFILE_NAME,
    HARDWARE_BOUNDARY_FILENAME,
    SUPPORTED_PACK_LANGUAGES,
    build_annex_iv_index,
    build_annex_v_doc_draft,
    build_annex_v_doi_draft,
    build_hardware_safety_boundary_template,
    build_iso12100_risk_register,
    find_hardware_boundary_placeholders,
    load_hardware_safety_boundary,
    render_annex_iv_checklist_md,
    render_executive_summary_md,
    scan_workspace_privacy,
)
from .fingerprint import compute_fingerprint, sha256_file
from .gate import GateConfig, GateReceipt, verify_receipt_signature
from .manifest import load_manifest, verify_manifest_signature
from .passport import (
    PASSPORT_FILENAME,
    PASSPORT_LINEAGE_REL_PATH,
    VERIFY_OFFLINE_FILENAME,
    build_cell_passport,
    load_passport_lineage,
    render_verify_offline_card,
    save_passport_lineage,
    sign_cell_passport,
    verify_cell_passport,
)
from .trust import TRUST_POLICIES, TrustLevel

COMPLIANCE_SCHEMA_VERSION = "1.0.0"
DEFAULT_ZIP_FILENAME = "graft-compliance-pack.zip"

ISO_13850_HARDWARE_BOUNDARY_ATTESTATION = (
    "MANDATORY HARDWARE SAFETY BOUNDARY (ISO 13850 / ISO 13849-1:2023 / ANSI R15.06-2025 / ISO 12100): "
    "Graft Robotics (`robot-gate`, `robot-md-gateway`, and `graft-core`) is strictly a deterministic "
    "software pre-flight boundary, CI regression gate, and offline-verifiable audit layer. "
    "It claims ZERO Performance Level (PL) and ZERO Safety Integrity Level (SIL) risk-reduction credit. "
    "Hardwired ISO 13850 emergency stops, ISO 13849-1:2023 safety relays/contactors, physical guarding, "
    "and an application-specific ANSI/A3 R15.06-2025 & ISO 12100 risk assessment remain mandatory for "
    "every deployed robot cell."
)

_PRIVATE_KEY_MARKERS: tuple[bytes, ...] = (
    b"-----BEGIN PRIVATE KEY-----",
    b"-----BEGIN ENCRYPTED PRIVATE KEY-----",
    b"-----BEGIN RSA PRIVATE KEY-----",
    b"-----BEGIN EC PRIVATE KEY-----",
    b"-----BEGIN DSA PRIVATE KEY-----",
    b"-----BEGIN OPENSSH PRIVATE KEY-----",
    b"-----BEGIN PGP PRIVATE KEY BLOCK-----",
)

_PRIVATE_KEY_NAME_RE = re.compile(
    r"(?:^|[._/-])(private|privkey|secret)(?:[._/-]|$)|\.(?:key|key\.pem|key\.json|p12|pfx|jks)$|^id_(?:ed25519|rsa|ecdsa)$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class CompliancePackResult:
    output_dir: Path
    manifest_path: Path
    dossier_html_path: Path
    zip_path: Path
    manifest_sha256: str
    overall_status: str
    readiness_score_pct: int
    evidence_count: int
    manifest: dict[str, Any]
    passport_path: Path | None = None
    verify_card_path: Path | None = None
    passport_sha256: str | None = None
    profile: str | None = None
    eu_artifacts: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "output_dir": str(self.output_dir),
            "manifest_path": str(self.manifest_path),
            "dossier_html_path": str(self.dossier_html_path),
            "zip_path": str(self.zip_path),
            "manifest_sha256": self.manifest_sha256,
            "overall_status": self.overall_status,
            "readiness_score_pct": self.readiness_score_pct,
            "evidence_count": self.evidence_count,
            "passport_path": str(self.passport_path) if self.passport_path is not None else None,
            "verify_card_path": str(self.verify_card_path) if self.verify_card_path is not None else None,
            "passport_sha256": self.passport_sha256,
            "profile": self.profile,
            "eu_artifacts": dict(self.eu_artifacts),
            "clauses": {
                k: {
                    "standard": v.get("standard"),
                    "status": v.get("status"),
                }
                for k, v in self.manifest.get("clauses", {}).items()
            },
        }


@dataclass(frozen=True)
class ComplianceVerifyResult:
    valid: bool
    target: str
    manifest_sha256: str | None
    files_verified: int
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    passport_verified: bool | None = None
    passport_sha256: str | None = None
    change_chain_verified: bool | None = None
    change_records_verified: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _is_private_key_name(rel_posix: str) -> bool:
    lower = rel_posix.lower()
    name = Path(rel_posix).name.lower()
    if lower.endswith(".pem"):
        # Never bundle ANY .pem private key (and exclude all .pem files from evidence bundles)
        if "private" in name or name.endswith(".key.pem") or "priv" in name:
            return True
    if _PRIVATE_KEY_NAME_RE.search(name):
        return True
    return False


def _contains_private_key_material(raw: bytes) -> bool:
    for marker in _PRIVATE_KEY_MARKERS:
        if marker in raw:
            return True
    # Detect an OKP JWK with private scalar "d", or a hybrid key file (ed25519.sec / ml_dsa.seed)
    if (b'"crv"' in raw and b'"Ed25519"' in raw and b'"d"' in raw) or (
        b'"sec"' in raw or b'"seed"' in raw or pqsig.KEY_KIND_PRIVATE.encode() in raw
    ):
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception:
            # Unparseable JSON that names private key members is treated as private (fail closed).
            return pqsig.KEY_KIND_PRIVATE.encode() in raw
        if pqsig.looks_like_private_key_json(parsed):
            return True
    return False


def _is_prohibited_key_artifact(rel_posix: str, raw: bytes | None = None) -> bool:
    """Return True if a file is a private key or any .pem key file that must never enter the ZIP."""
    if rel_posix.lower().endswith(".pem"):
        return True
    if _is_private_key_name(rel_posix):
        return True
    if raw is not None and _contains_private_key_material(raw):
        return True
    return False


def _find_public_key(root: Path, cfg: GateConfig) -> Path | None:
    candidates: list[Path] = []
    if cfg.public_key_path:
        candidates.append(root / cfg.public_key_path)
    candidates.extend(
        [
            root / ".robot-gate" / "keys" / "robot_gate.pub.json",
            root / ".robot-gate" / "keys" / "robot_gate.pub.pem",
            root / ".robot-gate" / "keys" / "ed25519_public.pem",
            root / "keys" / "ed25519_public.pem",
            root / "ed25519_public.pem",
        ]
    )
    for cand in candidates:
        if cand.is_file():
            try:
                raw = cand.read_bytes()
                if not _contains_private_key_material(raw):
                    return cand
            except OSError:
                continue
    return None


def _find_private_key(
    root: Path,
    cfg: GateConfig,
    expected_pub_jwk: dict[str, str] | None = None,
) -> Path | None:
    """Locate the cell's signing key (pqc-hybrid-v1 JSON or legacy PEM) for GRAFT_CELL_PASSPORT.json
    (never bundled!)."""
    from .bounded_bridge import private_pem_to_jwk

    candidates: list[Path] = []
    env_key = (os.environ.get("GRAFT_SIGNING_KEY_PATH") or "").strip()
    if env_key:
        candidates.append(Path(env_key).expanduser().resolve())
    if cfg.private_key_path:
        candidates.append(root / cfg.private_key_path)
    candidates.extend(
        [
            root / ".robot-gate" / "keys" / "robot_gate.key.json",
            root / ".robot-gate" / "keys" / "robot_gate.key.pem",
            root / ".robot-gate" / "keys" / "ed25519_private.pem",
            root / "keys" / "ed25519_private.pem",
        ]
    )
    seen: set[Path] = set()
    for cand in candidates:
        try:
            resolved = cand.resolve()
        except OSError:
            continue
        if resolved in seen or not resolved.is_file():
            continue
        seen.add(resolved)
        try:
            priv_jwk = private_pem_to_jwk(resolved)
        except Exception:
            continue
        if expected_pub_jwk is not None and priv_jwk.get("x") != expected_pub_jwk.get("x"):
            continue
        return resolved
    return None


def _compute_sensor_fabric_manifest_sha256(manifest_data: dict[str, Any] | None) -> str | None:
    """Compute SensorFabric canonical SHA-256 when `ROBOT.md` declares `sensors:`."""
    if not isinstance(manifest_data, dict):
        return None
    raw_sensors = manifest_data.get("sensors")
    if not raw_sensors:
        return None
    try:
        from .sensor_fabric import SensorFabric, SensorSpec

        fabric = SensorFabric()
        entries = (
            list(raw_sensors)
            if isinstance(raw_sensors, list)
            else (list(raw_sensors.values()) if isinstance(raw_sensors, dict) else [])
        )
        registered = 0
        for item in entries:
            if isinstance(item, dict):
                fabric.register_sensor(SensorSpec.from_dict(item))
                registered += 1
        return fabric.manifest_sha256() if registered > 0 else None
    except Exception:
        return None


def _count_excluded_private_keys(root: Path) -> int:
    count = 0
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        if any(part in {"__pycache__", ".git", ".venv", "compliance_pack"} for part in p.parts):
            continue
        rel = p.resolve().relative_to(root).as_posix()
        if _is_private_key_name(rel):
            count += 1
            continue
        if p.suffix.lower() in {".pem", ".key", ".json", ".yaml", ".yml", ".txt"}:
            try:
                if p.stat().st_size <= 256_000 and _contains_private_key_material(p.read_bytes()):
                    count += 1
            except OSError:
                continue
    return count


def _collect_evidence_candidates(
    root: Path,
    cfg: GateConfig,
) -> tuple[list[tuple[Path, str, str]], int]:
    """Collect (abs_path, workspace_rel_posix, category) for compliance evidence.

    Strictly excludes any private key or `.pem` file. Returns `(items, excluded_key_count)`.
    """
    seen_rel: set[str] = set()
    items: list[tuple[Path, str, str]] = []
    excluded_keys = 0

    def _add(path: Path, category: str) -> None:
        nonlocal excluded_keys
        if not path.is_file():
            return
        try:
            rel = path.resolve().relative_to(root).as_posix()
        except ValueError:
            return
        if rel in seen_rel:
            return
        try:
            raw = path.read_bytes()
        except OSError:
            return
        if _is_prohibited_key_artifact(rel, raw):
            excluded_keys += 1
            return
        seen_rel.add(rel)
        items.append((path.resolve(), rel, category))

    # Core workspace files
    _add(root / cfg.manifest_path, "manifest")
    _add(root / "gate.yaml", "gate_config")
    _add(root / "envelope.json", "envelope")
    _add(root / ".robot-gate" / "envelope.json", "envelope")
    _add(root / cfg.hardware_profile_path, "hardware_profile")
    _add(root / ".robot-gate" / "hardware_profile.json", "hardware_profile")
    _add(root / "hardware_profile.json", "hardware_profile")
    _add(root / cfg.receipt_path, "gate_receipt")
    _add(root / ".robot-gate" / "gate_receipt.json", "gate_receipt")
    _add(root / ".robot-gate" / "trust_ladder.json", "trust_ladder")
    _add(root / ".robot-gate" / "trust_state.json", "trust_ladder")
    _add(root / ".robot-gate" / "trusted_peers.json", "interop_peers")
    _add(root / cfg.audit_path, "audit_log")
    _add(root / ".robot-gate" / "audit_log.jsonl", "audit_log")
    _add(root / "datums.yaml", "calibration")
    _add(root / "skill_pack.yaml", "skill_pack")
    _add(root / cfg.foreseen_path, "foreseen_changes")
    _add(root / cfg.behaviour_path, "behaviour")
    _add(root / HARDWARE_BOUNDARY_FILENAME, "hardware_safety_boundary")
    _add(root / ".robot-gate" / HARDWARE_BOUNDARY_FILENAME, "hardware_safety_boundary")

    # Change Check M4 chain (.robot-gate/changes/<seq>.json and <seq>.state.json)
    changes_dir = root / CHANGES_DIR
    if changes_dir.is_dir():
        for child in sorted(changes_dir.glob("*.json")):
            if child.is_file():
                cat = "change_state" if child.name.endswith(".state.json") else "change_record"
                _add(child, cat)

    # Skills (*.yaml / *.yml)
    skills_dir = root / "skills"
    if skills_dir.is_dir():
        for child in sorted(skills_dir.rglob("*")):
            if child.is_file() and "__pycache__" not in child.parts:
                if child.suffix.lower() in {".yaml", ".yml", ".json"}:
                    _add(child, "skill")
                elif _is_prohibited_key_artifact(child.resolve().relative_to(root).as_posix()):
                    excluded_keys += 1

    # Policies (*.yaml / *.yml / *.json)
    policies_dir = root / "policies"
    if policies_dir.is_dir():
        for child in sorted(policies_dir.rglob("*")):
            if child.is_file() and "__pycache__" not in child.parts:
                if child.suffix.lower() in {".yaml", ".yml", ".json"}:
                    _add(child, "policy")
                elif _is_prohibited_key_artifact(child.resolve().relative_to(root).as_posix()):
                    excluded_keys += 1

    # Also count any private keys present anywhere in workspace (e.g. .robot-gate/keys/ or root)
    workspace_priv_count = _count_excluded_private_keys(root)
    return items, max(excluded_keys, workspace_priv_count)


def _verify_trust_ladder_file(trust_path: Path) -> dict[str, Any]:
    if not trust_path.is_file():
        return {
            "present": False,
            "path": None,
            "chain_valid": False,
            "head_sha256": None,
            "robots": {},
            "history_count": 0,
            "error": "trust_ladder.json not found",
        }
    try:
        raw = json.loads(trust_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return {
            "present": True,
            "path": trust_path.name,
            "chain_valid": False,
            "head_sha256": None,
            "robots": {},
            "history_count": 0,
            "error": f"invalid JSON: {exc}",
        }

    history = list(raw.get("history", []))
    chain_valid = True
    chain_error: str | None = None
    computed_head = ""
    if history:
        # Support both Python snake_case (prev_sha256 / sha256) and Plugin camelCase
        # (graft.trust_ladder/0.2: prevHash / entryHash) hash chains.
        is_camel = "entryHash" in history[0] and "sha256" not in history[0]
        prev_key = "prevHash" if is_camel else "prev_sha256"
        hash_key = "entryHash" if is_camel else "sha256"
        prev = str(history[0].get(prev_key, "0" * 64))
        for idx, entry in enumerate(history):
            if str(entry.get(prev_key)) != prev:
                chain_valid = False
                chain_error = f"history[{idx}] broken {prev_key} link"
                break
            body = {k: v for k, v in entry.items() if k != hash_key}
            expected_raw = sha256_canonical(body)
            expected = expected_raw.removeprefix("sha256:") if is_camel else expected_raw
            if str(entry.get(hash_key)) != expected:
                chain_valid = False
                chain_error = f"history[{idx}] {hash_key} mismatch"
                break
            prev = expected
        computed_head = prev
        if chain_valid and raw.get("head_sha256") and str(raw.get("head_sha256")) != prev:
            chain_valid = False
            chain_error = "head_sha256 does not match final history entry"

    robots_out: dict[str, Any] = {}
    for rid, rec in (raw.get("robots") or {}).items():
        lvl_int = int(rec.get("level", 0))
        lvl = TrustLevel(lvl_int)
        pol = TRUST_POLICIES[lvl]
        robots_out[str(rid)] = {
            "level": lvl_int,
            "level_name": lvl.name,
            "label": pol.label,
            "speed_scale": pol.speed_scale,
            "force_scale": pol.force_scale,
            "requires_hitl": pol.requires_hitl_approval,
            "clean_runs_at_level": int(rec.get("clean_runs_at_level", 0)),
            "total_verified_runs": int(rec.get("total_verified_runs", 0)),
            "demotions": int(rec.get("demotions", 0)),
            "unlocked_skills": list(rec.get("unlocked_skills", [])),
            "last_event": str(rec.get("last_event", "")),
        }

    if not robots_out and ("levelNumber" in raw or "level" in raw):
        lvl_num_raw = raw.get("levelNumber")
        if lvl_num_raw is None:
            lvl_str = str(raw.get("level", "L0_OBSERVE")).upper()
            lvl_map = {"L0_OBSERVE": 0, "L1_ATOMIC": 1, "L2_SUPERVISED": 2, "L3_FROZEN": 3}
            lvl_num_raw = lvl_map.get(lvl_str, 0)
        lvl_int = int(lvl_num_raw)
        lvl = TrustLevel(lvl_int)
        pol = TRUST_POLICIES[lvl]
        robots_out["default"] = {
            "level": lvl_int,
            "level_name": lvl.name,
            "label": pol.label,
            "speed_scale": pol.speed_scale,
            "force_scale": pol.force_scale,
            "requires_hitl": pol.requires_hitl_approval,
            "clean_runs_at_level": int(raw.get("cleanRuns", 0)),
            "total_verified_runs": int(raw.get("cleanRuns", 0)),
            "demotions": 0,
            "unlocked_skills": [],
            "last_event": str(history[-1].get("reason", "")) if history else "",
        }

    return {
        "present": True,
        "chain_valid": chain_valid,
        "head_sha256": str(raw.get("head_sha256") or computed_head),
        "robots": robots_out,
        "history_count": len(history),
        "error": chain_error,
    }


def _inspect_skills(root: Path, evidence_items: list[tuple[Path, str, str]]) -> list[dict[str, Any]]:
    skills_out: list[dict[str, Any]] = []
    for abs_p, rel, cat in evidence_items:
        if cat != "skill":
            continue
        skill_name = abs_p.stem
        step_count = 0
        frozen_l3 = skill_name.lower().startswith("l3_") or "autonomous" in skill_name.lower() or "shift" in skill_name.lower()
        pack_id: str | None = None
        try:
            doc = yaml.safe_load(abs_p.read_text(encoding="utf-8"))
            if isinstance(doc, dict):
                skill_name = str(doc.get("skill") or doc.get("name") or skill_name)
                pack_id = str(doc["pack_id"]) if doc.get("pack_id") else None
                steps = doc.get("steps")
                if isinstance(steps, list):
                    step_count = len(steps)
                if str(doc.get("trust_level", "")).upper().startswith("L3") or doc.get("frozen") is True:
                    frozen_l3 = True
        except Exception:
            pass
        skills_out.append(
            {
                "path": rel,
                "skill_name": skill_name,
                "pack_id": pack_id,
                "step_count": step_count,
                "frozen_l3_candidate": frozen_l3,
                "sha256": sha256_file(abs_p),
            }
        )
    return skills_out


def _read_recent_audit_events(audit_path: Path, limit: int = 12) -> list[dict[str, Any]]:
    if not audit_path.is_file():
        return []
    records: list[dict[str, Any]] = []
    for line in audit_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
            records.append(
                {
                    "ts": rec.get("ts"),
                    "event": rec.get("event"),
                    "decision": rec.get("decision"),
                    "hash": str(rec.get("hash", ""))[:16],
                    "details": rec.get("details", {}),
                }
            )
        except json.JSONDecodeError:
            break
    return records[-limit:]


_OVERALL_STATUS_LABELS = {
    "READY": "ALL SOFTWARE CHECKS PASS",
    "NEEDS_ATTENTION": "NEEDS ATTENTION",
    "NON_COMPLIANT": "SOFTWARE CHECKS FAILING",
}


def overall_status_label(status: str) -> str:
    """Words shown to people for `overall_status`; the JSON value is unchanged."""
    return _OVERALL_STATUS_LABELS.get(str(status), str(status))


def _badge_class(status: str) -> str:
    s = status.upper()
    if s in {"PASS", "READY", "VALID", "ATTESTED", "VERIFIED", "INTACT", "INSIDE", "CONFIRMED", "BASELINE"}:
        return "badge-pass"
    if s in {"PARTIAL", "NEEDS_ATTENTION", "WARN", "SIM_OK", "REVIEW", "DRAFT_TEMPLATE"} or s.startswith("NOT_MEASURED"):
        return "badge-warn"
    return "badge-fail"


def explain_incomplete_controls(manifest: dict[str, Any]) -> list[tuple[str, str, str]]:
    """Return `(control_name, status, 1-line explanation)` for every PARTIAL or FAIL control."""
    clauses = manifest.get("clauses") or {}
    iso_ctrl = (clauses.get("iso_10218_2025_cybersecurity") or {}).get("controls") or {}
    eu_ctrl = (clauses.get("eu_2023_1230_machinery_regulation") or {}).get("controls") or {}
    out: list[tuple[str, str, str]] = []

    def _add(name: str, ctrl: dict[str, Any], reason: str) -> None:
        st = str(ctrl.get("status", "UNKNOWN")).upper()
        if st in {"PARTIAL", "FAIL"}:
            out.append((name, st, reason))

    sig = iso_ctrl.get("ed25519_manifest_signature") or {}
    if str(sig.get("status", "")).upper() in {"PARTIAL", "FAIL"}:
        if not sig.get("manifest_loaded"):
            _add("ed25519_manifest_signature", sig, "ROBOT.md missing or unreadable — run 'robot-gate init --sign'")
        else:
            _add(
                "ed25519_manifest_signature",
                sig,
                f"ROBOT.md signature not verified ({sig.get('reason', 'unsigned')}); run 'robot-gate init --sign'",
            )

    sbom = iso_ctrl.get("software_sbom_sha256_inventory") or {}
    if str(sbom.get("status", "")).upper() in {"PARTIAL", "FAIL"}:
        _add(
            "software_sbom_sha256_inventory",
            sbom,
            "Fewer than 2 hashed workspace artifacts found — scaffold ROBOT.md, gate.yaml, and skills/",
        )

    audit_c = iso_ctrl.get("tamper_evident_audit_chain") or {}
    if str(audit_c.get("status", "")).upper() in {"PARTIAL", "FAIL"}:
        if not audit_c.get("valid"):
            _add(
                "tamper_evident_audit_chain",
                audit_c,
                f"audit_log.jsonl hash chain invalid ({audit_c.get('error', 'tampered')}) — inspect with 'robot-gate verify-audit'",
            )
        else:
            _add(
                "tamper_evident_audit_chain",
                audit_c,
                "No audit_log.jsonl records yet — run 'robot-gate check --sim-only' to initialize ledger",
            )

    latch = iso_ctrl.get("hard_receipt_latch") or {}
    if str(latch.get("status", "")).upper() in {"PARTIAL", "FAIL"}:
        if not latch.get("present"):
            _add("hard_receipt_latch", latch, "No gate_receipt.json found — run 'robot-gate check --sim-only' (or '--live')")
        elif not latch.get("signature_verified"):
            _add(
                "hard_receipt_latch",
                latch,
                f"Receipt signature invalid ({latch.get('signature_reason', 'unverified')}) — re-run 'robot-gate check'",
            )
        elif not (latch.get("passed") or latch.get("sim_only_passed")):
            _add("hard_receipt_latch", latch, "Latest gate receipt has failing stage(s) — run 'robot-gate why' for details")
        else:
            _add("hard_receipt_latch", latch, "Workspace modified since last receipt — re-run 'robot-gate check' to re-latch")

    env_c = iso_ctrl.get("envelope_provenance") or {}
    if str(env_c.get("status", "")).upper() in {"PARTIAL", "FAIL"}:
        if not env_c.get("present"):
            _add("envelope_provenance", env_c, "envelope.json missing — run 'robot-gate check --sim-only' to export Envelope 0.2")
        elif not env_c.get("schema_valid"):
            _add("envelope_provenance", env_c, f"envelope.json failed schema validation ({env_c.get('note', '')})")
        else:
            _add("envelope_provenance", env_c, "envelope.json is unsigned; configure a signing key and re-run 'robot-gate check'")

    annex = eu_ctrl.get("annex_iii_software_traceability") or {}
    if str(annex.get("status", "")).upper() in {"PARTIAL", "FAIL"}:
        missing_parts: list[str] = []
        if not annex.get("manifest_present"):
            missing_parts.append("ROBOT.md")
        if not annex.get("envelope_present"):
            missing_parts.append("envelope.json")
        if not annex.get("hardware_profile_present"):
            missing_parts.append("hardware_profile.json")
        if not annex.get("receipt_present"):
            missing_parts.append("gate_receipt.json")
        if not annex.get("audit_chain_valid"):
            missing_parts.append("valid audit_log.jsonl")
        _add(
            "annex_iii_software_traceability",
            annex,
            f"Missing software traceability file(s): {', '.join(missing_parts) or 'incomplete workspace'}",
        )

    ai_b = eu_ctrl.get("ai_self_evolving_behavior_bounding") or {}
    if str(ai_b.get("status", "")).upper() in {"PARTIAL", "FAIL"}:
        reasons: list[str] = []
        if not ai_b.get("trust_ladder_present"):
            reasons.append("trust_ladder.json missing")
        elif not ai_b.get("trust_chain_valid"):
            reasons.append("trust_ladder.json hash chain invalid")
        if int(ai_b.get("skills_count", 0)) == 0:
            reasons.append("no bounded YAML skill files under skills/ (add e.g. skills/<task>.yaml)")
        _add(
            "ai_self_evolving_behavior_bounding",
            ai_b,
            "; ".join(reasons) or "ROBOT.md manifest missing",
        )

    mod = eu_ctrl.get("substantial_modification_change_control") or {}
    if str(mod.get("status", "")).upper() in {"PARTIAL", "FAIL"}:
        if mod.get("requires_re_verification"):
            _add(
                "substantial_modification_change_control",
                mod,
                "Workspace changed or unverified since last receipt — re-run 'robot-gate check' to re-latch",
            )
        else:
            _add(
                "substantial_modification_change_control",
                mod,
                "Audit chain or gate receipt missing — run 'robot-gate check --sim-only'",
            )

    return out


def _render_compliance_dossier_html(manifest: dict[str, Any]) -> str:
    """Render a Warm Workshop printable HTML audit report with ZERO external CDN dependencies."""
    e = html.escape
    ws = manifest["workspace"]
    gen = manifest["generator"]
    clauses = manifest["clauses"]
    iso = clauses["iso_10218_2025_cybersecurity"]
    eu = clauses["eu_2023_1230_machinery_regulation"]
    hw = clauses["iso_13850_13849_hardware_boundary"]
    sec = manifest["security_exclusions"]

    iso_ctrl = iso["controls"]
    eu_ctrl = eu["controls"]
    sig = iso_ctrl["ed25519_manifest_signature"]
    latch = iso_ctrl["hard_receipt_latch"]
    audit_c = iso_ctrl["tamper_evident_audit_chain"]
    env_c = iso_ctrl["envelope_provenance"]
    sbom = iso_ctrl["software_sbom_sha256_inventory"]
    annex = eu_ctrl["annex_iii_software_traceability"]
    ai_b = eu_ctrl["ai_self_evolving_behavior_bounding"]
    mod = eu_ctrl["substantial_modification_change_control"]

    # Build 4-stage gate table rows
    stage_rows = ""
    for st in latch.get("stages_summary") or []:
        raw_status = str(st.get("status") or ("PASS" if st.get("passed") else "FAIL")).upper()
        st_label = "NOT_MEASURED (sim_only)" if raw_status == "NOT_MEASURED" else raw_status
        stage_rows += (
            f"<tr>"
            f"<td><code>{e(str(st.get('name', '')))}</code></td>"
            f"<td><span class='badge {_badge_class(raw_status)}'>{e(st_label)}</span></td>"
            f"<td>{e(str(st.get('summary', '')))}</td>"
            f"</tr>"
        )
    if not stage_rows:
        stage_rows = "<tr><td colspan='3' class='muted'>No signed gate_receipt.json stages recorded yet. Run <code>robot-gate check --sim-only</code>.</td></tr>"

    # Build SBOM rows
    sbom_rows = ""
    for item in sbom.get("items") or []:
        sbom_rows += (
            f"<tr>"
            f"<td><code>{e(str(item['path']))}</code></td>"
            f"<td><span class='pill'>{e(str(item['category']))}</span></td>"
            f"<td class='mono'>{e(str(item['sha256']))}</td>"
            f"<td class='num'>{int(item['size_bytes']):,} B</td>"
            f"</tr>"
        )
    if not sbom_rows:
        sbom_rows = "<tr><td colspan='4' class='muted'>No workspace artifacts found.</td></tr>"

    # Build Trust Ladder robot rows
    trust_rows = ""
    for rid, rinfo in (ai_b.get("robots") or {}).items():
        trust_rows += (
            f"<tr>"
            f"<td><code>{e(str(rid))}</code></td>"
            f"<td><strong>{e(str(rinfo.get('label', rinfo.get('level_name', ''))))}</strong></td>"
            f"<td class='num'>{int(round(float(rinfo.get('speed_scale', 0.0)) * 100))}% / {int(round(float(rinfo.get('force_scale', 0.0)) * 100))}%</td>"
            f"<td>{'Required' if rinfo.get('requires_hitl') else 'Frozen L3'}</td>"
            f"<td class='num'>{int(rinfo.get('total_verified_runs', 0))} ({int(rinfo.get('demotions', 0))} demotions)</td>"
            f"</tr>"
        )
    if not trust_rows:
        trust_rows = "<tr><td colspan='5' class='muted'>No trust_ladder.json records present (defaults fail-closed to L0_OBSERVE).</td></tr>"

    # Build Frozen / YAML skills rows
    skill_rows = ""
    for sk in ai_b.get("frozen_skills") or []:
        tier_label = "L3 Frozen Candidate" if sk.get("frozen_l3_candidate") else "Bounded YAML Skill"
        skill_rows += (
            f"<tr>"
            f"<td><code>{e(str(sk['path']))}</code></td>"
            f"<td>{e(str(sk['skill_name']))}</td>"
            f"<td><span class='pill'>{e(tier_label)}</span></td>"
            f"<td class='num'>{int(sk.get('step_count', 0))}</td>"
            f"<td class='mono'>{e(str(sk['sha256'])[:24])}…</td>"
            f"</tr>"
        )
    if not skill_rows:
        skill_rows = "<tr><td colspan='5' class='muted'>No YAML skills found under <code>skills/</code>.</td></tr>"

    # Build Change-Control audit rows
    change_rows = ""
    for ev in mod.get("recent_audit_events") or []:
        dec = str(ev.get("decision", ""))
        change_rows += (
            f"<tr>"
            f"<td class='mono'>{e(str(ev.get('ts', '')))}</td>"
            f"<td><code>{e(str(ev.get('event', '')))}</code></td>"
            f"<td><span class='badge {_badge_class(dec)}'>{e(dec)}</span></td>"
            f"<td class='mono'>{e(str(ev.get('hash', '')))}...</td>"
            f"</tr>"
        )
    if not change_rows:
        change_rows = "<tr><td colspan='4' class='muted'>No audit_log.jsonl events recorded yet.</td></tr>"

    # Build factual Change History rows (Change Check M4)
    ch_hist = manifest.get("change_history") or {}
    ch_records = ch_hist.get("records") or []
    ch_chain_valid = bool(ch_hist.get("chain_valid", True))
    ch_chain_label = "INTACT" if (ch_records and ch_chain_valid) else ("NO RECORDS" if not ch_records else "BROKEN")
    ch_chain_badge = "badge-pass" if (ch_records and ch_chain_valid) else ("badge-warn" if not ch_records else "badge-fail")
    ch_foreseen_sha = str(ch_hist.get("foreseen_changes_sha256") or "none")
    ch_foreseen_meta = ch_hist.get("foreseen") or {}
    ch_declared_by = str(ch_foreseen_meta.get("declared_by") or "not declared")
    ch_declared_ref = str(ch_foreseen_meta.get("risk_assessment_ref") or "none")
    ch_history_rows = ""
    for rec in ch_records:
        verdict = str(rec.get("verdict") or "unknown")
        actor = str(rec.get("confirmed_by") or rec.get("rejected_by") or rec.get("approver_id") or "-")
        if rec.get("signed_with"):
            actor = f"{actor} ({rec['signed_with']})"
        f_sha = str(rec.get("foreseen_changes_sha256") or "-")
        p_sha = str(rec.get("prev_record_sha256") or "-")
        ch_history_rows += (
            f"<tr>"
            f"<td class='mono'>#{int(rec.get('seq', 0))}</td>"
            f"<td class='mono'>{e(str(rec.get('at', '')))}</td>"
            f"<td><span class='badge {_badge_class(verdict)}'>{e(verdict.upper())}</span></td>"
            f"<td>{e(actor)}</td>"
            f"<td class='mono'>{e(f_sha[:16])}</td>"
            f"<td class='mono'>{e(p_sha[:16])}</td>"
            f"<td>{e(str(rec.get('factual_predicate', '') or rec.get('summary', '')))}</td>"
            f"</tr>"
        )
    if ch_history_rows:
        ch_history_block = (
            '<div class="table-wrap"><table>'
            "<thead><tr><th>Seq</th><th>UTC Timestamp</th><th>Verdict</th><th>Confirmed / Approver</th>"
            "<th>Foreseen SHA-256</th><th>Prev SHA-256</th><th>Factual Predicate</th></tr></thead>"
            f"<tbody>{ch_history_rows}</tbody></table></div>"
        )
    else:
        ch_history_block = (
            "<p class='muted' style='margin:8px 0 0;'>No signed Change Check records found under "
            "<code>.robot-gate/changes/</code>. Run <code>robot-gate change</code> to record a baseline.</p>"
        )

    # The stop means ROBOT.md declares (safety.stop_means), in the words the gate records.
    sm_doc = manifest.get("stop_means") or {}
    sm_html = ""
    if isinstance(sm_doc, dict) and sm_doc.get("sentence"):
        sm_html = (
            "<h3>Stop Means Declared in ROBOT.md</h3>"
            f"<p><strong>{e(str(sm_doc.get('sentence')))}</strong></p>"
            f"<p class='muted'>Kind: <code>{e(str(sm_doc.get('kind')))}</code>. Recorded as a person declared it "
            "(robot-gate stop-means set). Whether it is enough is the manufacturer's or integrator's decision in the "
            "risk assessment; robot-gate does not judge it.</p>"
        )

    # Build Hardware Safety Boundary detail block if present
    hb_doc = manifest.get("hardware_safety_boundary") or {}
    hb_html = ""
    if isinstance(hb_doc, dict) and hb_doc.get("present"):
        hb_plc = hb_doc.get("safety_plc") or {}
        hb_estop = hb_doc.get("estop_circuit") or {}
        hb_fs = hb_doc.get("functional_safety") or {}
        hb_status = str(hb_doc.get("status") or "declared")
        hb_html = (
            f"<h3>Hardware Safety Boundary Declaration "
            f"<span class='badge {_badge_class(hb_status)}'>{e(hb_status.upper())}</span></h3>"
            f"<div class='meta-grid'>"
            f"<div class='kv'><div class='k'>Safety PLC</div><div class='v'>{e(str(hb_plc.get('manufacturer', '')))} {e(str(hb_plc.get('model', '')))}</div></div>"
            f"<div class='kv'><div class='k'>ISO 13850 E-Stop Circuit</div><div class='v'><code>{e(str(hb_estop.get('circuit_id', 'unspecified')))}</code> (Cat {e(str(hb_estop.get('stop_category', '?')))})</div></div>"
            f"<div class='kv'><div class='k'>ISO 13849-1 / SISTEMA</div><div class='v'>{e(str(hb_fs.get('target_pl', 'unspecified')))} / {e(str(hb_fs.get('category', 'unspecified')))}</div>"
            f"<div class='muted' style='font-size:12px;margin-top:4px;'>SISTEMA SHA-256: <code>{e(str(hb_fs.get('sistema_sha256') or 'not supplied')[:24])}</code></div></div>"
            f"<div class='kv'><div class='k'>Graft Software PL/SIL Credit</div><div class='v'><code>{int(hb_doc.get('software_pl_sil_credit', 0))}</code> (non-safety component)</div></div>"
            f"</div>"
        )

    # Build EU 2023/1230 profile artifact listing if present
    eu_art_map = manifest.get("eu_compliance_artifacts") or {}
    eu_art_html = ""
    if isinstance(eu_art_map, dict) and eu_art_map:
        art_rows = ""
        for rel_p, sha_v in sorted(eu_art_map.items()):
            art_rows += f"<tr><td><code>{e(str(rel_p))}</code></td><td class='mono'>{e(str(sha_v))}</td></tr>"
        eu_art_html = (
            "<h3>EU 2023/1230 Structured Pack Artifacts</h3>"
            '<div class="table-wrap"><table>'
            "<thead><tr><th>Bundle Path</th><th>SHA-256 Digest</th></tr></thead>"
            f"<tbody>{art_rows}</tbody></table></div>"
        )

    # Build Integrator checklist items
    checklist_li = "".join(
        f"<li><span class='checkbox'>&#9744;</span> {e(str(item))}</li>"
        for item in hw.get("checklist_for_integrator") or []
    )

    overall_status = str(manifest["overall_status"])
    evidence_status_label = str(
        manifest.get(
            "evidence_status_label",
            "Software Evidence Checks: All Pass" if overall_status == "READY" else "Software Evidence Checks: Incomplete",
        )
    )
    hw_drift_status = str(latch.get("hardware_drift_status") or "UNKNOWN").upper()
    latch_mode_note = (
        " · Stage 2 hardware_drift: NOT_MEASURED (sim_only: run robot-gate check --live before arming)"
        if hw_drift_status == "NOT_MEASURED"
        else ""
    )
    fp_diff = mod.get("fingerprint_diff") or {}
    diff_summary = (
        f"added={len(fp_diff.get('added', []))}, "
        f"changed={len(fp_diff.get('changed', []))}, "
        f"removed={len(fp_diff.get('removed', []))}"
    )

    html_lang = str(manifest.get("lang") or "en").strip().lower()
    if html_lang not in SUPPORTED_PACK_LANGUAGES:
        html_lang = "en"
    _hero_copy = {
        "en": (
            "GRAFT ROBOTICS · OFFLINE-VERIFIABLE EVIDENCE DOSSIER",
            "ISO 10218:2025 &amp; EU (2023/1230) Technical Evidence Report",
            "MANDATORY HARDWARE SAFETY BOUNDARY (ZERO PL/SIL CREDIT CLAIMED):",
        ),
        "de": (
            "GRAFT ROBOTICS · OFFLINE-PRUEFBARES NACHWEISDOSSIER (DE)",
            "ISO 10218:2025 &amp; Maschinenverordnung (EU) 2023/1230: Technischer Nachweisbericht",
            "VERBINDLICHE HARDWARE-SICHERHEITSGRENZE (0 PL/SIL-ANRECHNUNG FUER SOFTWARE):",
        ),
        "fr": (
            "GRAFT ROBOTICS · DOSSIER DE PREUVES VERIFIABLE HORS LIGNE (FR)",
            "ISO 10218:2025 &amp; Reglement Machines (UE) 2023/1230: Rapport de preuves techniques",
            "FRONTIERE DE SECURITE MATERIELLE OBLIGATOIRE (CREDIT 0 PL/SIL POUR LE LOGICIEL):",
        ),
    }
    hero_eyebrow, hero_h1, boundary_heading = _hero_copy[html_lang]

    return f"""<!DOCTYPE html>
<html lang="{e(html_lang)}">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Graft Robotics: Compliance Dossier ({e(str(ws['embodiment']))})</title>
<style>
  :root {{
    --gr-paper: #f5f2eb;
    --gr-card: #fffdf9;
    --gr-sand: #eae4d7;
    --gr-line: #dad2c3;
    --gr-line-strong: #bfb5a3;
    --gr-ink: #181715;
    --gr-ink-soft: #57524a;
    --gr-ink-muted: #847d72;
    --gr-moss: #1f6f4a;
    --gr-moss-soft: #e3f2ea;
    --gr-vermilion: #e85d2a;
    --gr-vermilion-soft: #fdebe4;
    --gr-ochre: #c27803;
    --gr-ochre-soft: #fef3db;
    --gr-cobalt: #2563eb;
    --gr-cobalt-soft: #e8f0fe;
    --gr-font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    --gr-font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  }}
  * {{ box-sizing: border-box; }}
  html {{ overflow-x: hidden; }}
  body {{
    margin: 0;
    padding: 28px 20px 56px;
    background: var(--gr-paper);
    color: var(--gr-ink);
    font-family: var(--gr-font-sans);
    font-size: 14px;
    line-height: 1.55;
    overflow-x: hidden;
    max-width: 100%;
  }}
  .container {{ width: 100%; max-width: 1020px; margin: 0 auto; }}
  header.hero {{
    background: var(--gr-card);
    border: 1px solid var(--gr-line);
    border-top: 4px solid var(--gr-ink);
    border-radius: 14px;
    padding: 24px 28px;
    margin-bottom: 18px;
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    gap: 16px;
  }}
  header.hero > div {{ min-width: 0; max-width: 100%; }}
  .eyebrow {{
    font-family: var(--gr-font-mono);
    font-size: 11px;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--gr-ink-muted);
    margin: 0 0 6px;
  }}
  h1 {{ margin: 0 0 6px; font-size: 24px; line-height: 1.2; overflow-wrap: break-word; }}
  h2 {{
    margin: 0 0 12px;
    font-size: 17px;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    border-bottom: 1px solid var(--gr-line);
    padding-bottom: 8px;
  }}
  h3 {{ margin: 16px 0 8px; font-size: 13px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--gr-ink-soft); }}
  .subtitle {{ margin: 0; color: var(--gr-ink-soft); overflow-wrap: anywhere; }}
  .scorebox {{
    min-width: 210px;
    max-width: 100%;
    background: var(--gr-sand);
    border: 1px solid var(--gr-line-strong);
    border-radius: 10px;
    padding: 14px 16px;
    text-align: right;
  }}
  .score-num {{ font-size: 28px; font-weight: 700; line-height: 1.1; margin: 4px 0; }}
  .boundary-banner {{
    background: var(--gr-vermilion-soft);
    border: 1.5px solid var(--gr-vermilion);
    border-radius: 12px;
    padding: 16px 20px;
    margin-bottom: 18px;
    overflow-wrap: break-word;
  }}
  .boundary-banner strong {{ color: #9a2f0c; }}
  .card {{
    background: var(--gr-card);
    border: 1px solid var(--gr-line);
    border-radius: 14px;
    padding: 20px 24px;
    margin-bottom: 18px;
    break-inside: avoid;
    min-width: 0;
    max-width: 100%;
  }}
  .meta-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(min(210px, 100%), 1fr));
    gap: 10px;
    margin-top: 12px;
  }}
  .kv {{
    background: var(--gr-paper);
    border: 1px solid var(--gr-line);
    border-radius: 8px;
    padding: 10px 12px;
    min-width: 0;
  }}
  .kv .k {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--gr-ink-muted); }}
  .kv .v {{ font-weight: 600; margin-top: 2px; overflow-wrap: anywhere; word-break: break-word; }}
  .badge {{
    display: inline-block;
    padding: 2px 9px;
    border-radius: 999px;
    font-family: var(--gr-font-mono);
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.04em;
    border: 1px solid transparent;
    max-width: 100%;
  }}
  .badge-pass {{ background: var(--gr-moss-soft); color: var(--gr-moss); border-color: #b7dec9; }}
  .badge-warn {{ background: var(--gr-ochre-soft); color: var(--gr-ochre); border-color: #f2d59b; }}
  .badge-fail {{ background: var(--gr-vermilion-soft); color: #b53810; border-color: #f3b59f; }}
  .pill {{
    display: inline-block;
    padding: 1px 7px;
    border-radius: 6px;
    background: var(--gr-sand);
    color: var(--gr-ink-soft);
    font-family: var(--gr-font-mono);
    font-size: 11px;
  }}
  .table-wrap {{
    width: 100%;
    max-width: 100%;
    overflow-x: auto;
    -webkit-overflow-scrolling: touch;
  }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 13px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--gr-line); vertical-align: top; }}
  th {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--gr-ink-muted); background: var(--gr-paper); }}
  td.num {{ text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }}
  pre, code, .mono {{ font-family: var(--gr-font-mono); font-size: 12px; overflow-wrap: anywhere; word-break: break-word; }}
  pre {{ max-width: 100%; overflow-x: auto; }}
  .muted {{ color: var(--gr-ink-muted); }}
  ul.checklist {{ list-style: none; padding: 0; margin: 10px 0 0; }}
  ul.checklist li {{ padding: 6px 0; border-bottom: 1px dashed var(--gr-line); }}
  .checkbox {{ font-family: var(--gr-font-mono); margin-right: 8px; color: var(--gr-vermilion); }}
  .signoff {{
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 16px;
    margin-top: 18px;
  }}
  .signoff-box {{
    border-top: 1px solid var(--gr-ink);
    padding-top: 6px;
    font-size: 12px;
    color: var(--gr-ink-soft);
    min-width: 0;
  }}
  footer {{
    margin-top: 24px;
    font-size: 12px;
    color: var(--gr-ink-muted);
    text-align: center;
  }}
  @media (max-width: 640px) {{
    body {{ padding: 14px 12px 36px; font-size: 13px; }}
    header.hero {{ padding: 16px; flex-direction: column; align-items: stretch; gap: 12px; }}
    .scorebox {{ min-width: 0; width: 100%; text-align: left; }}
    h1 {{ font-size: 20px; }}
    h2 {{ font-size: 15px; gap: 6px; }}
    .card {{ padding: 14px; border-radius: 10px; }}
    .boundary-banner {{ padding: 12px 14px; }}
    .meta-grid {{ grid-template-columns: 1fr; }}
    .signoff {{ grid-template-columns: 1fr; gap: 12px; }}
    th, td {{ padding: 6px 8px; font-size: 12px; }}
  }}
  @media print {{
    body {{ background: #ffffff; padding: 0; }}
    .card, header.hero, .boundary-banner {{ box-shadow: none; }}
    .card {{ break-inside: avoid; }}
    .table-wrap {{ overflow-x: visible; }}
  }}
</style>
</head>
<body>
<div class="container">

  <header class="hero">
    <div>
      <p class="eyebrow">{hero_eyebrow}</p>
      <h1>{hero_h1}</h1>
      <p class="subtitle">
        Workspace: <code>{e(str(ws['name']))}</code> ·
        Embodiment: <strong>{e(str(ws['embodiment']))}</strong> ·
        Organization: <strong>{e(str(ws['organization']))}</strong>
      </p>
      <p class="subtitle muted" style="margin-top:6px;">
        Generated UTC: <code>{e(str(manifest['generated_at_utc']))}</code> ·
        Generator: <code>robot-gate {e(str(gen['version']))}</code> (<code>bounded-embodiment {e(str(gen['bounded_embodiment_version']))}</code>)
      </p>
    </div>
    <div class="scorebox">
      <div class="eyebrow" style="margin:0;">{e(evidence_status_label)}</div>
      <span class="badge {_badge_class(overall_status)}" data-status="{e(overall_status)}">{e(overall_status_label(overall_status))}</span>
      <div class="muted" style="font-size:11px;margin-top:6px;">FP: <code>{e(str(ws['fingerprint'])[:16])}…</code></div>
    </div>
  </header>

  <section class="boundary-banner" aria-label="Mandatory ISO 13850 and ISO 13849-1 Hardware Boundary">
    <strong>{boundary_heading}</strong>
    <p style="margin:6px 0 0;">{e(ISO_13850_HARDWARE_BOUNDARY_ATTESTATION)}</p>
  </section>

  <section class="card">
    <h2>
      <span>1. {e(str(iso['standard']))}: Safety Cybersecurity</span>
      <span class="badge {_badge_class(str(iso['status']))}">{e(str(iso['status']))}</span>
    </h2>
    <div class="meta-grid">
      <div class="kv">
        <div class="k">Manifest Signature (ML-DSA-65 + Ed25519)</div>
        <div class="v"><span class="badge {_badge_class(str(sig['status']))}">{e(str(sig['status']))}</span> · kid=<code>{e(str(sig.get('kid') or 'none'))}</code></div>
        <div class="muted" style="font-size:12px;margin-top:4px;">{e(str(sig.get('reason', '')))}</div>
      </div>
      <div class="kv">
        <div class="k">Hard Receipt Latch</div>
        <div class="v"><span class="badge {_badge_class(str(latch['status']))}">{e(str(latch['status']))}</span> · alg=<code>{e(str(latch.get('signature_alg') or 'none'))}</code></div>
        <div class="muted" style="font-size:12px;margin-top:4px;">Live fingerprint match: <strong>{e('YES' if latch.get('fingerprint_matches_live_workspace') else 'NO')}</strong> · {e(str(latch.get('signature_reason', '')))}{e(latch_mode_note)}</div>
      </div>
      <div class="kv">
        <div class="k">Tamper-Evident Audit Chain</div>
        <div class="v"><span class="badge {_badge_class(str(audit_c['status']))}">{e(str(audit_c['status']))}</span> · {int(audit_c.get('record_count', 0))} records</div>
        <div class="muted" style="font-size:12px;margin-top:4px;">Head: <code>{e(str(audit_c.get('head_hash', ''))[:16])}…</code></div>
      </div>
      <div class="kv">
        <div class="k">Envelope 0.2 Provenance</div>
        <div class="v"><span class="badge {_badge_class(str(env_c['status']))}">{e(str(env_c['status']))}</span></div>
        <div class="muted" style="font-size:12px;margin-top:4px;">{e(str(env_c.get('note', '')))}</div>
      </div>
    </div>

    <h3>4-Stage Pre-Flight Gate Receipt Evidence</h3>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Stage</th><th>Status</th><th>Summary</th></tr></thead>
        <tbody>{stage_rows}</tbody>
      </table>
    </div>

    <h3>Software, Skill &amp; Policy SHA-256 Inventory (SBOM)</h3>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Workspace Artifact</th><th>Category</th><th>SHA-256 Digest</th><th style="text-align:right;">Size</th></tr></thead>
        <tbody>{sbom_rows}</tbody>
      </table>
    </div>
  </section>

  <section class="card">
    <h2>
      <span>2. {e(str(eu['standard']))}: Software Records Relevant to Annex III &amp; Art. 3(16) (integrator decides)</span>
      <span class="badge {_badge_class(str(eu['status']))}">{e(str(eu['status']))}</span>
    </h2>
    <div class="meta-grid">
      <div class="kv">
        <div class="k">Software Traceability Files (0 PL/SIL; not the Annex III 1.2.1(f) log)</div>
        <div class="v"><span class="badge {_badge_class(str(annex['status']))}">{e(str(annex['status']))}</span></div>
        <div class="muted" style="font-size:12px;margin-top:4px;">Manifest={e(str(annex['manifest_present']))}, Envelope={e(str(annex['envelope_present']))}, Profile={e(str(annex['hardware_profile_present']))}, Receipt={e(str(annex['receipt_present']))}</div>
      </div>
      <div class="kv">
        <div class="k">AI / Self-Evolving Bounding</div>
        <div class="v"><span class="badge {_badge_class(str(ai_b['status']))}">{e(str(ai_b['status']))}</span> · {int(ai_b.get('frozen_l3_skills_count', 0))} L3 skills</div>
        <div class="muted" style="font-size:12px;margin-top:4px;">Trust chain valid: <strong>{e(str(ai_b.get('trust_chain_valid')))}</strong> · Max vel={e(str(ai_b.get('bounds_summary', {}).get('max_tcp_velocity_mps', 'n/a')))} m/s, Max force={e(str(ai_b.get('bounds_summary', {}).get('max_contact_force_n', 'n/a')))} N</div>
      </div>
      <div class="kv">
        <div class="k">Change Facts for the Art. 3(16) Review</div>
        <div class="v"><span class="badge {_badge_class(str(mod['status']))}">{e(str(mod['status']))}</span></div>
        <div class="muted" style="font-size:12px;margin-top:4px;">Diff: {e(diff_summary)} · Re-verification required: <strong>{e('YES' if mod.get('requires_re_verification') else 'NO')}</strong></div>
      </div>
    </div>

    <h3>L0–L3 Progressive Trust Ladder State</h3>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Robot ID</th><th>Trust Level</th><th style="text-align:right;">Speed / Force Cap</th><th>HiTL Gate</th><th style="text-align:right;">Verified Runs</th></tr></thead>
        <tbody>{trust_rows}</tbody>
      </table>
    </div>

    <h3>Bounded &amp; Frozen YAML Skills Inventory</h3>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Skill File</th><th>Skill Name</th><th>Tier</th><th style="text-align:right;">Steps</th><th>SHA-256</th></tr></thead>
        <tbody>{skill_rows}</tbody>
      </table>
    </div>

    <h3>Factual Change History (Change Check Chain)</h3>
    <div class="meta-grid">
      <div class="kv">
        <div class="k">Change Chain Integrity</div>
        <div class="v"><span class="badge {ch_chain_badge}">{e(ch_chain_label)}</span> · {int(ch_hist.get('record_count', 0))} record(s)</div>
        <div class="muted" style="font-size:12px;margin-top:4px;">Open reviews: <strong>{int(ch_hist.get('open_review_count', 0))}</strong></div>
      </div>
      <div class="kv">
        <div class="k">Declared Foreseen Changes</div>
        <div class="v">{e(ch_declared_by)}</div>
        <div class="muted" style="font-size:12px;margin-top:4px;">Ref: <code>{e(ch_declared_ref)}</code> · SHA-256: <code>{e(ch_foreseen_sha[:16])}</code></div>
      </div>
    </div>
    <p class="muted" style="margin:8px 0 0;font-size:12px;">
      Each record states factual alignment against the signed foreseen changes declaration and pre-flight check result.
      Humans, integrators, or safety consultants decide whether a change is a substantial modification under Article 3(16).
      These records are kept by software outside the safety-related control system (0 PL/SIL). They are not the
      Annex III 1.2.1(f) tracing log, which belongs to the safety-related control system.
    </p>
    {ch_history_block}
    {eu_art_html}

    <h3>Gate Change-Control Audit Log (facts for the Art. 3(16) decision)</h3>
    <div class="table-wrap">
      <table>
        <thead><tr><th>UTC Timestamp</th><th>Event</th><th>Decision</th><th>Record SHA-256</th></tr></thead>
        <tbody>{change_rows}</tbody>
      </table>
    </div>
  </section>

  <section class="card">
    <h2>
      <span>3. {e(str(hw['standard']))}: Hardware Boundary &amp; Integrator Sign-Off</span>
      <span class="badge {_badge_class(str(hw['status']))}">{e(str(hw['status']))}</span>
    </h2>
    <p>{e(str(hw['attestation']))}</p>
    <p class="muted"><strong>Software PL / SIL Credit Claimed:</strong> <code>{e(str(hw['pl_sil_credit_claimed']))}</code> (deterministic software boundary &amp; audit layer only).</p>
    {sm_html}
    {hb_html}
    <h3>Mandatory Integrator &amp; EHS Verification Checklist</h3>
    <ul class="checklist">{checklist_li}</ul>
    <div class="signoff">
      <div class="signoff-box">Systems Integrator / Controls Engineer<br />Signature &amp; Date</div>
      <div class="signoff-box">EHS / Plant Safety Officer<br />Signature &amp; Date</div>
      <div class="signoff-box">Notified Body / Insurer Reviewer<br />Signature &amp; Date</div>
    </div>
  </section>

  <section class="card">
    <h2>
      <span>4. Offline Cryptographic Verification &amp; Key Hygiene</span>
      <span class="badge badge-pass">AIR-GAPPED</span>
    </h2>
    <p>
      <strong>Private Key Exclusion Policy:</strong> {e(str(sec['policy']))}<br />
      Private keys detected in workspace and strictly excluded from this bundle: <strong>{int(sec['excluded_count'])}</strong>.
      Zero <code>.pem</code> or private key files are packaged in <code>{e(str(manifest.get('bundle_filename', DEFAULT_ZIP_FILENAME)))}</code>.
    </p>
    <p>
      <strong>Offline Verification Command:</strong>
      <code>python3 -c "from robot_gate.compliance_pack import verify_compliance_pack; print(verify_compliance_pack('graft-compliance-pack.zip'))"</code>
    </p>
  </section>

  <section class="card" id="cryptographic-threat-model">
    <h2>
      <span>5. Cryptographic Threat Model</span>
      <span class="badge badge-warn">SCOPE &amp; CUSTODY</span>
    </h2>
    <p>
      <strong>What local signatures + SHA-256 chain detect:</strong> Local signatures (ML-DSA-65 + Ed25519) on
      <code>ROBOT.md</code>, <code>envelope.json</code>, and <code>gate_receipt.json</code>, together with the
      RFC 8785 JCS SHA-256 hash-chained <code>audit_log.jsonl</code> and bundle <code>manifest_sha256</code>,
      detect post-export tampering, accidental file corruption, and unverified workspace edits offline.
    </p>
    <p>
      <strong>Defense against a compromised robot host:</strong> If an adversary gains root access to the robot host
      where both the audit log and signing key reside, local files alone cannot prevent history rewrite and re-signing.
      Production defense against a compromised robot host requires:
      (1) <strong>external chain-head anchoring</strong> (e.g., opt-in Graft Fleet Vault or an external append-only
      transparency log), and (2) <strong>isolated key custody</strong> storing private keys outside
      <code>.robot-gate/</code> via <code>GRAFT_SIGNING_KEY_PATH</code> (e.g.
      <code>/etc/robot-gate/keys/robot_gate.key.pem</code>, mode <code>0400</code>) or hardware-backed TPM / HSM.
    </p>
  </section>

  <footer>
    Graft Robotics · Deterministic Physical AI Deployment Gate · Generated offline with zero external CDN dependencies.
  </footer>
</div>
</body>
</html>
""".replace(" — ", ": ").replace("—", "-")


def generate_compliance_pack(
    workspace_dir: Path | str,
    output_dir: Path | str | None = None,
    *,
    zip_filename: str = DEFAULT_ZIP_FILENAME,
    organization: str | None = None,
    embodiment: str | None = None,
    integrator: dict[str, Any] | None = None,
    rrn: str | None = None,
    profile: str | None = None,
    hardware_boundary_path: Path | str | None = None,
    approver_public_keys: dict[str, Path] | Path | None = None,
    lang: str = "en",
) -> CompliancePackResult:
    """Generate an offline-verifiable ISO 10218:2025 & EU 2023/1230 compliance pack.

    Produces:
      - `output_dir/compliance_manifest.json` (with RFC 8785 JCS SHA-256 `manifest_sha256`)
      - `output_dir/compliance_dossier.html` (printable Warm Workshop HTML report, 0 CDN deps)
      - `output_dir/evidence/<rel_path>` (hashed copies of workspace evidence, 0 private keys)
      - `output_dir/<zip_filename>` (self-contained ZIP verified by `verify_compliance_pack()`)
      - When `profile="eu-2023-1230"`, also emits `annex_iv/`, `annex_v/`, `risk/`, and
        `hardware_safety_boundary.json` hashed into `bundle_files`.
    """
    normalized_profile: str | None = None
    if profile is not None and str(profile).strip():
        p = str(profile).strip().lower()
        if p in {"standard", "default"}:
            normalized_profile = None
        elif p == EU_PROFILE_NAME:
            normalized_profile = EU_PROFILE_NAME
        else:
            raise ValueError(f"Unsupported compliance pack profile '{profile}'. Supported: '{EU_PROFILE_NAME}'.")

    normalized_lang = str(lang or "en").strip().lower()
    if normalized_lang not in SUPPORTED_PACK_LANGUAGES:
        raise ValueError(f"Unsupported language '{lang}'. Supported: {list(SUPPORTED_PACK_LANGUAGES)}")

    root = Path(workspace_dir).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Workspace directory does not exist: {root}")

    gate_yaml_path = root / "gate.yaml"
    gate_yaml_present = gate_yaml_path.is_file()
    cfg = GateConfig.load(gate_yaml_path) if gate_yaml_present else GateConfig()

    out_dir = Path(output_dir).resolve() if output_dir is not None else (root / ".robot-gate" / "compliance_pack")
    out_dir.mkdir(parents=True, exist_ok=True)
    evidence_out_dir = out_dir / "evidence"
    for stale_sub in ("annex_iv", "annex_v", "risk", "sbom", "ai_governance"):
        sub_p = out_dir / stale_sub
        if sub_p.exists():
            for existing in sorted(sub_p.rglob("*"), reverse=True):
                if existing.is_file():
                    existing.unlink()
                elif existing.is_dir():
                    try:
                        existing.rmdir()
                    except OSError:
                        pass
            try:
                sub_p.rmdir()
            except OSError:
                pass
    stale_hb = out_dir / HARDWARE_BOUNDARY_FILENAME
    if stale_hb.is_file():
        stale_hb.unlink()

    # 1. Inspect manifest (ROBOT.md) and its signature
    manifest_path = root / cfg.manifest_path
    pub_key_path = _find_public_key(root, cfg)
    pub_key_sha256: str | None = None
    pub_key_jwk: dict[str, str] | None = None
    if pub_key_path is not None:
        pub_key_sha256 = sha256_file(pub_key_path)
        try:
            pub_key_jwk = public_pem_to_jwk(pub_key_path)
        except Exception:
            pub_key_jwk = None

    emb_name = embodiment or cfg.embodiment or "unknown"
    org_name = organization or "Unspecified Organization"
    bounds_summary: dict[str, Any] = {}
    manifest_loaded = False
    loaded_manifest_data: dict[str, Any] | None = None
    robot_md_sha256 = ""
    manifest_error: str | None = None
    sig_verified = False
    sig_kid: str | None = None
    sig_reason = "ROBOT.md not found"
    sig_verified_via = "none"
    sig_profile: str | None = None

    if manifest_path.is_file():
        robot_md_sha256 = sha256_file(manifest_path)
        try:
            loaded_manifest = load_manifest(manifest_path)
            manifest_loaded = True
            loaded_manifest_data = loaded_manifest.data
            if organization is None and loaded_manifest.data.get("organization"):
                org_name = str(loaded_manifest.data["organization"])
            emb_spec = loaded_manifest.get_embodiment(embodiment or cfg.embodiment)
            emb_name = emb_spec.name
            bounds_summary = {
                "embodiment": emb_spec.name,
                "hal_driver": emb_spec.hal_driver,
                "dof": emb_spec.dof,
                "workspace_min_m": list(emb_spec.workspace.bmin),
                "workspace_max_m": list(emb_spec.workspace.bmax),
                "exclusion_count": len(emb_spec.exclusions),
                "max_tcp_velocity_mps": emb_spec.max_tcp_velocity_mps,
                "max_contact_force_n": emb_spec.max_contact_force_n,
                "allowed_tools_count": len(emb_spec.allowed_tools),
            }
            expected_kid = cfg.signing_kid if gate_yaml_present else loaded_manifest.signature_kid
            sig_res = verify_manifest_signature(
                manifest_path,
                pub_key_path,
                expected_kid=expected_kid,
            )
            sig_verified = sig_res.valid
            sig_kid = sig_res.kid or loaded_manifest.signature_kid
            sig_reason = sig_res.reason
            sig_verified_via = sig_res.verified_via
            sig_profile = sig_res.profile
        except Exception as exc:
            manifest_error = str(exc)
            sig_reason = f"failed to parse ROBOT.md: {exc}"

    # 2. Inspect Envelope 0.2 (prefer signed .robot-gate/envelope.json if present, else root envelope.json)
    env_candidates = [root / ".robot-gate" / "envelope.json", root / "envelope.json"]
    chosen_env_path: Path | None = None
    for ec in env_candidates:
        if ec.is_file():
            chosen_env_path = ec
            break
    env_present = chosen_env_path is not None
    env_valid = False
    env_sig_verified = False
    env_note = "envelope.json not found"
    env_rel_path: str | None = None
    if chosen_env_path is not None:
        env_rel_path = chosen_env_path.resolve().relative_to(root).as_posix()
        try:
            env_doc = json.loads(chosen_env_path.read_text(encoding="utf-8"))
            env_valid, env_note = validate_envelope_doc(env_doc)
            if pub_key_path is not None and isinstance(env_doc, dict) and "signature" in env_doc:
                env_sig_verified, env_sig_note = verify_envelope_signature(env_doc, pub_key_path)
                env_note = f"{env_note}; {env_sig_note}"
        except Exception as exc:
            env_note = f"envelope.json unreadable/invalid: {exc}"

    # 3. Inspect hardware profile
    hw_candidates = [
        root / cfg.hardware_profile_path,
        root / ".robot-gate" / "hardware_profile.json",
        root / "hardware_profile.json",
    ]
    hw_profile_path = next((p for p in hw_candidates if p.is_file()), None)
    hw_profile_present = hw_profile_path is not None

    # 4. Compute live workspace fingerprint & inspect GateReceipt hard latch
    watched = [Path(p) for p in cfg.watched_paths]
    fp = compute_fingerprint(root, watched)
    receipt_candidates = [root / cfg.receipt_path, root / ".robot-gate" / "gate_receipt.json"]
    receipt_path = next((p for p in receipt_candidates if p.is_file()), None)

    receipt_present = receipt_path is not None
    receipt_passed = False
    receipt_sim_only_passed = False
    receipt_hw_status = "UNKNOWN"
    receipt_stage2_measured = False
    receipt_sig_alg: str | None = None
    receipt_sig_ok = False
    receipt_sig_reason = "gate_receipt.json not found"
    receipt_ts_utc: str | None = None
    receipt_fp_matches = False
    receipt_diff: dict[str, list[str]] = {"added": [], "removed": [], "changed": []}
    receipt_stages: list[dict[str, Any]] = []
    if receipt_path is not None:
        try:
            rec = GateReceipt.load(receipt_path)
            receipt_passed = bool(rec.passed)
            receipt_sim_only_passed = bool(getattr(rec, "sim_only_passed", rec.passed))
            receipt_hw_status = rec.stage_status("hardware_drift")
            receipt_stage2_measured = bool(rec.is_stage_measured("hardware_drift"))
            receipt_sig_alg = rec.signature_alg
            receipt_ts_utc = rec.ts_utc
            receipt_fp_matches = rec.fingerprint == fp.digest
            receipt_diff = dict(rec.fingerprint_diff)
            receipt_stages = [
                {
                    "name": s.name,
                    "status": s.status,
                    "passed": s.passed,
                    "summary": s.summary,
                    "failures": list(s.failures),
                }
                for s in rec.stages
            ]
            receipt_sig_ok, receipt_sig_reason = verify_receipt_signature(rec, pub_key_path)
            if emb_name == "unknown" and rec.embodiment:
                emb_name = rec.embodiment
        except Exception as exc:
            receipt_sig_reason = f"failed to load gate_receipt.json: {exc}"

    # 5. Inspect SHA-256 hash-chained audit log
    audit_candidates = [root / cfg.audit_path, root / ".robot-gate" / "audit_log.jsonl"]
    audit_path = next((p for p in audit_candidates if p.is_file()), root / cfg.audit_path)
    audit_present = audit_path.is_file()
    audit_res = verify_audit_chain(audit_path)
    recent_audit = _read_recent_audit_events(audit_path)

    # 6. Inspect Trust Ladder
    trust_candidates = [
        root / ".robot-gate" / "trust_ladder.json",
        root / ".robot-gate" / "trust_state.json",
    ]
    trust_path = next((p for p in trust_candidates if p.is_file()), root / ".robot-gate" / "trust_ladder.json")
    trust_info = _verify_trust_ladder_file(trust_path)

    # 7. Collect allowlisted evidence files (strictly excluding ALL private keys / .pem)
    evidence_items, excluded_key_count = _collect_evidence_candidates(root, cfg)
    skills_info = _inspect_skills(root, evidence_items)
    frozen_l3_skills = [s for s in skills_info if s["frozen_l3_candidate"]]

    # 8. Evaluate clause readiness
    # ISO 10218:2025 Clause 5.1.16 & 5.2.16
    receipt_gate_ok = receipt_passed or receipt_sim_only_passed
    sig_status = "PASS" if sig_verified else ("PARTIAL" if manifest_loaded else "FAIL")
    latch_ready = receipt_present and receipt_gate_ok and receipt_sig_ok and receipt_fp_matches
    latch_status = (
        "PASS"
        if latch_ready
        else ("PARTIAL" if (receipt_present and receipt_gate_ok and receipt_sig_ok) else "FAIL")
    )
    audit_status = (
        "PASS"
        if (audit_present and audit_res.valid and audit_res.record_count > 0)
        else ("PARTIAL" if (audit_res.valid and not audit_present) else "FAIL")
    )
    env_status = (
        "PASS"
        if (env_present and env_valid and (env_sig_verified or pub_key_path is None))
        else ("PARTIAL" if (env_present and env_valid) else "FAIL")
    )
    sbom_status = "PASS" if (manifest_loaded and len(evidence_items) >= 2) else "FAIL"

    iso_checks = [sig_status, latch_status, audit_status, env_status, sbom_status]
    if all(s == "PASS" for s in iso_checks):
        iso_status = "PASS"
    elif "FAIL" in iso_checks and iso_checks.count("PASS") == 0:
        iso_status = "FAIL"
    else:
        iso_status = "PARTIAL"

    # EU Machinery Regulation (EU) 2023/1230 (effective Jan 20, 2027)
    annex_ok = manifest_loaded and env_present and env_valid and hw_profile_present and receipt_present and audit_res.valid
    annex_status = "PASS" if annex_ok else ("PARTIAL" if manifest_loaded else "FAIL")

    ai_bounded_pass = (
        manifest_loaded
        and trust_info["present"]
        and trust_info["chain_valid"]
        and len(skills_info) > 0
    )
    ai_bounded_partial = manifest_loaded and (trust_info["present"] or len(skills_info) > 0)
    ai_status = "PASS" if ai_bounded_pass else ("PARTIAL" if ai_bounded_partial else "FAIL")

    requires_re_verification = (not receipt_present) or (not receipt_fp_matches) or (not receipt_gate_ok)
    mod_status = (
        "PASS"
        if (receipt_present and receipt_gate_ok and receipt_fp_matches and audit_res.valid)
        else ("PARTIAL" if (receipt_present and audit_res.valid) else "FAIL")
    )

    eu_checks = [annex_status, ai_status, mod_status]
    if all(s == "PASS" for s in eu_checks):
        eu_status = "PASS"
    elif "FAIL" in eu_checks and eu_checks.count("PASS") == 0:
        eu_status = "FAIL"
    else:
        eu_status = "PARTIAL"

    # Overall readiness score (out of 8 software controls)
    all_controls = iso_checks + eu_checks
    points = sum(1.0 if s == "PASS" else (0.5 if s == "PARTIAL" else 0.0) for s in all_controls)
    readiness_score_pct = int(round((points / len(all_controls)) * 100))
    if all(s == "PASS" for s in all_controls):
        overall_status = "READY"
    elif any(s == "FAIL" for s in [sig_status, latch_status, audit_status]) and not receipt_gate_ok:
        overall_status = "NON_COMPLIANT"
    else:
        overall_status = "NEEDS_ATTENTION"
    evidence_status_label = (
        "Software Evidence Checks: All Pass"
        if overall_status == "READY"
        else "Software Evidence Checks: Incomplete"
    )

    # 9. Stage evidence snapshots into output_dir/evidence/ and compute hashes
    if evidence_out_dir.exists():
        # Clean stale files from prior runs so directory verification stays exact
        for existing in sorted(evidence_out_dir.rglob("*"), reverse=True):
            if existing.is_file():
                existing.unlink()
            elif existing.is_dir():
                try:
                    existing.rmdir()
                except OSError:
                    pass
    evidence_out_dir.mkdir(parents=True, exist_ok=True)

    evidence_files_meta: list[dict[str, Any]] = []
    sbom_items: list[dict[str, Any]] = []
    bundle_files: dict[str, dict[str, Any]] = {}

    for abs_p, rel, cat in evidence_items:
        raw = abs_p.read_bytes()
        # Defense-in-depth assertion: NEVER allow private key material into evidence
        if _is_prohibited_key_artifact(rel, raw):
            excluded_key_count += 1
            continue
        digest = _sha256_bytes(raw)
        size_b = len(raw)
        bundle_rel = f"evidence/{rel}"
        dest = out_dir / bundle_rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(raw)

        evidence_files_meta.append(
            {
                "bundle_path": bundle_rel,
                "workspace_rel_path": rel,
                "category": cat,
                "sha256": digest,
                "size_bytes": size_b,
            }
        )
        sbom_items.append(
            {
                "path": rel,
                "category": cat,
                "sha256": digest,
                "size_bytes": size_b,
            }
        )
        bundle_files[bundle_rel] = {
            "sha256": digest,
            "size_bytes": size_b,
            "category": cat,
        }

    # The stop means ROBOT.md declares (missing = hardwired E-stop), stated in plain words.
    from . import stop_means as _sm

    stop_means_now = _sm.from_manifest_data(loaded_manifest_data) if isinstance(loaded_manifest_data, dict) \
        else _sm.StopMeans()
    _sm_ids: list[str] = []
    if isinstance(loaded_manifest_data, dict):
        _saf = loaded_manifest_data.get("safety") if isinstance(loaded_manifest_data.get("safety"), dict) else {}
        _est = _saf.get("estop") if isinstance(_saf.get("estop"), dict) else {}
        _sm_ids = [str(d.get("id")) for d in (_est.get("devices") or [])
                   if isinstance(d, dict) and isinstance(d.get("id"), str) and d.get("id")
                   and not str(d.get("location") or "").lstrip().startswith("TODO")]
    stop_means_doc = stop_means_now.to_dict(_sm_ids if stop_means_now.hardwired else None)
    if stop_means_now.hardwired:
        integrator_first_check = (
            "Verify hardwired ISO 13850 E-stop removes actuator power independently of host OS and robot-gate."
        )
    else:
        integrator_first_check = (
            f"ROBOT.md declares: {stop_means_doc['sentence']} Check that this matches the cell's risk assessment "
            "(an emergency stop is not required where it would not lessen the risk, EU 2023/1230 Annex III "
            "1.2.4.3). A software HOLD is not a stop means."
        )

    # 10. Assemble manifest body (before compliance_dossier.html hash & manifest_sha256)
    generated_at_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    manifest_body: dict[str, Any] = {
        "schema_version": COMPLIANCE_SCHEMA_VERSION,
        "dossier_type": "graft.compliance_pack",
        "bundle_filename": zip_filename,
        "generated_at_utc": generated_at_utc,
        "generator": {
            "package": "robot-gate",
            "version": __version__,
            "bounded_embodiment_version": bounded_embodiment_version(),
            "rust_kernel_active": rust_kernel_active(),
            "graft_core_version": graft_core_version(),
        },
        "workspace": {
            "name": root.name,
            "embodiment": emb_name,
            "organization": org_name,
            "fingerprint": fp.digest,
            "gate_yaml_present": gate_yaml_present,
            "manifest_error": manifest_error,
        },
        "overall_status": overall_status,
        "evidence_status_label": evidence_status_label,
        "readiness_score_pct": readiness_score_pct,
        "safety_boundary_attestation": {
            "statement": ISO_13850_HARDWARE_BOUNDARY_ATTESTATION,
            "canonical_safety_boundary": SAFETY_BOUNDARY_STATEMENT,
            "software_pl_sil_credit": 0,
            "mandatory_hardware_controls": [
                "Hardwired ISO 13850 emergency stop pushbuttons with Category 0/1 power removal",
                "ISO 13849-1:2023 safety relays / safety PLC (PLd/PLe as required by risk assessment)",
                "ANSI/A3 R15.06-2025 & ISO 12100 application-level cell risk assessment",
                "Physical safeguarding, perimeter interlocks, or certified safety-rated light curtains",
            ],
        },
        "clauses": {
            "iso_10218_2025_cybersecurity": {
                "standard": "ISO 10218-1:2025 Clause 5.1.16 & ISO 10218-2:2025 Clause 5.2.16",
                "title": "Industrial Robot Safety Cybersecurity & Cryptographic Provenance",
                "status": iso_status,
                "controls": {
                    "ed25519_manifest_signature": {
                        "status": sig_status,
                        "manifest_loaded": manifest_loaded,
                        "verified": sig_verified,
                        "kid": sig_kid,
                        "verified_via": sig_verified_via,
                        "reason": sig_reason,
                        "signature_profile": sig_profile,
                        "public_key_sha256": pub_key_sha256,
                        "public_key_jwk": pub_key_jwk,
                    },
                    "software_sbom_sha256_inventory": {
                        "status": sbom_status,
                        "artifact_count": len(sbom_items),
                        "items": sbom_items,
                    },
                    "tamper_evident_audit_chain": {
                        "status": audit_status,
                        "present": audit_present,
                        "valid": audit_res.valid,
                        "record_count": audit_res.record_count,
                        "head_hash": audit_res.head_hash,
                        "error": audit_res.error,
                    },
                    "hard_receipt_latch": {
                        "status": latch_status,
                        "present": receipt_present,
                        "passed": receipt_passed,
                        "sim_only_passed": receipt_sim_only_passed,
                        "hardware_drift_status": receipt_hw_status,
                        "signature_alg": receipt_sig_alg,
                        "signature_verified": receipt_sig_ok,
                        "signature_reason": receipt_sig_reason,
                        "fingerprint_matches_live_workspace": receipt_fp_matches,
                        "receipt_ts_utc": receipt_ts_utc,
                        "stages_summary": receipt_stages,
                    },
                    "envelope_provenance": {
                        "status": env_status,
                        "present": env_present,
                        "path": env_rel_path,
                        "schema_valid": env_valid,
                        "signature_verified": env_sig_verified,
                        "note": env_note,
                    },
                },
            },
            "eu_2023_1230_machinery_regulation": {
                "standard": "EU Machinery Regulation (EU) 2023/1230 (effective January 20, 2027)",
                "title": "Software records relevant to Annex III and Art. 3(16): traceability files, AI behaviour bounds and change facts (0 PL/SIL; the integrator decides)",
                "effective_date": "2027-01-20",
                "status": eu_status,
                "controls": {
                    "annex_iii_software_traceability": {
                        "status": annex_status,
                        "manifest_present": manifest_loaded,
                        "envelope_present": env_present and env_valid,
                        "hardware_profile_present": hw_profile_present,
                        "receipt_present": receipt_present,
                        "audit_chain_valid": audit_res.valid,
                        "recommended_operational_retention_years": 5,
                        "technical_file_retention_years": 10,
                    },
                    "ai_self_evolving_behavior_bounding": {
                        "status": ai_status,
                        "trust_ladder_present": trust_info["present"],
                        "trust_chain_valid": trust_info["chain_valid"],
                        "trust_head_sha256": trust_info["head_sha256"],
                        "robots": trust_info["robots"],
                        "skills_count": len(skills_info),
                        "frozen_l3_skills_count": len(frozen_l3_skills),
                        "frozen_skills": skills_info,
                        "bounds_summary": bounds_summary,
                    },
                    "substantial_modification_change_control": {
                        "status": mod_status,
                        "workspace_fingerprint": fp.digest,
                        "tracked_files_count": len(fp.files),
                        "fingerprint_diff": receipt_diff,
                        "requires_re_verification": requires_re_verification,
                        "recent_audit_events": recent_audit,
                    },
                },
            },
            "iso_13850_13849_hardware_boundary": {
                "standard": "ISO 13850 & ISO 13849-1:2023 (with ANSI/A3 R15.06-2025 / ISO 12100)",
                "title": "Mandatory Hardware Safety Boundary & Zero PL/SIL Risk-Reduction Credit Attestation",
                "status": "ATTESTED",
                "pl_sil_credit_claimed": 0,
                "attestation": ISO_13850_HARDWARE_BOUNDARY_ATTESTATION,
                "declared_stop_means": stop_means_doc["sentence"],
                "checklist_for_integrator": [
                    integrator_first_check,
                    "Verify ISO 13849-1:2023 safety relays / safety PLC wiring and Performance Level (PLd/PLe) calculations.",
                    "Complete application-specific ANSI/A3 R15.06-2025 / ISO 12100 hazard & risk assessment for the physical cell.",
                    "Confirm notified body / EU 2023/1230 Annex I conformity assessment obligations if AI/self-evolving software alters safety functions.",
                ],
            },
        },
        "evidence_files": evidence_files_meta,
        "security_exclusions": {
            "private_keys_excluded": True,
            "excluded_count": excluded_key_count,
            "policy": "Private keys (*.pem, *.key, *private*, PKCS8/OpenSSH/PGP PEM blocks, OKP JWK 'd') are strictly prohibited from compliance packs.",
        },
        "cryptographic_threat_model": {
            "local_guarantees": (
                "Local signatures (ML-DSA-65 + Ed25519) and RFC 8785 JCS SHA-256 hash chains detect post-export "
                "tampering, file corruption, and unverified workspace edits offline."
            ),
            "compromised_host_mitigations": [
                "External chain-head anchoring via Graft Fleet Vault or an append-only transparency log",
                "Isolated private key custody outside .robot-gate/ via GRAFT_SIGNING_KEY_PATH (mode 0400) or TPM/HSM",
            ],
        },
        "manifest_digest_alg": "rfc8785-jcs-sha256",
    }

    # 10b. Build & sign Verifiable Cell Passport (GRAFT_CELL_PASSPORT.json) + 10-year lineage chain
    #      and render plain-English offline verification card (VERIFY_OFFLINE.md).
    effective_integrator = integrator
    if effective_integrator is None and isinstance(loaded_manifest_data, dict):
        raw_int = loaded_manifest_data.get("integrator")
        if isinstance(raw_int, dict):
            effective_integrator = raw_int

    effective_rrn = rrn
    if not effective_rrn and isinstance(loaded_manifest_data, dict):
        # robot-md writes the RRN under metadata.rrn; older robot-gate manifests put it at the top.
        meta = loaded_manifest_data.get("metadata")
        for raw_rrn in (
            loaded_manifest_data.get("rrn"),
            meta.get("rrn") if isinstance(meta, dict) else None,
        ):
            if isinstance(raw_rrn, str) and raw_rrn.strip():
                effective_rrn = raw_rrn.strip()
                break

    trust_robots = trust_info.get("robots") or {}
    if emb_name in trust_robots:
        passport_trust_level = str(trust_robots[emb_name].get("level_name", "L0_OBSERVE"))
    elif trust_robots:
        first_robot = next(iter(trust_robots.values()))
        passport_trust_level = str(first_robot.get("level_name", "L0_OBSERVE"))
    else:
        passport_trust_level = "L0_OBSERVE"

    sensor_fabric_sha = _compute_sensor_fabric_manifest_sha256(loaded_manifest_data)
    hazard_registry_manifest_sha256: str | None = None
    hazard_coverage_pct: float | None = None
    hazard_critical_exposed: int | None = None
    hazard_audit_summary: dict[str, Any] | None = None
    try:
        from .hazard_registry import audit_cell_against_registry

        h_audit = audit_cell_against_registry(root, embodiment=emb_name)
        hazard_registry_manifest_sha256 = h_audit.registry_manifest_sha256
        hazard_coverage_pct = float(h_audit.coverage_pct)
        hazard_critical_exposed = int(h_audit.critical_exposed_count)
        hazard_audit_summary = {
            "registry_manifest_sha256": f"sha256:{h_audit.registry_manifest_sha256}"
            if not str(h_audit.registry_manifest_sha256).startswith("sha256:")
            else str(h_audit.registry_manifest_sha256),
            "coverage_pct": float(h_audit.coverage_pct),
            "applicable_count": int(h_audit.applicable_count),
            "covered_count": int(h_audit.covered_count),
            "exposed_count": int(h_audit.exposed_count),
            "critical_exposed_count": int(h_audit.critical_exposed_count),
            "advisory_only_count": int(h_audit.advisory_only_count),
            "overlay_loaded": bool(h_audit.overlay_loaded),
        }
    except Exception:
        pass

    lineage_path = root / PASSPORT_LINEAGE_REL_PATH
    prior_passports = load_passport_lineage(lineage_path)
    if prior_passports:
        last_passport = prior_passports[-1]
        last_lineage = last_passport.get("lineage") if isinstance(last_passport.get("lineage"), dict) else {}
        seq_number = int(last_lineage.get("sequence_number", len(prior_passports))) + 1
        supersedes_sha = str(last_passport.get("passport_sha256") or "")
        chain_root_sha = str(last_lineage.get("chain_root_sha256") or supersedes_sha)
    else:
        seq_number = 1
        supersedes_sha = None
        chain_root_sha = None

    passport_doc = build_cell_passport(
        organization=org_name,
        embodiment=emb_name,
        robot_md_sha256=robot_md_sha256,
        trust_level=passport_trust_level,
        stage2_measured=receipt_stage2_measured,
        sensor_fabric_manifest_sha256=sensor_fabric_sha,
        integrator=effective_integrator,
        sequence_number=seq_number,
        supersedes_passport_sha256=supersedes_sha,
        chain_root_sha256=chain_root_sha,
        issued_at_utc=generated_at_utc,
        zip_filename=zip_filename,
        rrn=effective_rrn,
        hazard_registry_manifest_sha256=hazard_registry_manifest_sha256,
        hazard_coverage_pct=hazard_coverage_pct,
        hazard_critical_exposed=hazard_critical_exposed,
    )

    priv_key_path = _find_private_key(root, cfg, expected_pub_jwk=pub_key_jwk)
    passport_signed = False
    passport_signer_kids: list[str] = []
    if priv_key_path is not None:
        passport_doc = sign_cell_passport(passport_doc, priv_key_path)
        passport_signed = True
        passport_signer_kids = [
            str(entry["kid"])
            for entry in passport_doc.get("signature", [])
            if isinstance(entry, dict) and isinstance(entry.get("kid"), str)
        ]
        # Ensure public verification JWK is embedded in manifest (NEVER private scalar 'd')
        if pub_key_jwk is None:
            from .bounded_bridge import private_pem_to_jwk

            derived = private_pem_to_jwk(priv_key_path)
            pub_key_jwk = {k: v for k, v in derived.items() if k != "d"}
            manifest_body["clauses"]["iso_10218_2025_cybersecurity"]["controls"][
                "ed25519_manifest_signature"
            ]["public_key_jwk"] = pub_key_jwk

    save_passport_lineage(lineage_path, [*prior_passports, passport_doc])

    passport_bytes = (json.dumps(passport_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if _contains_private_key_material(passport_bytes):
        raise RuntimeError("SECURITY VIOLATION: private key material blocked from GRAFT_CELL_PASSPORT.json")
    passport_out_path = out_dir / PASSPORT_FILENAME
    passport_out_path.write_bytes(passport_bytes)

    verify_card_md = render_verify_offline_card(passport_doc, zip_filename=zip_filename)
    verify_card_bytes = verify_card_md.encode("utf-8")
    if _contains_private_key_material(verify_card_bytes):
        raise RuntimeError("SECURITY VIOLATION: private key material blocked from VERIFY_OFFLINE.md")
    verify_card_out_path = out_dir / VERIFY_OFFLINE_FILENAME
    verify_card_out_path.write_bytes(verify_card_bytes)

    bundle_files[PASSPORT_FILENAME] = {
        "sha256": _sha256_bytes(passport_bytes),
        "size_bytes": len(passport_bytes),
        "category": "cell_passport",
    }
    bundle_files[VERIFY_OFFLINE_FILENAME] = {
        "sha256": _sha256_bytes(verify_card_bytes),
        "size_bytes": len(verify_card_bytes),
        "category": "verify_offline_card",
    }
    manifest_body["cell_passport"] = {
        "schema": passport_doc["schema"],
        "path": PASSPORT_FILENAME,
        "verify_card_path": VERIFY_OFFLINE_FILENAME,
        "passport_id": passport_doc["passport_id"],
        "passport_sha256": passport_doc["passport_sha256"],
        "sequence_number": passport_doc["lineage"]["sequence_number"],
        "supersedes_passport_sha256": passport_doc["lineage"]["supersedes_passport_sha256"],
        "chain_root_sha256": passport_doc["lineage"]["chain_root_sha256"],
        "retention_years": passport_doc["lineage"]["retention_years"],
        "signed": passport_signed,
        "signer_kids": passport_signer_kids,
        **({"hazard_registry": hazard_audit_summary} if hazard_audit_summary is not None else {}),
    }

    # 10c. Inspect Change Check M4 chain & Hardware Safety Boundary, and emit EU 2023/1230 artifacts
    change_history = summarize_change_history(
        root,
        cfg,
        public_key_path=pub_key_path,
        approver_public_keys=approver_public_keys,
    )
    manifest_body["profile"] = normalized_profile or "standard"
    manifest_body["lang"] = normalized_lang
    manifest_body["stop_means"] = stop_means_doc
    manifest_body["change_history"] = change_history
    manifest_body["privacy_audit"] = scan_workspace_privacy(root, evidence_items, change_history)
    manifest_body["clauses"]["eu_2023_1230_machinery_regulation"]["controls"][
        "substantial_modification_change_control"
    ]["change_history"] = {
        "present": change_history["present"],
        "record_count": change_history["record_count"],
        "chain_valid": change_history["chain_valid"],
        "chain_error": change_history["chain_error"],
        "open_review_count": change_history["open_review_count"],
        "verdict_counts": change_history["verdict_counts"],
        "foreseen_changes_sha256": change_history["foreseen_changes_sha256"],
    }

    hb_doc, hb_src_path, hb_errors = load_hardware_safety_boundary(root, hardware_boundary_path)
    if hardware_boundary_path is not None and hb_errors:
        raise ValueError(f"Invalid hardware safety boundary ({hardware_boundary_path}): {'; '.join(hb_errors)}")
    if hb_doc is not None and not hb_errors:
        hb_placeholders = find_hardware_boundary_placeholders(hb_doc)
        manifest_body["hardware_safety_boundary"] = {
            "present": True,
            "valid": True,
            "status": str(hb_doc.get("status") or "declared"),
            "is_draft_template": bool(hb_placeholders),
            "placeholder_fields": hb_placeholders,
            "source_path": str(hb_src_path.name) if hb_src_path else HARDWARE_BOUNDARY_FILENAME,
            "software_pl_sil_credit": int(hb_doc.get("software_pl_sil_credit", 0)),
            "safety_plc": hb_doc.get("safety_plc"),
            "estop_circuit": hb_doc.get("estop_circuit"),
            "functional_safety": hb_doc.get("functional_safety"),
            "risk_assessment": hb_doc.get("risk_assessment"),
        }
    elif hb_doc is not None and hb_errors:
        manifest_body["hardware_safety_boundary"] = {
            "present": True,
            "valid": False,
            "status": "invalid",
            "errors": hb_errors,
            "software_pl_sil_credit": 0,
        }
    else:
        manifest_body["hardware_safety_boundary"] = {
            "present": False,
            "valid": None,
            "status": "absent",
            "software_pl_sil_credit": 0,
        }

    extra_generated_files: list[tuple[str, bytes, str]] = []
    eu_artifacts_map: dict[str, str] = {}

    def _stage_generated(rel_bundle: str, raw: bytes, category: str) -> str:
        if _is_prohibited_key_artifact(rel_bundle, raw):
            raise RuntimeError(f"SECURITY VIOLATION: private key material blocked from {rel_bundle}")
        dest = out_dir / rel_bundle
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(raw)
        digest = _sha256_bytes(raw)
        bundle_files[rel_bundle] = {
            "sha256": digest,
            "size_bytes": len(raw),
            "category": category,
        }
        extra_generated_files.append((rel_bundle, raw, category))
        eu_artifacts_map[rel_bundle] = digest
        return digest

    effective_hb_for_eu = hb_doc
    if normalized_profile == EU_PROFILE_NAME:
        if effective_hb_for_eu is None:
            effective_hb_for_eu = build_hardware_safety_boundary_template(
                embodiment=emb_name,
                organization=org_name,
                rrn=effective_rrn,
            )
            manifest_body["hardware_safety_boundary"] = {
                "present": True,
                "valid": True,
                "status": "draft_template",
                "source_path": HARDWARE_BOUNDARY_FILENAME,
                "software_pl_sil_credit": 0,
                "safety_plc": effective_hb_for_eu["safety_plc"],
                "estop_circuit": effective_hb_for_eu["estop_circuit"],
                "functional_safety": effective_hb_for_eu["functional_safety"],
                "risk_assessment": effective_hb_for_eu["risk_assessment"],
            }
        hb_bytes = (json.dumps(effective_hb_for_eu, indent=2, sort_keys=True) + "\n").encode("utf-8")
        _stage_generated(HARDWARE_BOUNDARY_FILENAME, hb_bytes, "hardware_safety_boundary")

        doc_json, doc_md = build_annex_v_doc_draft(
            manifest_body,
            bundle_files,
            effective_hb_for_eu,
            rrn=effective_rrn,
        )
        _stage_generated(
            "annex_v/EU_DoC_PartA_DRAFT.json",
            (json.dumps(doc_json, indent=2, sort_keys=True) + "\n").encode("utf-8"),
            "eu_annex_v_doc_draft",
        )
        _stage_generated("annex_v/EU_DoC_PartA_DRAFT.md", doc_md.encode("utf-8"), "eu_annex_v_doc_draft")

        doi_json, doi_md = build_annex_v_doi_draft(
            manifest_body,
            bundle_files,
            effective_hb_for_eu,
            rrn=effective_rrn,
        )
        _stage_generated(
            "annex_v/EU_DoI_PartB_DRAFT.json",
            (json.dumps(doi_json, indent=2, sort_keys=True) + "\n").encode("utf-8"),
            "eu_annex_v_doi_draft",
        )
        _stage_generated("annex_v/EU_DoI_PartB_DRAFT.md", doi_md.encode("utf-8"), "eu_annex_v_doi_draft")

        risk_json, risk_csv = build_iso12100_risk_register(
            manifest_body,
            bundle_files,
            effective_hb_for_eu,
            change_history,
        )
        _stage_generated(
            "risk/iso12100_risk_register.json",
            (json.dumps(risk_json, indent=2, sort_keys=True) + "\n").encode("utf-8"),
            "iso12100_risk_register",
        )
        _stage_generated("risk/iso12100_risk_register.csv", risk_csv.encode("utf-8"), "iso12100_risk_register")

        # CRA (EU) 2024/2847 SBOM (CycloneDX 1.6 + SPDX 2.3) and OpenVEX v0.2.0
        cdx_sbom = generate_cyclonedx_sbom(
            root,
            embodiment=emb_name,
            organization=org_name,
            evidence_files_meta=evidence_files_meta,
            generated_at_utc=generated_at_utc,
        )
        spdx_sbom = generate_spdx_sbom(
            root,
            embodiment=emb_name,
            organization=org_name,
            evidence_files_meta=evidence_files_meta,
            generated_at_utc=generated_at_utc,
        )
        openvex_doc = generate_openvex_doc(
            root,
            embodiment=emb_name,
            cdx_sbom=cdx_sbom,
            generated_at_utc=generated_at_utc,
        )
        _stage_generated(
            "sbom/bom.cdx.json",
            (json.dumps(cdx_sbom, indent=2, sort_keys=True) + "\n").encode("utf-8"),
            "cra_sbom_cyclonedx",
        )
        _stage_generated(
            "sbom/bom.spdx.json",
            (json.dumps(spdx_sbom, indent=2, sort_keys=True) + "\n").encode("utf-8"),
            "cra_sbom_spdx",
        )
        _stage_generated(
            "sbom/vex.openvex.json",
            (json.dumps(openvex_doc, indent=2, sort_keys=True) + "\n").encode("utf-8"),
            "cra_openvex",
        )

        # EU AI Act (EU) 2024/1689 + Digital Omnibus Reg (EU) 2026/1744 Governance Card
        ai_card = build_ai_system_card(
            root,
            cfg,
            manifest_body,
            change_history,
            effective_hb_for_eu,
        )
        ai_md = render_ai_oversight_summary_md(normalized_lang, ai_card)
        _stage_generated(
            "ai_governance/ai_system_card.json",
            (json.dumps(ai_card, indent=2, sort_keys=True) + "\n").encode("utf-8"),
            "eu_ai_act_system_card",
        )
        _stage_generated(
            f"ai_governance/AI_OVERSIGHT_SUMMARY_{normalized_lang.upper()}.md",
            ai_md.encode("utf-8"),
            "eu_ai_act_oversight_summary",
        )

        # EU MR Art. 10(7) Digital Boundary Instructions (downloadable, storable, printable, zero-CDN)
        env_sha_for_di = (
            sha256_file(chosen_env_path) if (chosen_env_path is not None and chosen_env_path.is_file()) else None
        )
        di_md, di_html, _di_meta = render_digital_instructions(
            lang=normalized_lang,
            workspace_name=root.name,
            embodiment=emb_name,
            organization=org_name,
            workspace_fingerprint=fp.digest,
            robot_md_sha256=robot_md_sha256,
            envelope_sha256=env_sha_for_di,
            hardware_boundary=effective_hb_for_eu,
            generated_at_utc=generated_at_utc,
            stop_means=stop_means_now,
        )
        _stage_generated(
            f"annex_iv/DIGITAL_INSTRUCTIONS_{normalized_lang.upper()}.md",
            di_md.encode("utf-8"),
            "eu_digital_instructions_md",
        )
        _stage_generated(
            f"annex_iv/DIGITAL_INSTRUCTIONS_{normalized_lang.upper()}.html",
            di_html.encode("utf-8"),
            "eu_digital_instructions_html",
        )

    if normalized_profile == EU_PROFILE_NAME or change_history["present"]:
        annex_iv_idx = build_annex_iv_index(
            manifest_body,
            bundle_files,
            change_history,
            effective_hb_for_eu,
            profile=normalized_profile,
        )
        _stage_generated(
            "annex_iv/annex_iv_index.json",
            (json.dumps(annex_iv_idx, indent=2, sort_keys=True) + "\n").encode("utf-8"),
            "eu_annex_iv_index",
        )
        if normalized_profile == EU_PROFILE_NAME:
            annex_iv_md = render_annex_iv_checklist_md(annex_iv_idx)
            _stage_generated("annex_iv/ANNEX_IV_CHECKLIST.md", annex_iv_md.encode("utf-8"), "eu_annex_iv_checklist")

    if normalized_profile == EU_PROFILE_NAME or normalized_lang != "en":
        exec_md = render_executive_summary_md(
            normalized_lang,
            manifest_body,
            change_history,
            effective_hb_for_eu,
        )
        _stage_generated(
            f"annex_iv/EXECUTIVE_SUMMARY_{normalized_lang.upper()}.md",
            exec_md.encode("utf-8"),
            "eu_executive_summary",
        )

    if eu_artifacts_map:
        manifest_body["eu_compliance_artifacts"] = dict(eu_artifacts_map)

    # 11. Render Warm Workshop HTML dossier, hash it, and finalize bundle_files + manifest_sha256
    dossier_html = _render_compliance_dossier_html(manifest_body)
    dossier_bytes = dossier_html.encode("utf-8")
    dossier_path = out_dir / "compliance_dossier.html"
    dossier_path.write_bytes(dossier_bytes)

    bundle_files["compliance_dossier.html"] = {
        "sha256": _sha256_bytes(dossier_bytes),
        "size_bytes": len(dossier_bytes),
        "category": "compliance_dossier_html",
    }
    manifest_body["bundle_files"] = bundle_files
    manifest_digest = sha256_canonical(manifest_body)
    manifest_full = {**manifest_body, "manifest_sha256": manifest_digest}

    manifest_bytes = (json.dumps(manifest_full, indent=2, sort_keys=True) + "\n").encode("utf-8")
    manifest_out_path = out_dir / "compliance_manifest.json"
    manifest_out_path.write_bytes(manifest_bytes)

    # 12. Assemble deterministic ZIP bundle and assert ZERO private keys inside ZIP
    zip_path = out_dir / zip_filename
    with zipfile.ZipFile(zip_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("compliance_manifest.json", manifest_bytes)
        zf.writestr("compliance_dossier.html", dossier_bytes)
        zf.writestr(PASSPORT_FILENAME, passport_bytes)
        zf.writestr(VERIFY_OFFLINE_FILENAME, verify_card_bytes)
        for rel_bundle, gen_bytes, _cat in extra_generated_files:
            zf.writestr(rel_bundle, gen_bytes)
        for ev in evidence_files_meta:
            rel_bundle = ev["bundle_path"]
            file_bytes = (out_dir / rel_bundle).read_bytes()
            if _is_prohibited_key_artifact(rel_bundle, file_bytes):
                raise RuntimeError(f"SECURITY VIOLATION: prohibited key file blocked from ZIP: {rel_bundle}")
            zf.writestr(rel_bundle, file_bytes)

    # Final airtight assertion on the written ZIP archive
    with zipfile.ZipFile(zip_path, mode="r") as zf:
        for info in zf.infolist():
            member_bytes = zf.read(info.filename)
            if _is_prohibited_key_artifact(info.filename, member_bytes):
                zip_path.unlink(missing_ok=True)
                raise RuntimeError(f"SECURITY ASSERTION FAILED: private key material found in ZIP member '{info.filename}'")

    return CompliancePackResult(
        output_dir=out_dir,
        manifest_path=manifest_out_path,
        dossier_html_path=dossier_path,
        zip_path=zip_path,
        manifest_sha256=manifest_digest,
        overall_status=overall_status,
        readiness_score_pct=readiness_score_pct,
        evidence_count=len(evidence_files_meta),
        manifest=manifest_full,
        passport_path=passport_out_path,
        verify_card_path=verify_card_out_path,
        passport_sha256=str(passport_doc["passport_sha256"]),
        profile=normalized_profile,
        eu_artifacts=eu_artifacts_map,
    )


def verify_compliance_pack(zip_or_dir: Path | str, *, require_pq: bool = False) -> ComplianceVerifyResult:
    """Offline fail-closed verification of a compliance pack ZIP or directory.

    Verifies:
      1. `compliance_manifest.json` exists and its RFC 8785 JCS `manifest_sha256` matches.
      2. Every file listed in `bundle_files` (including `compliance_dossier.html` and every
         `evidence/*` snapshot) exists and matches exact SHA-256 and byte length.
      3. Zero unexpected/unlisted files exist in the bundle.
      4. Zero private key files or PEM private key blocks exist anywhere in the bundle.
    """
    target_path = Path(zip_or_dir).resolve()
    target_str = str(target_path)
    errors: list[str] = []
    warnings: list[str] = []

    if not target_path.exists():
        return ComplianceVerifyResult(
            valid=False,
            target=target_str,
            manifest_sha256=None,
            files_verified=0,
            errors=[f"target does not exist: {target_path}"],
        )

    files_map: dict[str, bytes] = {}
    is_zip = target_path.is_file()

    if is_zip:
        try:
            with zipfile.ZipFile(target_path, mode="r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    norm = info.filename.lstrip("/")
                    if ".." in Path(norm).parts:
                        errors.append(f"unsafe path traversal member in ZIP: {info.filename}")
                        continue
                    files_map[norm] = zf.read(info.filename)
        except Exception as exc:
            return ComplianceVerifyResult(
                valid=False,
                target=target_str,
                manifest_sha256=None,
                files_verified=0,
                errors=[f"invalid ZIP archive: {exc}"],
            )
    else:
        for child in sorted(target_path.rglob("*")):
            if child.is_file():
                rel = child.resolve().relative_to(target_path).as_posix()
                files_map[rel] = child.read_bytes()

    if "compliance_manifest.json" not in files_map:
        return ComplianceVerifyResult(
            valid=False,
            target=target_str,
            manifest_sha256=None,
            files_verified=0,
            errors=errors + ["compliance_manifest.json missing from compliance pack"],
        )

    try:
        manifest = json.loads(files_map["compliance_manifest.json"].decode("utf-8"))
        if not isinstance(manifest, dict):
            raise ValueError("manifest root must be a JSON object")
    except Exception as exc:
        return ComplianceVerifyResult(
            valid=False,
            target=target_str,
            manifest_sha256=None,
            files_verified=0,
            errors=errors + [f"compliance_manifest.json unreadable: {exc}"],
        )

    # For directory verification, ignore the sibling ZIP archive itself if present at top level
    bundle_filename = str(manifest.get("bundle_filename", DEFAULT_ZIP_FILENAME))
    if not is_zip and bundle_filename in files_map:
        del files_map[bundle_filename]

    # 1. Verify canonical RFC 8785 JCS manifest_sha256 (format: "sha256:<64-hex>" from sha256_canonical)
    recorded_digest = manifest.get("manifest_sha256")
    if not isinstance(recorded_digest, str) or not re.fullmatch(r"(?:sha256:)?[0-9a-f]{64}", recorded_digest):
        errors.append("compliance_manifest.json missing valid SHA-256 manifest_sha256")
        computed_digest = None
    else:
        body = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
        computed_digest = sha256_canonical(body)
        if computed_digest != recorded_digest:
            errors.append(
                f"manifest_sha256 mismatch (tampering detected): expected {recorded_digest}, computed {computed_digest}"
            )

    # 2. Private key contamination scan across EVERY member in the pack
    for rel, raw in sorted(files_map.items()):
        if rel == "compliance_manifest.json":
            if _contains_private_key_material(raw):
                errors.append(f"SECURITY VIOLATION: private key material detected in {rel}")
            continue
        if _is_prohibited_key_artifact(rel, raw):
            errors.append(f"SECURITY VIOLATION: private key or .pem file found in bundle: {rel}")

    # 3. Verify every file listed in bundle_files
    bundle_files = manifest.get("bundle_files")
    if not isinstance(bundle_files, dict) or "compliance_dossier.html" not in bundle_files:
        errors.append("compliance_manifest.json missing valid bundle_files map or compliance_dossier.html entry")
        bundle_files = {}

    verified_count = 0
    for rel, meta in sorted(bundle_files.items()):
        if rel not in files_map:
            errors.append(f"missing bundle file: {rel}")
            continue
        raw = files_map[rel]
        actual_sha = _sha256_bytes(raw)
        expected_sha = str(meta.get("sha256", ""))
        expected_size = meta.get("size_bytes")
        if actual_sha != expected_sha:
            errors.append(
                f"SHA-256 mismatch for '{rel}' (tampering detected): expected {expected_sha}, got {actual_sha}"
            )
            continue
        if expected_size is not None and len(raw) != int(expected_size):
            errors.append(f"size mismatch for '{rel}': expected {expected_size}, got {len(raw)}")
            continue
        verified_count += 1

    # 4. Fail closed on any unexpected / unlisted files
    expected_members = set(bundle_files.keys()) | {"compliance_manifest.json"}
    unexpected = sorted(set(files_map.keys()) - expected_members)
    for extra in unexpected:
        errors.append(f"unexpected unlisted file in compliance pack: {extra}")

    # 5. Cryptographically verify GRAFT_CELL_PASSPORT.json if present (fail closed on any tamper)
    passport_verified: bool | None = None
    passport_sha256: str | None = None
    if PASSPORT_FILENAME in files_map:
        try:
            passport_doc = json.loads(files_map[PASSPORT_FILENAME].decode("utf-8"))
            if not isinstance(passport_doc, dict):
                raise ValueError("GRAFT_CELL_PASSPORT.json root must be a JSON object")
        except Exception as exc:
            passport_verified = False
            errors.append(f"{PASSPORT_FILENAME} unreadable/invalid JSON: {exc}")
        else:
            pub_jwk = (
                (manifest.get("clauses") or {})
                .get("iso_10218_2025_cybersecurity", {})
                .get("controls", {})
                .get("ed25519_manifest_signature", {})
                .get("public_key_jwk")
            )
            manifest_passport_meta = (
                manifest.get("cell_passport")
                if isinstance(manifest.get("cell_passport"), dict)
                else {}
            )
            require_sig = bool(passport_doc.get("signature")) or bool(
                manifest_passport_meta.get("signed")
            )
            p_ver = verify_cell_passport(
                passport_doc,
                public_keys_by_kid=pub_jwk,
                require_signature=require_sig,
                require_pq=require_pq,
            )
            passport_sha256 = p_ver.get("passport_sha256")
            if p_ver.get("warnings"):
                warnings.extend(f"{PASSPORT_FILENAME}: {w}" for w in p_ver["warnings"])
            if not p_ver["valid"]:
                passport_verified = False
                for err in p_ver["errors"]:
                    errors.append(f"{PASSPORT_FILENAME}: {err}")
            else:
                expected_p_sha = manifest_passport_meta.get("passport_sha256")
                if expected_p_sha and expected_p_sha != passport_sha256:
                    passport_verified = False
                    errors.append(
                        f"{PASSPORT_FILENAME}: passport_sha256 ({passport_sha256}) does not match "
                        f"compliance_manifest.json cell_passport.passport_sha256 ({expected_p_sha})"
                    )
                else:
                    passport_verified = True

    # 6. Offline verification of bundled Change Check chain (evidence/.robot-gate/changes/*.json)
    change_prefix = f"evidence/{CHANGES_DIR}/"
    bundled_change_rec_paths = sorted(
        (
            rel
            for rel in files_map
            if rel.startswith(change_prefix) and rel.endswith(".json") and not rel.endswith(".state.json")
        ),
        key=lambda r: int(Path(r).stem) if Path(r).stem.isdigit() else 0,
    )
    change_chain_verified: bool | None = None
    change_records_verified = 0
    if bundled_change_rec_paths:
        pub_jwk_for_ch = (
            (manifest.get("clauses") or {})
            .get("iso_10218_2025_cybersecurity", {})
            .get("controls", {})
            .get("ed25519_manifest_signature", {})
            .get("public_key_jwk")
        )
        cell_pub: pqsig.PublicKeys | None = None
        if isinstance(pub_jwk_for_ch, dict) and pub_jwk_for_ch.get("kty") == "OKP" and pub_jwk_for_ch.get("crv") == "Ed25519":
            try:
                cell_pub = pqsig.load_public_keys(pub_jwk_for_ch)
            except Exception:
                cell_pub = None
        ch_errors_before = len(errors)
        prev_sha = GENESIS
        for idx, rel in enumerate(bundled_change_rec_paths, start=1):
            try:
                rec = json.loads(files_map[rel].decode("utf-8"))
                if not isinstance(rec, dict):
                    raise ValueError("change record must be a JSON object")
            except Exception as exc:
                errors.append(f"change chain {rel}: invalid JSON ({exc})")
                break
            seq = int(rec.get("seq", -1))
            if seq != idx:
                errors.append(f"change chain {rel}: sequence number is {seq}, expected {idx}")
                break
            if rec.get("prev_record_sha256") != prev_sha:
                errors.append(f"change chain {rel}: broken prev_record_sha256 link")
                break
            sigs = rec.get("signature") or []
            if not sigs:
                errors.append(f"change chain {rel}: missing signature")
                break
            body_no_sig = {k: v for k, v in rec.items() if k != "signature"}
            msg = canonical_json_bytes(body_no_sig)
            cell_sigs = [s for s in sigs if isinstance(s, dict) and s.get("role") != "approver"]
            for s in cell_sigs:
                if s.get("alg") in {pqsig.PROFILE_HYBRID, *pqsig.LEGACY_ALGS}:
                    if cell_pub is not None:
                        pq_kid = s.get("pq_kid")
                        res = pqsig.verify(
                            cell_pub,
                            msg,
                            s.get("sig") if isinstance(s.get("sig"), str) else None,
                            alg=str(s.get("alg")),
                            require_pq=require_pq,
                            pq_kid=pq_kid if isinstance(pq_kid, str) and pq_kid else None,
                        )
                        if not res.ok:
                            errors.append(f"change chain {rel}: signature rejected: {res.reason}")
                            break
                elif s.get("alg") == "sha256":
                    if cell_pub is not None:
                        errors.append(f"change chain {rel}: unsigned sha256 downgrade in signed cell")
                        break
                    try:
                        raw_sig = base64.b64decode(s.get("sig", ""), validate=True)
                    except (binascii.Error, ValueError):
                        errors.append(f"change chain {rel}: malformed base64 signature")
                        break
                    if raw_sig != hashlib.sha256(msg).digest():
                        errors.append(f"change chain {rel}: sha256 digest mismatch")
                        break
            if len(errors) > ch_errors_before:
                break
            state_rel = f"{change_prefix}{seq}.state.json"
            if state_rel in files_map:
                try:
                    st_doc = json.loads(files_map[state_rel].decode("utf-8"))
                    st_sha = hashlib.sha256(canonical_json_bytes(st_doc)).hexdigest()
                    if st_sha != (rec.get("after") or {}).get("state_sha256"):
                        errors.append(f"change chain {state_rel}: state_sha256 mismatch")
                        break
                except Exception as exc:
                    errors.append(f"change chain {state_rel}: invalid state JSON ({exc})")
                    break
            prev_sha = record_sha256(rec)
            change_records_verified += 1
        change_chain_verified = len(errors) == ch_errors_before

    return ComplianceVerifyResult(
        valid=(len(errors) == 0),
        target=target_str,
        manifest_sha256=recorded_digest if isinstance(recorded_digest, str) else None,
        files_verified=verified_count,
        errors=errors,
        warnings=warnings,
        passport_verified=passport_verified,
        passport_sha256=passport_sha256,
        change_chain_verified=change_chain_verified,
        change_records_verified=change_records_verified,
    )


__all__ = [
    "COMPLIANCE_SCHEMA_VERSION",
    "CompliancePackResult",
    "ComplianceVerifyResult",
    "DEFAULT_ZIP_FILENAME",
    "ISO_13850_HARDWARE_BOUNDARY_ATTESTATION",
    "explain_incomplete_controls",
    "generate_compliance_pack",
    "verify_compliance_pack",
]
