"""1-command offline handover wizard (`robot-gate handover`).

Produces "the record that leaves the building" in one offline, strictly read-only
(L0_OBSERVE, 0% motor motion) command:
  1. Auto-initializes the cell workspace if not yet initialized (preset ROBOT.md,
     pqc-hybrid-v1 ML-DSA-65 + Ed25519 keygen, signed ROBOT.md + envelope.json +
     gate.yaml, L0_OBSERVE trust ladder, static baseline profile).
  2. Ensures a signed `foreseen_changes.yaml` exists and records a signed
     Change Check entry (baseline or latest diff).
  3. Runs the 4-stage deterministic `robot-gate check --sim-only` plus change
     control enforcement, failing closed on any failure or unconfirmed review.
  4. Builds the EU Machinery Regulation (EU) 2023/1230 compliance pack
     (`--profile eu-2023-1230 --lang en|de|fr`) and signed Cell Passport
     (`GRAFT_CELL_PASSPORT.json`), and assembles a clean handover folder + ZIP
     with strictly ZERO private keys.
  5. Generates a standalone, zero-external-dependency `START_HERE_BUYER.html`
     and plain-English `VERIFY_OFFLINE.md` explaining what is inside, how to
     verify in 5 seconds offline, and the explicit 0 PL/SIL hardware boundary.
  6. Self-verifies both the handover folder and ZIP offline before returning.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import html
import json
import shutil
import tempfile
import time
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import yaml

from . import __version__, pqsig
from . import changes as _changes
from . import foreseen as _foreseen
from .bounded_bridge import (
    build_envelope_doc,
    canonical_json_bytes,
    sign_envelope_doc,
    validate_envelope_doc,
)
from .changes import CHANGES_DIR, GENESIS, record_sha256
from .compliance_pack import (
    DEFAULT_ZIP_FILENAME,
    _contains_private_key_material,
    _find_private_key,
    _find_public_key,
    _is_private_key_name,
    generate_compliance_pack,
    verify_compliance_pack,
)
from .eu_compliance import (
    EU_PROFILE_NAME,
    GRAFT_VENDOR_STATEMENT,
    NON_SAFETY_COMPONENT_DECLARATION,
    SUPPORTED_PACK_LANGUAGES,
)
from .gate import GateConfig, GateReceipt, resolve_key_file, run_gate_check
from .manifest import (
    PRESET_EMBODIMENTS,
    EmbodimentSpec,
    generate_signing_keypair,
    load_manifest,
    manifest_lock,
    render_preset_manifest,
    sign_manifest,
)
from .passport import (
    PASSPORT_FILENAME,
    PASSPORT_RETENTION_YEARS,
    VERIFY_OFFLINE_FILENAME,
    verify_cell_passport,
)
from .telemetry import StaticBaselineProvider
from .trust import TrustLadder

BUYER_HTML_FILENAME = "START_HERE_BUYER.html"
DEFAULT_HANDOVER_DIRNAME = "handover-bundle"
VERIFY_WEB_URL = "https://graftrobotics.ai/verify/"

HANDOVER_BOUNDARY_STATEMENT = (
    "MANDATORY HARDWARE SAFETY BOUNDARY (0 PL/SIL CREDIT): "
    + NON_SAFETY_COMPONENT_DECLARATION
)

EXTRA_HANDOVER_PRESETS: dict[str, dict[str, Any]] = {
    "kuka-iiwa14": {
        "hal_driver": "castor_hal.drivers.kuka_fri",
        "dof": 7,
        "workspace_box_m": {"x": [-0.80, 0.80], "y": [-0.70, 0.70], "z": [0.05, 1.05]},
        "exclusion_boxes_m": [
            {"name": "operator_front_keepout", "min": [-0.85, -0.80, 0.00], "max": [-0.55, 0.80, 1.25]}
        ],
        "max_tcp_velocity_mps": 0.45,
        "max_contact_force_n": 65.0,
        "min_bus_voltage_v": 46.0,
        "max_temp_c": 60.0,
        "max_joint_drift_rad": 0.01,
        "max_tcp_drift_mm": 0.10,
    },
    "fanuc-crx10": {
        "hal_driver": "castor_hal.drivers.fanuc_crx",
        "dof": 6,
        "workspace_box_m": {"x": [-0.85, 0.85], "y": [-0.75, 0.75], "z": [0.05, 1.05]},
        "exclusion_boxes_m": [
            {"name": "operator_front_keepout", "min": [-0.90, -0.85, 0.00], "max": [-0.60, 0.85, 1.25]}
        ],
        "max_tcp_velocity_mps": 0.50,
        "max_contact_force_n": 65.0,
        "min_bus_voltage_v": 46.0,
        "max_temp_c": 60.0,
        "max_joint_drift_rad": 0.01,
        "max_tcp_drift_mm": 0.10,
    },
}

HANDOVER_PRESET_CHOICES: tuple[str, ...] = tuple(sorted(set(PRESET_EMBODIMENTS) | set(EXTRA_HANDOVER_PRESETS)))


class HandoverError(RuntimeError):
    """Raised when the handover wizard fails closed at any step."""

    def __init__(self, message: str, *, exit_code: int = 1, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.exit_code = exit_code
        self.details = details or {}


@dataclass(frozen=True)
class HandoverVerifyResult:
    valid: bool
    target: str
    files_verified: int
    passport_sha256: str | None = None
    manifest_sha256: str | None = None
    change_records_verified: int = 0
    foreseen_valid: bool = False
    private_keys_found: int = 0
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class HandoverResult:
    workspace_dir: Path
    output_dir: Path
    zip_path: Path
    buyer_html_path: Path
    verify_card_path: Path
    passport_path: Path
    compliance_pack_zip_path: Path
    public_key_path: Path
    foreseen_path: Path
    changes_dir: Path
    embodiment: str
    organization: str
    integrator: str | None
    engineer: str | None
    commissioned_date: str | None
    lang: str
    profile: str
    trust_level: str
    sim_only: bool
    initialized_workspace: bool
    created_foreseen: bool
    change_seq: int | None
    change_verdict: str | None
    change_record_count: int
    passport_id: str
    passport_sha256: str
    manifest_sha256: str
    signature_profile: str
    signer_kid: str
    signer_pq_kid: str | None
    files_verified: int
    private_keys_bundled: int
    elapsed_ms: int
    verification: HandoverVerifyResult
    zip_verification: HandoverVerifyResult

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": True,
            "workspace_dir": str(self.workspace_dir),
            "output_dir": str(self.output_dir),
            "zip_path": str(self.zip_path),
            "buyer_html_path": str(self.buyer_html_path),
            "verify_card_path": str(self.verify_card_path),
            "passport_path": str(self.passport_path),
            "compliance_pack_zip_path": str(self.compliance_pack_zip_path),
            "public_key_path": str(self.public_key_path),
            "foreseen_path": str(self.foreseen_path),
            "changes_dir": str(self.changes_dir),
            "embodiment": self.embodiment,
            "organization": self.organization,
            "integrator": self.integrator,
            "engineer": self.engineer,
            "commissioned_date": self.commissioned_date,
            "lang": self.lang,
            "profile": self.profile,
            "trust_level": self.trust_level,
            "sim_only": self.sim_only,
            "initialized_workspace": self.initialized_workspace,
            "created_foreseen": self.created_foreseen,
            "change_seq": self.change_seq,
            "change_verdict": self.change_verdict,
            "change_record_count": self.change_record_count,
            "passport_id": self.passport_id,
            "passport_sha256": self.passport_sha256,
            "manifest_sha256": self.manifest_sha256,
            "signature_profile": self.signature_profile,
            "signer_kid": self.signer_kid,
            "signer_pq_kid": self.signer_pq_kid,
            "files_verified": self.files_verified,
            "private_keys_bundled": self.private_keys_bundled,
            "elapsed_ms": self.elapsed_ms,
            "safety_credit": "0_PL_SIL",
            "verification": self.verification.to_dict(),
            "zip_verification": self.zip_verification.to_dict(),
        }


def _is_forbidden_handover_key_file(rel_posix: str, raw: bytes) -> bool:
    """Return True if a file is any private key or non-public .pem key file."""
    if _is_private_key_name(rel_posix):
        return True
    if _contains_private_key_material(raw):
        return True
    name = Path(rel_posix).name.lower()
    if name.endswith(".pem") and name != "signer.pub.pem":
        # Only an explicit public key PEM with zero private material is permitted at handover top level.
        if b"-----BEGIN PUBLIC KEY-----" not in raw:
            return True
    return False


def _resolve_output_paths(workspace_dir: Path, out: Path | str | None) -> tuple[Path, Path]:
    if out is None:
        out_dir = (workspace_dir / DEFAULT_HANDOVER_DIRNAME).resolve()
        out_zip = (workspace_dir / f"{DEFAULT_HANDOVER_DIRNAME}.zip").resolve()
        return out_dir, out_zip
    raw_out = Path(out).expanduser().resolve()
    if raw_out.suffix.lower() == ".zip":
        out_zip = raw_out
        out_dir = raw_out.with_suffix("")
    else:
        out_dir = raw_out
        out_zip = out_dir.parent / f"{out_dir.name}.zip"
    return out_dir, out_zip


def _prepare_output_dir(workspace_dir: Path, out_dir: Path, *, force: bool) -> None:
    if out_dir == workspace_dir:
        raise HandoverError(
            "Output directory must not be the workspace root directory; choose a subfolder such as ./handover-bundle.",
            exit_code=2,
        )
    # The cell's own state folder (HOLD file, audit log, keys) is never an output folder: with
    # --force the folder below is emptied, which would drop a latched HOLD at the next start.
    state_dir = workspace_dir / ".robot-gate"
    if out_dir == state_dir or state_dir in out_dir.parents:
        raise HandoverError(
            "Output directory must not be inside the cell's .robot-gate folder; choose a subfolder such as ./handover-bundle.",
            exit_code=2,
        )
    try:
        workspace_dir.relative_to(out_dir)
        raise HandoverError(
            "Output directory must not be an ancestor of the workspace directory.",
            exit_code=2,
        )
    except ValueError:
        pass

    if out_dir.exists():
        if not out_dir.is_dir():
            raise HandoverError(f"Output path exists and is not a directory: {out_dir}", exit_code=2)
        entries = list(out_dir.iterdir())
        if entries:
            looks_like_handover = (
                (out_dir / BUYER_HTML_FILENAME).is_file()
                or (out_dir / PASSPORT_FILENAME).is_file()
            )
            if not force and not looks_like_handover:
                raise HandoverError(
                    f"Output directory exists and is not empty: {out_dir} (pass --force to overwrite)",
                    exit_code=2,
                )
            for child in entries:
                if child.is_dir() and not child.is_symlink():
                    shutil.rmtree(child)
                else:
                    child.unlink()
    out_dir.mkdir(parents=True, exist_ok=True)


def _render_handover_manifest(preset: str, organization: str) -> str:
    if preset in PRESET_EMBODIMENTS:
        return render_preset_manifest(preset, organization=organization)
    if preset in EXTRA_HANDOVER_PRESETS:
        doc = {
            "schema_version": "1.1",
            "organization": organization,
            "hardware_safety_boundary": {"statement": NON_SAFETY_COMPONENT_DECLARATION},
            "embodiments": {
                preset.replace("-", "_"): {
                    **EXTRA_HANDOVER_PRESETS[preset],
                    "allowed_tools": list(EmbodimentSpec.allowed_tools),
                }
            },
        }
        return yaml.safe_dump(doc, sort_keys=False)
    raise HandoverError(
        f"Unknown preset '{preset}'. Choose from: {', '.join(HANDOVER_PRESET_CHOICES)}",
        exit_code=2,
    )


def _refuse_if_served(root: Path) -> None:
    """A HandoverError (exit 2, ``GATE_ALREADY_SERVING``) when a gate serves ``root`` now: the
    scaffold writes a new ROBOT.md and cell key, never under a serving gate."""
    from .gate import CODE_GATE_ALREADY_SERVING, serving_gate_info, serving_refusal_sentence

    if serving_gate_info(root) is not None:
        raise HandoverError(
            serving_refusal_sentence(root), exit_code=2, details={"code": CODE_GATE_ALREADY_SERVING}
        )


def _auto_initialize_workspace(
    root: Path,
    *,
    preset: str,
    organization: str,
    kid: str,
) -> tuple[GateConfig, str]:
    if preset not in HANDOVER_PRESET_CHOICES:
        raise HandoverError(
            f"Unknown preset '{preset}'. Choose from: {', '.join(HANDOVER_PRESET_CHOICES)}",
            exit_code=2,
        )
    _refuse_if_served(root)
    root.mkdir(parents=True, exist_ok=True)
    manifest_path = root / "ROBOT.md"
    gate_yaml = root / "gate.yaml"

    emb_name = preset.replace("-", "_")
    cfg = GateConfig(
        embodiment=emb_name,
        require_signed_manifest=True,
        signing_kid=kid,
    )
    priv = root / str(cfg.private_key_path)
    pub = root / str(cfg.public_key_path)
    # Under the manifest lock every writer of ROBOT.md holds.
    with manifest_lock(root):
        _refuse_if_served(root)
        manifest_path.write_text(
            _render_handover_manifest(preset, organization=organization),
            encoding="utf-8",
        )
        generate_signing_keypair(priv, pub)
        sign_manifest(manifest_path, priv, cfg.signing_kid)

    # Strictly L0_OBSERVE (motors locked, read-only default)
    trust_path = root / ".robot-gate" / "trust_ladder.json"
    TrustLadder(state_path=trust_path).get(cfg.embodiment)

    cfg.save(gate_yaml)

    manifest = load_manifest(manifest_path)
    emb = manifest.get_embodiment(cfg.embodiment)
    StaticBaselineProvider().read_snapshot(emb).save(root / cfg.hardware_profile_path)

    # Build, validate, and pqc-hybrid-v1 sign Envelope 0.2 at root envelope.json
    env_doc = build_envelope_doc(
        machine_id=emb.name,
        workspace_min=emb.workspace.bmin,
        workspace_max=emb.workspace.bmax,
        exclusions=[(ex.name, ex.bmin, ex.bmax) for ex in emb.exclusions],
        max_tcp_velocity_mps=emb.max_tcp_velocity_mps,
        max_contact_force_n=emb.max_contact_force_n,
        frame="base_link",
    )
    env_ok, env_note = validate_envelope_doc(env_doc)
    if not env_ok:
        raise HandoverError(f"Generated Envelope 0.2 failed validation: {env_note}", exit_code=1)
    signed_env, _env_kid = sign_envelope_doc(env_doc, priv)
    (root / "envelope.json").write_text(json.dumps(signed_env, indent=2) + "\n", encoding="utf-8")

    return cfg, emb.name


def _ensure_signed_foreseen(
    root: Path,
    cfg: GateConfig,
    *,
    declared_by: str,
    risk_assessment_ref: str,
    priv_key_path: Path | None,
    require_pq: bool,
) -> tuple[_foreseen.Foreseen, bool]:
    foreseen_path = root / cfg.foreseen_path
    created = False
    if not foreseen_path.exists():
        if priv_key_path is None or not priv_key_path.exists():
            raise HandoverError(
                "No signing key found to sign foreseen_changes.yaml. "
                "Initialize with `robot-gate init --sign` or pass a fresh directory.",
                exit_code=2,
            )
        state = _changes.capture_state(root, cfg)
        tpl = _foreseen.template(state)
        doc = yaml.safe_load(tpl)
        if not isinstance(doc, dict):
            raise HandoverError("Could not build default foreseen_changes.yaml template.", exit_code=1)
        doc["declared_by"] = declared_by.strip() or "Commissioning Engineer"
        doc["declared_on"] = time.strftime("%Y-%m-%d", time.gmtime())
        doc["risk_assessment_ref"] = risk_assessment_ref.strip()
        header = (
            "# Foreseen changes declared for this robot cell (draft format 0.1).\n"
            "# Lists changes covered by the cell risk assessment. Anything outside these rules\n"
            "# requires a named person to review and decide.\n"
        )
        foreseen_path.write_text(header + yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
        try:
            _foreseen.sign(foreseen_path, priv_key_path, cfg.signing_kid)
        except (_foreseen.ForeseenError, ValueError, OSError) as exc:
            raise HandoverError(f"Failed to sign foreseen_changes.yaml: {exc}", exit_code=1) from exc
        created = True

    pub_rel = cfg.foreseen_public_key_path or cfg.public_key_path
    pub_path = resolve_key_file(root / pub_rel) if pub_rel else None
    loaded = _foreseen.load(foreseen_path, pub_path, require_pq=require_pq)
    if not loaded.usable:
        raise HandoverError(
            f"foreseen_changes.yaml is {loaded.status}: {loaded.error or 'invalid or unsigned file'}",
            exit_code=1,
        )
    return loaded, created


def _stage_failure_message(receipt: GateReceipt) -> str:
    failed = [s for s in receipt.stages if s.status == "FAIL"]
    if not failed:
        return "Pre-flight gate check did not pass in sim-only mode."
    parts = [f"{s.name}: {s.summary}" for s in failed]
    return "Pre-flight gate check FAILED (" + "; ".join(parts) + ")"


def _copy_public_key(pub_key_path: Path, out_dir: Path) -> Path:
    raw = pub_key_path.read_bytes()
    if _contains_private_key_material(raw) or _is_private_key_name(pub_key_path.name):
        raise HandoverError(
            f"SECURITY VIOLATION: refusing private key material at {pub_key_path}",
            exit_code=2,
        )
    text = raw.decode("utf-8", errors="ignore")
    is_json = False
    if text.lstrip().startswith("{"):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                if pqsig.looks_like_private_key_json(parsed):
                    raise HandoverError(
                        f"SECURITY VIOLATION: private key JSON refused at {pub_key_path}",
                        exit_code=2,
                    )
                is_json = True
        except ValueError:
            is_json = False

    key_name = "signer.pub.json" if is_json else ("signer.pub.pem" if pub_key_path.suffix.lower() == ".pem" else pub_key_path.name)
    dest = out_dir / key_name
    dest.write_bytes(raw)
    return dest


def _copy_change_chain(root: Path, out_dir: Path) -> tuple[Path, list[str]]:
    src_changes = root / CHANGES_DIR
    dst_changes = out_dir / "changes"
    dst_changes.mkdir(parents=True, exist_ok=True)
    copied: list[str] = []
    if not src_changes.is_dir():
        return dst_changes, copied
    for child in sorted(src_changes.glob("*.json")):
        if not child.is_file():
            continue
        raw = child.read_bytes()
        rel = f"changes/{child.name}"
        if _is_forbidden_handover_key_file(rel, raw):
            raise HandoverError(f"SECURITY VIOLATION: prohibited key material in {child}", exit_code=2)
        (dst_changes / child.name).write_bytes(raw)
        copied.append(rel)
    return dst_changes, copied


def render_handover_verify_md(
    *,
    passport: dict[str, Any],
    pack_zip_name: str,
    key_filename: str,
    change_count: int,
    latest_verdict: str | None,
    lang: str,
) -> str:
    """Render plain-English, CHARTER-compliant VERIFY_OFFLINE.md for the handover folder."""
    cell = passport.get("cell") or {}
    org = cell.get("organization") or "Unspecified Organization"
    embodiment = cell.get("embodiment") or "unknown"
    trust_level = cell.get("trust_level") or "L0_OBSERVE"
    integrator_obj = passport.get("integrator") or {}
    partner_org = integrator_obj.get("partner_org") or org
    engineer = integrator_obj.get("commissioning_engineer") or "Not specified"
    commissioned = integrator_obj.get("commissioning_date") or str(passport.get("issued_at_utc", ""))[:10]
    passport_id = passport.get("passport_id") or "unknown"
    passport_sha = passport.get("passport_sha256") or ""
    sigs = [s for s in (passport.get("signature") or []) if isinstance(s, dict)]
    kid = sigs[0].get("kid", "unknown") if sigs else "unknown"
    pq_kid = sigs[0].get("pq_kid") if sigs else None
    alg = sigs[0].get("alg", "unknown") if sigs else "unknown"
    lineage = passport.get("lineage") or {}
    seq_num = lineage.get("sequence_number", 1)
    retention = lineage.get("retention_years", PASSPORT_RETENTION_YEARS)

    key_id_line = f"`{kid}` (pq_kid: `{pq_kid}`, profile: `{alg}`)" if pq_kid else f"`{kid}` (profile: `{alg}`)"
    verdict_text = latest_verdict or "baseline"

    lines = [
        "# Graft Cell Handover: Offline Verification Card",
        "",
        "This folder is the signed commissioning record for the robot cell below.",
        "Every file can be checked offline on your own computer with zero account and zero upload.",
        "",
        "## Cell Summary",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Organization | {org} |",
        f"| Integrator | {partner_org} |",
        f"| Commissioning engineer | {engineer} |",
        f"| Commissioning date | {commissioned} |",
        f"| Robot embodiment | `{embodiment}` |",
        f"| Trust level at handover | `{trust_level}` (read-only, motors locked) |",
        f"| Gate check mode | `--sim-only` (Stage 2 hardware drift is NOT_MEASURED until live check runs) |",
        f"| Cell Passport ID | `{passport_id}` (revision #{seq_num}) |",
        f"| Passport SHA-256 | `{passport_sha}` |",
        f"| Signer public key ID | {key_id_line} |",
        f"| Change Check chain | {change_count} signed record(s), latest verdict: `{verdict_text}` |",
        f"| Compliance pack profile | EU Machinery Regulation (EU) 2023/1230 (`lang={lang}`) |",
        "",
        "## What Is Inside This Folder",
        "",
        f"- `{BUYER_HTML_FILENAME}`: Plain-English standalone HTML guide for buyers, EHS officers, insurers, and auditors (zero external dependencies).",
        f"- `{PASSPORT_FILENAME}`: Signed `graft.cell_passport/0.1` Cell Passport carrying bounds summary, lineage metadata, and cryptographic signature.",
        f"- `{pack_zip_name}`: Self-contained EU Machinery Regulation (EU) 2023/1230 & ISO 10218:2025 compliance pack (Annex IV index & checklist, Annex V DoC/DoI drafts, ISO 12100 risk register CSV/JSON, CRA CycloneDX/SPDX/OpenVEX SBOM, EU AI Act governance card, Digital Instructions, signed `ROBOT.md` & `envelope.json`, and SHA-256 audit log).",
        "- `foreseen_changes.yaml`: Signed declaration of cell changes covered by the risk assessment.",
        "- `changes/`: Signed, SHA-256 hash-chained Change Check records for this cell.",
        f"- `{key_filename}`: Signer PUBLIC verification key only. Zero private keys are included in this folder or ZIP.",
        "",
        "## Verify In 5 Seconds (Zero Upload)",
        "",
        "First, confirm the signer key ID above with the integrator through a separate channel (for example their website or a separate email). A public key shipped inside the same folder proves internal consistency; confirming the key ID out of band ties it to the integrator.",
        "",
        "### Option 1: Browser (0 bytes uploaded, offline Rust WebAssembly)",
        "",
        f"1. Open {VERIFY_WEB_URL}",
        f"2. Drag and drop `{PASSPORT_FILENAME}`, `{pack_zip_name}`, or any file in `changes/` (together with `{key_filename}`).",
        "3. The verifier checks the SHA-256 hashes, ML-DSA-65 + Ed25519 signatures, and safety boundary locally inside your browser. Zero bytes are uploaded.",
        "",
        "### Option 2: Command Line (100% offline)",
        "",
        "```bash",
        f"uvx robot-gate compliance-pack --verify {pack_zip_name}",
        f"uvx robot-gate passport verify {PASSPORT_FILENAME} --key {key_filename}",
        "```",
        "",
        "To require post-quantum hybrid signatures (`pqc-hybrid-v1`: ML-DSA-65 + Ed25519), append `--require-pq` to either command.",
        "",
        "## Mandatory Hardware Safety Boundary (0 PL/SIL Credit)",
        "",
        f"> {HANDOVER_BOUNDARY_STATEMENT}",
        "",
        "A passing signature check proves only that the files have not changed since they were signed by the listed key.",
        "It does not establish that the physical cell is safe or that limits fit the task, and records never decide whether a modification is substantial under Regulation (EU) 2023/1230 Art. 3(16). The manufacturer, integrator, or their consultant makes those decisions.",
        "",
        "## Retention & Open Format",
        "",
        f"Retain these handover records for at least {retention} years to align with Regulation (EU) 2023/1230 Annex IV technical documentation retention.",
        "The record format (`graft.cell_passport/0.1`) is open and the verification tools are Apache-2.0 open source, so you can verify these files offline without Graft Robotics.",
        "",
        GRAFT_VENDOR_STATEMENT,
        "",
    ]
    return "\n".join(lines)


def render_buyer_start_here_html(
    *,
    passport: dict[str, Any],
    manifest: dict[str, Any],
    pack_zip_name: str,
    key_filename: str,
    change_count: int,
    latest_verdict: str | None,
    lang: str,
) -> str:
    """Render a zero-external-dependency, standalone printable START_HERE_BUYER.html."""
    e = html.escape
    html_lang = lang if lang in SUPPORTED_PACK_LANGUAGES else "en"

    cell = passport.get("cell") or {}
    org = str(cell.get("organization") or "Unspecified Organization")
    embodiment = str(cell.get("embodiment") or "unknown")
    trust_level = str(cell.get("trust_level") or "L0_OBSERVE")
    integrator_obj = passport.get("integrator") or {}
    partner_org = str(integrator_obj.get("partner_org") or org)
    engineer = str(integrator_obj.get("commissioning_engineer") or "Not specified")
    commissioned = str(integrator_obj.get("commissioning_date") or str(passport.get("issued_at_utc", ""))[:10])
    passport_id = str(passport.get("passport_id") or "unknown")
    passport_sha = str(passport.get("passport_sha256") or "")
    manifest_sha = str(manifest.get("manifest_sha256") or "")
    sigs = [s for s in (passport.get("signature") or []) if isinstance(s, dict)]
    kid = str(sigs[0].get("kid", "unknown")) if sigs else "unknown"
    pq_kid = str(sigs[0].get("pq_kid") or "none") if sigs else "none"
    alg = str(sigs[0].get("alg", "unknown")) if sigs else "unknown"
    lineage = passport.get("lineage") or {}
    seq_num = int(lineage.get("sequence_number", 1))
    retention = int(lineage.get("retention_years", PASSPORT_RETENTION_YEARS))
    generated_utc = str(passport.get("issued_at_utc") or manifest.get("generated_at_utc") or "")
    verdict_text = str(latest_verdict or "baseline")

    copy_map = {
        "en": {
            "eyebrow": "GRAFT ROBOTICS | COMMISSIONING HANDOVER RECORD",
            "title": "Start Here: Robot Cell Handover & Offline Verification Guide",
            "subtitle": "Plain-English guide for factory buyers, EHS officers, commercial insurers, and EU 2023/1230 auditors.",
            "verify_heading": "Verify This Folder In 5 Seconds (Zero Upload)",
            "contents_heading": "What Is Inside This Handover Folder",
            "facts_heading": "Signed Cell & Commissioning Facts",
            "limits_heading": "What A Passing Check Means (And Does Not Mean)",
        },
        "de": {
            "eyebrow": "GRAFT ROBOTICS | UEBERGABEDOKUMENTATION DER ROBOTERZELLE",
            "title": "Start Here: Uebergabe & Offline-Pruefung (EU 2023/1230)",
            "subtitle": "Uebersicht fuer Betreiber, Sicherheitsfachkraefte, Versicherer und Pruefer (0 Byte Upload).",
            "verify_heading": "In 5 Sekunden offline pruefen (0 Byte Upload)",
            "contents_heading": "Inhalt dieses Uebergabeordners",
            "facts_heading": "Signierte Zellen- und Inbetriebnahmedaten",
            "limits_heading": "Was eine bestandene Pruefung aussagt (und was nicht)",
        },
        "fr": {
            "eyebrow": "GRAFT ROBOTICS | DOSSIER DE REMISE DE CELLULE ROBOT",
            "title": "Start Here: Remise Cellule & Verification Hors Ligne (UE 2023/1230)",
            "subtitle": "Guide clair pour acheteurs industriels, responsables HSE, assureurs et auditeurs (0 octet envoye).",
            "verify_heading": "Verifier ce dossier en 5 secondes (0 octet envoye)",
            "contents_heading": "Contenu de ce dossier de remise",
            "facts_heading": "Faits signes de la cellule et mise en service",
            "limits_heading": "Ce que signifie une verification reussie (et ce qu elle ne signifie pas)",
        },
    }
    copy = copy_map[html_lang]

    return f"""<!DOCTYPE html>
<html lang="{e(html_lang)}">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Start Here: Handover Record ({e(embodiment)})</title>
<style>
  :root {{
    --paper: #f5f2eb;
    --card: #fffdf9;
    --sand: #eae4d7;
    --line: #dad2c3;
    --ink: #181715;
    --ink-soft: #57524a;
    --ink-muted: #767066;
    --moss: #1f6f4a;
    --moss-soft: #e3f2ea;
    --vermilion: #e85d2a;
    --vermilion-soft: #fdebe4;
    --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 28px 18px 48px;
    background: var(--paper);
    color: var(--ink);
    font-family: var(--font-sans);
    font-size: 15px;
    line-height: 1.55;
  }}
  .wrap {{ max-width: 960px; margin: 0 auto; }}
  header.hero {{
    background: var(--card);
    border: 1px solid var(--line);
    border-top: 4px solid var(--ink);
    border-radius: 14px;
    padding: 24px 26px;
    margin-bottom: 18px;
  }}
  .eyebrow {{
    font-family: var(--font-mono);
    font-size: 11px;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--ink-muted);
    margin: 0 0 6px;
  }}
  h1 {{ margin: 0 0 8px; font-size: 25px; line-height: 1.2; }}
  h2 {{
    margin: 0 0 12px;
    font-size: 18px;
    padding-bottom: 8px;
    border-bottom: 1px solid var(--line);
  }}
  h3 {{ margin: 14px 0 6px; font-size: 14px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--ink-soft); }}
  .subtitle {{ margin: 0; color: var(--ink-soft); }}
  .boundary {{
    background: var(--vermilion-soft);
    border: 1.5px solid var(--vermilion);
    border-radius: 12px;
    padding: 16px 20px;
    margin-bottom: 18px;
  }}
  .boundary strong {{ color: #9a2f0c; }}
  .card {{
    background: var(--card);
    border: 1px solid var(--line);
    border-radius: 14px;
    padding: 20px 24px;
    margin-bottom: 18px;
    break-inside: avoid;
  }}
  .grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 10px;
    margin-top: 10px;
  }}
  .kv {{
    background: var(--paper);
    border: 1px solid var(--line);
    border-radius: 8px;
    padding: 10px 12px;
  }}
  .kv .k {{
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--ink-muted);
  }}
  .kv .v {{
    font-weight: 600;
    margin-top: 3px;
    overflow-wrap: anywhere;
    word-break: break-word;
  }}
  .badge {{
    display: inline-block;
    padding: 2px 9px;
    border-radius: 999px;
    font-family: var(--font-mono);
    font-size: 11px;
    font-weight: 700;
    background: var(--moss-soft);
    color: var(--moss);
    border: 1px solid #b7dec9;
  }}
  .verify-box {{
    background: var(--sand);
    border: 1px solid var(--line);
    border-radius: 10px;
    padding: 14px 16px;
    margin: 12px 0;
  }}
  pre {{
    background: #181715;
    color: #f5f2eb;
    padding: 12px 14px;
    border-radius: 8px;
    overflow-x: auto;
    font-family: var(--font-mono);
    font-size: 12.5px;
    line-height: 1.5;
  }}
  code {{
    font-family: var(--font-mono);
    font-size: 13px;
    background: var(--sand);
    padding: 1px 5px;
    border-radius: 4px;
    overflow-wrap: anywhere;
  }}
  pre code {{ background: transparent; padding: 0; color: inherit; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 14px; }}
  th, td {{ text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--line); vertical-align: top; }}
  th {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--ink-muted); background: var(--paper); }}
  a {{ color: var(--moss); font-weight: 600; }}
  footer {{ margin-top: 22px; font-size: 12.5px; color: var(--ink-muted); text-align: center; }}
  @media print {{
    body {{ background: #ffffff; padding: 0; }}
    .card, header.hero, .boundary {{ box-shadow: none; }}
  }}
</style>
</head>
<body>
<div class="wrap">

  <header class="hero">
    <p class="eyebrow">{e(copy['eyebrow'])}</p>
    <h1>{e(copy['title'])}</h1>
    <p class="subtitle">{e(copy['subtitle'])}</p>
    <p style="margin:12px 0 0;">
      <span class="badge">OFFLINE VERIFIED</span>
      <span class="badge">0 PRIVATE KEYS BUNDLED</span>
      <span class="badge">{e(trust_level)}</span>
      <span class="badge">{e(alg)}</span>
    </p>
  </header>

  <section class="boundary" aria-label="Mandatory Hardware Safety Boundary">
    <strong>MANDATORY HARDWARE SAFETY BOUNDARY (0 PL/SIL CREDIT):</strong>
    <p style="margin:6px 0 0;">{e(NON_SAFETY_COMPONENT_DECLARATION)}</p>
  </section>

  <section class="card">
    <h2>1. {e(copy['verify_heading'])}</h2>
    <div class="verify-box">
      <h3>Option A: In Your Browser (0 Bytes Uploaded, Offline Rust WebAssembly)</h3>
      <p style="margin:6px 0;">
        Open <a href="{e(VERIFY_WEB_URL)}">{e(VERIFY_WEB_URL)}</a> and drag and drop
        <code>{e(PASSPORT_FILENAME)}</code>, <code>{e(pack_zip_name)}</code>, or any signed file from
        <code>changes/</code> together with <code>{e(key_filename)}</code>.
        All SHA-256 hash and ML-DSA-65 + Ed25519 signature checks run locally in your browser using offline Rust WebAssembly.
        Zero bytes are uploaded.
      </p>
    </div>
    <div class="verify-box">
      <h3>Option B: On The Command Line (100% Offline)</h3>
      <pre><code>uvx robot-gate compliance-pack --verify {e(pack_zip_name)}
uvx robot-gate passport verify {e(PASSPORT_FILENAME)} --key {e(key_filename)}</code></pre>
      <p style="margin:6px 0 0; font-size:13.5px; color:var(--ink-soft);">
        Confirm the signer key ID (<code>{e(kid)}</code>) with <strong>{e(partner_org)}</strong> via a separate channel
        (their website or a separate email) so the key cannot be substituted with the folder.
      </p>
    </div>
  </section>

  <section class="card">
    <h2>2. {e(copy['contents_heading'])}</h2>
    <table>
      <thead>
        <tr><th>File / Folder</th><th>Role In Commissioning Record</th></tr>
      </thead>
      <tbody>
        <tr>
          <td><code>{e(PASSPORT_FILENAME)}</code></td>
          <td>Signed <code>graft.cell_passport/0.1</code> Cell Passport (revision #{seq_num}) with bounds summary, integrator attribution, and 10-year Annex IV lineage link.</td>
        </tr>
        <tr>
          <td><code>{e(pack_zip_name)}</code></td>
          <td>Self-contained EU Machinery Regulation (EU) 2023/1230 &amp; ISO 10218:2025 compliance pack (<code>compliance_manifest.json</code>, <code>compliance_dossier.html</code>, Annex IV index &amp; checklist, Annex V DoC/DoI drafts, ISO 12100 risk register CSV/JSON, CRA CycloneDX/SPDX/OpenVEX SBOM, EU AI Act system card, Digital Instructions, signed <code>ROBOT.md</code> &amp; <code>envelope.json</code>, and SHA-256 audit log).</td>
        </tr>
        <tr>
          <td><code>foreseen_changes.yaml</code></td>
          <td>Signed declaration of cell changes foreseen in the risk assessment. Changes outside these rules require a named person to review and confirm.</td>
        </tr>
        <tr>
          <td><code>changes/</code></td>
          <td>Signed, SHA-256 hash-chained Change Check chain ({change_count} record(s); latest verdict: <code>{e(verdict_text)}</code>).</td>
        </tr>
        <tr>
          <td><code>{e(key_filename)}</code></td>
          <td>Signer PUBLIC verification key only. Strictly zero private keys are copied into this handover folder or ZIP archive.</td>
        </tr>
        <tr>
          <td><code>{e(VERIFY_OFFLINE_FILENAME)}</code></td>
          <td>Plain-English Markdown verification card with copy-paste CLI commands for auditors and insurers.</td>
        </tr>
      </tbody>
    </table>
  </section>

  <section class="card">
    <h2>3. {e(copy['facts_heading'])}</h2>
    <div class="grid">
      <div class="kv"><div class="k">Integrator</div><div class="v">{e(partner_org)}</div></div>
      <div class="kv"><div class="k">Commissioning Engineer</div><div class="v">{e(engineer)}</div></div>
      <div class="kv"><div class="k">Commissioning Date</div><div class="v">{e(commissioned)}</div></div>
      <div class="kv"><div class="k">Organization</div><div class="v">{e(org)}</div></div>
      <div class="kv"><div class="k">Robot Embodiment</div><div class="v"><code>{e(embodiment)}</code></div></div>
      <div class="kv"><div class="k">Trust Level</div><div class="v"><code>{e(trust_level)}</code> (read-only, 0% motor motion)</div></div>
      <div class="kv"><div class="k">Gate Check Mode</div><div class="v"><code>--sim-only</code> (Stage 2 hardware drift: NOT_MEASURED until live run)</div></div>
      <div class="kv"><div class="k">Signature Profile</div><div class="v"><code>{e(alg)}</code></div></div>
      <div class="kv"><div class="k">Signer Key ID (kid)</div><div class="v"><code>{e(kid)}</code></div></div>
      <div class="kv"><div class="k">Post-Quantum Key ID (pq_kid)</div><div class="v"><code>{e(pq_kid)}</code></div></div>
      <div class="kv"><div class="k">Cell Passport ID</div><div class="v"><code>{e(passport_id)}</code> (rev #{seq_num})</div></div>
      <div class="kv"><div class="k">Passport SHA-256</div><div class="v"><code>{e(passport_sha)}</code></div></div>
      <div class="kv"><div class="k">Compliance Pack SHA-256</div><div class="v"><code>{e(manifest_sha)}</code></div></div>
      <div class="kv"><div class="k">Generated UTC</div><div class="v"><code>{e(generated_utc)}</code></div></div>
    </div>
  </section>

  <section class="card">
    <h2>4. {e(copy['limits_heading'])}</h2>
    <p style="margin:0 0 10px;">
      A passing verification check proves that these files have not been modified since signing and match the listed public key.
      It does not establish that the physical cell is safe or that workspace limits match your application.
      Records state verifiable facts; the manufacturer, system integrator, or their consultant makes conformity and substantial-modification decisions under Regulation (EU) 2023/1230.
    </p>
    <p style="margin:0 0 10px;">
      Keep this handover archive for at least <strong>{retention} years</strong> to align with EU 2023/1230 Annex IV technical file retention.
      Because the schema (<code>graft.cell_passport/0.1</code>) is open and the verifier tools are Apache-2.0 open source, these records remain independently verifiable offline without Graft Robotics.
    </p>
    <p style="margin:0; font-size:13px; color:var(--ink-soft);">
      {e(GRAFT_VENDOR_STATEMENT)}
    </p>
  </section>

  <footer>
    Generated offline by <code>robot-gate {e(__version__)}</code> (Apache-2.0) | Zero network calls | Zero external assets
  </footer>

</div>
</body>
</html>
"""


def _verify_changes_dir(changes_dir: Path, pub: pqsig.PublicKeys | None, *, require_pq: bool) -> tuple[int, list[str]]:
    errors: list[str] = []
    if not changes_dir.is_dir():
        return 0, ["changes/ directory missing from handover bundle"]
    rec_files = sorted(
        (p for p in changes_dir.glob("*.json") if p.is_file() and not p.name.endswith(".state.json")),
        key=lambda p: int(p.stem) if p.stem.isdigit() else 0,
    )
    if not rec_files:
        return 0, ["changes/ directory contains no Change Check records"]

    prev_sha = GENESIS
    verified = 0
    for expected_seq, rec_path in enumerate(rec_files, start=1):
        try:
            rec = json.loads(rec_path.read_text(encoding="utf-8"))
            if not isinstance(rec, dict):
                raise ValueError("record must be a JSON object")
        except Exception as exc:
            errors.append(f"changes/{rec_path.name}: invalid JSON ({exc})")
            break
        seq = int(rec.get("seq", -1))
        if seq != expected_seq:
            errors.append(f"changes/{rec_path.name}: sequence number is {seq}, expected {expected_seq}")
            break
        if rec.get("prev_record_sha256") != prev_sha:
            errors.append(f"changes/{rec_path.name}: broken prev_record_sha256 hash chain")
            break
        sigs = rec.get("signature") or []
        if not sigs:
            errors.append(f"changes/{rec_path.name}: missing signature")
            break
        body_no_sig = {k: v for k, v in rec.items() if k != "signature"}
        msg = canonical_json_bytes(body_no_sig)
        cell_sigs = [s for s in sigs if isinstance(s, dict) and s.get("role") != "approver"]
        if not cell_sigs:
            errors.append(f"changes/{rec_path.name}: missing cell signature")
            break
        sig_failed = False
        for s in cell_sigs:
            alg = str(s.get("alg", ""))
            if alg in {pqsig.PROFILE_HYBRID, *pqsig.LEGACY_ALGS}:
                if pub is None:
                    errors.append(f"changes/{rec_path.name}: no public key to verify signature")
                    sig_failed = True
                    break
                pq_kid = s.get("pq_kid")
                res = pqsig.verify(
                    pub,
                    msg,
                    s.get("sig") if isinstance(s.get("sig"), str) else None,
                    alg=alg,
                    require_pq=require_pq,
                    pq_kid=pq_kid if isinstance(pq_kid, str) and pq_kid else None,
                )
                if not res.ok:
                    errors.append(f"changes/{rec_path.name}: signature rejected ({res.reason})")
                    sig_failed = True
                    break
            elif alg == "sha256":
                if pub is not None:
                    errors.append(f"changes/{rec_path.name}: unsigned sha256 downgrade in signed handover")
                    sig_failed = True
                    break
                try:
                    raw_sig = base64.b64decode(s.get("sig", ""), validate=True)
                except (binascii.Error, ValueError):
                    errors.append(f"changes/{rec_path.name}: malformed sha256 signature")
                    sig_failed = True
                    break
                if raw_sig != hashlib.sha256(msg).digest():
                    errors.append(f"changes/{rec_path.name}: sha256 digest mismatch")
                    sig_failed = True
                    break
            else:
                errors.append(f"changes/{rec_path.name}: unsupported signature algorithm '{alg}'")
                sig_failed = True
                break
        if sig_failed:
            break

        state_path = changes_dir / f"{seq}.state.json"
        if state_path.is_file():
            try:
                st_doc = json.loads(state_path.read_text(encoding="utf-8"))
                st_sha = hashlib.sha256(canonical_json_bytes(st_doc)).hexdigest()
                if st_sha != (rec.get("after") or {}).get("state_sha256"):
                    errors.append(f"changes/{state_path.name}: state_sha256 mismatch")
                    break
            except Exception as exc:
                errors.append(f"changes/{state_path.name}: invalid state JSON ({exc})")
                break
        prev_sha = record_sha256(rec)
        verified += 1
    return verified, errors


def _verify_handover_dir_internal(target_dir: Path, *, target_label: str, require_pq: bool) -> HandoverVerifyResult:
    errors: list[str] = []
    warnings: list[str] = []
    private_keys_found = 0
    files_checked = 0

    for child in sorted(target_dir.rglob("*")):
        if not child.is_file():
            continue
        rel = child.resolve().relative_to(target_dir.resolve()).as_posix()
        raw = child.read_bytes()
        files_checked += 1
        if _is_forbidden_handover_key_file(rel, raw):
            private_keys_found += 1
            errors.append(f"SECURITY VIOLATION: prohibited key file or private key material found: {rel}")

    for req_name in (BUYER_HTML_FILENAME, VERIFY_OFFLINE_FILENAME, PASSPORT_FILENAME, DEFAULT_ZIP_FILENAME, "foreseen_changes.yaml"):
        if not (target_dir / req_name).is_file():
            errors.append(f"missing required handover file: {req_name}")

    key_candidates = [target_dir / "signer.pub.json", target_dir / "signer.pub.pem"]
    key_path = next((p for p in key_candidates if p.is_file()), None)
    if key_path is None:
        errors.append("missing signer public key (signer.pub.json or signer.pub.pem)")

    pub_keys: pqsig.PublicKeys | None = None
    if key_path is not None:
        pub_keys, pub_err = pqsig.try_load_public_keys(key_path)
        if pub_keys is None:
            errors.append(f"public key unreadable ({key_path.name}): {pub_err}")

    # 1. Verify embedded EU 2023/1230 compliance pack ZIP
    pack_path = target_dir / DEFAULT_ZIP_FILENAME
    manifest_sha256: str | None = None
    pack_passport_sha: str | None = None
    if pack_path.is_file():
        pack_res = verify_compliance_pack(pack_path, require_pq=require_pq)
        manifest_sha256 = pack_res.manifest_sha256
        pack_passport_sha = pack_res.passport_sha256
        warnings.extend(pack_res.warnings)
        if not pack_res.valid:
            errors.extend(f"compliance pack: {err}" for err in pack_res.errors)
        if pack_res.passport_verified is not True:
            errors.append("compliance pack: embedded Cell Passport did not verify")
        if pack_res.change_chain_verified is not True or pack_res.change_records_verified < 1:
            errors.append("compliance pack: embedded Change Check chain missing or invalid")

    # 2. Verify standalone GRAFT_CELL_PASSPORT.json against signer public key
    passport_sha256: str | None = None
    passport_path = target_dir / PASSPORT_FILENAME
    if passport_path.is_file() and key_path is not None:
        try:
            passport_doc = json.loads(passport_path.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"{PASSPORT_FILENAME}: invalid JSON ({exc})")
        else:
            pv = verify_cell_passport(passport_doc, key_path, require_signature=True, require_pq=require_pq)
            passport_sha256 = pv.get("passport_sha256")
            if not pv.get("valid"):
                errors.extend(f"{PASSPORT_FILENAME}: {err}" for err in (pv.get("errors") or ["invalid passport"]))
            if pack_passport_sha and passport_sha256 and pack_passport_sha != passport_sha256:
                errors.append(
                    f"{PASSPORT_FILENAME}: SHA-256 ({passport_sha256}) does not match compliance pack passport ({pack_passport_sha})"
                )

    # 3. Verify signed foreseen_changes.yaml
    foreseen_valid = False
    foreseen_path = target_dir / "foreseen_changes.yaml"
    if foreseen_path.is_file() and key_path is not None:
        f_res = _foreseen.load(foreseen_path, key_path, require_pq=require_pq)
        if f_res.usable:
            foreseen_valid = True
        else:
            errors.append(f"foreseen_changes.yaml: {f_res.status} ({f_res.error})")

    # 4. Verify standalone changes/ chain
    change_count, change_errors = _verify_changes_dir(target_dir / "changes", pub_keys, require_pq=require_pq)
    errors.extend(change_errors)

    return HandoverVerifyResult(
        valid=(len(errors) == 0),
        target=target_label,
        files_verified=files_checked,
        passport_sha256=passport_sha256,
        manifest_sha256=manifest_sha256,
        change_records_verified=change_count,
        foreseen_valid=foreseen_valid,
        private_keys_found=private_keys_found,
        errors=errors,
        warnings=warnings,
    )


def verify_handover_bundle(bundle_path: Path | str, *, require_pq: bool = False) -> HandoverVerifyResult:
    """Offline fail-closed verification of a handover folder or handover .zip archive."""
    target = Path(bundle_path).expanduser().resolve()
    if not target.exists():
        return HandoverVerifyResult(
            valid=False,
            target=str(target),
            files_verified=0,
            errors=[f"handover bundle not found: {target}"],
        )

    if target.is_dir():
        return _verify_handover_dir_internal(target, target_label=str(target), require_pq=require_pq)

    # Verify ZIP archive safely inside a temporary extraction directory
    try:
        with zipfile.ZipFile(target, mode="r") as zf:
            bad_member = zf.testzip()
            if bad_member is not None:
                return HandoverVerifyResult(
                    valid=False,
                    target=str(target),
                    files_verified=0,
                    errors=[f"corrupt ZIP member: {bad_member}"],
                )
            infos = [info for info in zf.infolist() if not info.is_dir()]
            if not infos:
                return HandoverVerifyResult(
                    valid=False,
                    target=str(target),
                    files_verified=0,
                    errors=["handover ZIP archive is empty"],
                )
            with tempfile.TemporaryDirectory(prefix="graft-handover-verify-") as tmp:
                tmp_root = Path(tmp)
                priv_errors: list[str] = []
                priv_found = 0
                top_dirs: set[str] = set()
                for info in infos:
                    norm = info.filename.lstrip("/")
                    parts = Path(norm).parts
                    if not parts or ".." in parts:
                        return HandoverVerifyResult(
                            valid=False,
                            target=str(target),
                            files_verified=0,
                            errors=[f"unsafe ZIP member path: {info.filename}"],
                        )
                    raw = zf.read(info.filename)
                    if _is_forbidden_handover_key_file(norm, raw):
                        priv_found += 1
                        priv_errors.append(f"SECURITY VIOLATION: prohibited key material in ZIP member: {norm}")
                    top_dirs.add(parts[0])
                    dest = tmp_root / Path(*parts)
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(raw)

                if len(top_dirs) == 1:
                    only_dir = tmp_root / next(iter(top_dirs))
                    inspect_root = only_dir if only_dir.is_dir() else tmp_root
                else:
                    inspect_root = tmp_root

                inner = _verify_handover_dir_internal(inspect_root, target_label=str(target), require_pq=require_pq)
                if priv_errors:
                    all_errors = list(dict.fromkeys([*priv_errors, *inner.errors]))
                    return HandoverVerifyResult(
                        valid=False,
                        target=str(target),
                        files_verified=inner.files_verified,
                        passport_sha256=inner.passport_sha256,
                        manifest_sha256=inner.manifest_sha256,
                        change_records_verified=inner.change_records_verified,
                        foreseen_valid=inner.foreseen_valid,
                        private_keys_found=max(priv_found, inner.private_keys_found),
                        errors=all_errors,
                        warnings=inner.warnings,
                    )
                return inner
    except (OSError, zipfile.BadZipFile) as exc:
        return HandoverVerifyResult(
            valid=False,
            target=str(target),
            files_verified=0,
            errors=[f"invalid handover ZIP archive: {exc}"],
        )


def run_handover_wizard(
    *,
    workspace_dir: Path | str = ".",
    preset: str = "ur5e",
    organization: str | None = None,
    integrator: str | None = None,
    engineer: str | None = None,
    commissioned_date: str | None = None,
    partner_id: str | None = None,
    rrn: str | None = None,
    kid: str = "commissioning-1",
    risk_assessment_ref: str | None = None,
    hardware_boundary_path: Path | str | None = None,
    lang: str = "en",
    out: Path | str | None = None,
    require_pq: bool = False,
    force: bool = False,
) -> HandoverResult:
    """Run the 1-command offline handover wizard (L0_OBSERVE, sim-only, fail-closed)."""
    t0 = time.perf_counter()

    norm_lang = str(lang or "en").strip().lower()
    if norm_lang not in SUPPORTED_PACK_LANGUAGES:
        raise HandoverError(
            f"Unsupported language '{lang}'. Supported: {', '.join(SUPPORTED_PACK_LANGUAGES)}",
            exit_code=2,
        )

    root = Path(workspace_dir).expanduser().resolve()
    out_dir, out_zip = _resolve_output_paths(root, out)

    # Validate output directory placement before mutating anything
    if out_dir == root:
        raise HandoverError(
            "Output directory must not be the workspace root directory; choose a subfolder such as ./handover-bundle.",
            exit_code=2,
        )
    try:
        root.relative_to(out_dir)
        raise HandoverError("Output directory must not be an ancestor of the workspace directory.", exit_code=2)
    except ValueError:
        pass

    # Step 1 & 2: Auto-initialize workspace if uninitialized (strictly L0_OBSERVE, pqc-hybrid-v1)
    manifest_path = root / "ROBOT.md"
    gate_yaml = root / "gate.yaml"
    initialized_workspace = False

    if not manifest_path.exists() and not gate_yaml.exists():
        init_org = (organization or integrator or "Graft Robotics").strip()
        cfg, emb_name = _auto_initialize_workspace(
            root,
            preset=preset,
            organization=init_org,
            kid=kid,
        )
        initialized_workspace = True
    elif manifest_path.exists() and gate_yaml.exists():
        cfg = GateConfig.load(gate_yaml)
        emb_name = cfg.embodiment or preset.replace("-", "_")
        trust_path = root / ".robot-gate" / "trust_ladder.json"
        if not trust_path.is_file():
            TrustLadder(state_path=trust_path).get(emb_name)
    else:
        raise HandoverError(
            f"Workspace {root} is partially initialized (missing {'gate.yaml' if manifest_path.exists() else 'ROBOT.md'}). "
            "Run `robot-gate init --sign` or use a fresh directory.",
            exit_code=2,
        )

    # Resolve public and private keys (private key is NEVER copied out of workspace)
    pub_key_path = _find_public_key(root, cfg)
    priv_key_path = _find_private_key(root, cfg)
    if pub_key_path is None or priv_key_path is None:
        raise HandoverError(
            f"Workspace {root} has no signing keypair. Run `robot-gate init --dir {root} --sign` or use a fresh directory.",
            exit_code=2,
        )

    pub_keys_loaded, pub_problem = pqsig.try_load_public_keys(pub_key_path)
    if pub_keys_loaded is None:
        raise HandoverError(f"Workspace public key unreadable ({pub_key_path}): {pub_problem}", exit_code=2)
    effective_require_pq = bool(require_pq or pub_keys_loaded.is_hybrid)

    # Determine effective organization, declared_by, and commissioning metadata
    loaded_manifest = load_manifest(root / cfg.manifest_path)
    emb_spec = loaded_manifest.get_embodiment(cfg.embodiment)
    emb_name = emb_spec.name
    effective_org = (
        organization
        or str(loaded_manifest.data.get("organization") or "").strip()
        or integrator
        or "Graft Robotics"
    )
    if engineer and integrator:
        declared_by = f"{engineer.strip()} ({integrator.strip()})"
    else:
        declared_by = (integrator or engineer or effective_org).strip()
    today_utc = time.strftime("%Y-%m-%d", time.gmtime())
    effective_ra_ref = (
        risk_assessment_ref.strip()
        if risk_assessment_ref and risk_assessment_ref.strip()
        else f"RA-{today_utc}-{emb_name}-commissioning"
    )

    # Step 3: Ensure signed foreseen_changes.yaml exists
    _foreseen_obj, created_foreseen = _ensure_signed_foreseen(
        root,
        cfg,
        declared_by=declared_by,
        risk_assessment_ref=effective_ra_ref,
        priv_key_path=priv_key_path,
        require_pq=effective_require_pq,
    )

    # Step 4a: Run 4-stage pre-flight gate check (--sim-only, strictly read-only)
    pre_receipt = run_gate_check(
        root,
        cfg,
        telemetry_provider=None,
        sim_only=True,
        enforce_change_check=False,
    )
    if not pre_receipt.sim_only_passed:
        raise HandoverError(_stage_failure_message(pre_receipt), exit_code=1, details={"receipt": pre_receipt.to_dict()})

    # Step 4b: Record signed Change Check entry (baseline or latest diff)
    change_res = _changes.record_change(root, cfg, receipt=pre_receipt, sim_only=True)
    if change_res.record is not None and change_res.record.get("verdict") in ("blocked", "review"):
        raise HandoverError(
            f"Change check #{change_res.record['seq']} requires attention ({change_res.record['verdict']}): "
            f"{change_res.record.get('verdict_note', '')}",
            exit_code=1,
            details={"change_record": change_res.record},
        )
    ch_status = _changes.status(root, cfg)
    if not ch_status.get("ok_to_run"):
        raise HandoverError(
            f"Change check blocks handover: {ch_status.get('reason', 'unrecorded or unconfirmed changes')}",
            exit_code=1,
            details={"change_status": ch_status},
        )

    # Step 4c: Re-run full gate check WITH change_control enforcement so final receipt + envelope match live workspace
    final_receipt = run_gate_check(
        root,
        cfg,
        telemetry_provider=None,
        sim_only=True,
        enforce_change_check=True,
    )
    if not final_receipt.sim_only_passed:
        raise HandoverError(
            _stage_failure_message(final_receipt),
            exit_code=1,
            details={"receipt": final_receipt.to_dict()},
        )

    all_change_records = _changes.list_records(root)
    latest_change = all_change_records[-1] if all_change_records else None
    change_seq = int(latest_change["seq"]) if latest_change is not None else None
    change_verdict = str(latest_change.get("verdict")) if latest_change is not None else None

    # Step 5: Build EU Machinery Regulation (EU) 2023/1230 compliance pack & signed Cell Passport
    effective_commissioned = (commissioned_date or today_utc) if (integrator or engineer or partner_id or commissioned_date) else None
    integrator_payload: dict[str, Any] | None = None
    if integrator or engineer or partner_id or commissioned_date:
        integrator_payload = {
            "partner_org": integrator.strip() if integrator else effective_org,
            "partner_id": partner_id.strip() if partner_id else None,
            "commissioning_engineer": engineer.strip() if engineer else None,
            "commissioning_date": effective_commissioned,
        }

    pack_staging = root / ".robot-gate" / "compliance_pack"
    pack = generate_compliance_pack(
        root,
        output_dir=pack_staging,
        zip_filename=DEFAULT_ZIP_FILENAME,
        organization=effective_org,
        embodiment=emb_name,
        integrator=integrator_payload,
        rrn=rrn,
        profile=EU_PROFILE_NAME,
        hardware_boundary_path=hardware_boundary_path,
        lang=norm_lang,
    )
    if pack.passport_path is None or not pack.passport_path.is_file():
        raise HandoverError("Compliance pack did not emit GRAFT_CELL_PASSPORT.json.", exit_code=1)

    passport_doc = json.loads(pack.passport_path.read_text(encoding="utf-8"))

    # Step 5b: Assemble clean handover folder (strictly ZERO private keys)
    _prepare_output_dir(root, out_dir, force=force)
    dst_pack_zip = out_dir / DEFAULT_ZIP_FILENAME
    shutil.copy2(pack.zip_path, dst_pack_zip)

    dst_passport = out_dir / PASSPORT_FILENAME
    shutil.copy2(pack.passport_path, dst_passport)

    dst_pubkey = _copy_public_key(pub_key_path, out_dir)

    dst_foreseen = out_dir / "foreseen_changes.yaml"
    foreseen_bytes = (root / cfg.foreseen_path).read_bytes()
    if _is_forbidden_handover_key_file("foreseen_changes.yaml", foreseen_bytes):
        raise HandoverError("SECURITY VIOLATION: prohibited key material in foreseen_changes.yaml", exit_code=2)
    dst_foreseen.write_bytes(foreseen_bytes)

    dst_changes_dir, _copied_changes = _copy_change_chain(root, out_dir)

    # Step 6: Generate standalone START_HERE_BUYER.html and plain-English VERIFY_OFFLINE.md
    verify_md = render_handover_verify_md(
        passport=passport_doc,
        pack_zip_name=DEFAULT_ZIP_FILENAME,
        key_filename=dst_pubkey.name,
        change_count=len(all_change_records),
        latest_verdict=change_verdict,
        lang=norm_lang,
    )
    dst_verify_md = out_dir / VERIFY_OFFLINE_FILENAME
    dst_verify_md.write_text(verify_md, encoding="utf-8")

    buyer_html = render_buyer_start_here_html(
        passport=passport_doc,
        manifest=pack.manifest,
        pack_zip_name=DEFAULT_ZIP_FILENAME,
        key_filename=dst_pubkey.name,
        change_count=len(all_change_records),
        latest_verdict=change_verdict,
        lang=norm_lang,
    )
    dst_buyer_html = out_dir / BUYER_HTML_FILENAME
    dst_buyer_html.write_text(buyer_html, encoding="utf-8")

    # Assemble deterministic handover ZIP alongside the handover folder, asserting 0 private keys
    out_zip.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_zip, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for child in sorted(out_dir.rglob("*")):
            if not child.is_file():
                continue
            rel = child.resolve().relative_to(out_dir.resolve()).as_posix()
            raw = child.read_bytes()
            if _is_forbidden_handover_key_file(rel, raw):
                raise HandoverError(
                    f"SECURITY VIOLATION: prohibited key material blocked from handover ZIP: {rel}",
                    exit_code=2,
                )
            zf.write(child, arcname=f"{out_dir.name}/{rel}")

    # Step 7: Self-verify BOTH handover directory and handover ZIP offline before returning
    dir_verify = verify_handover_bundle(out_dir, require_pq=effective_require_pq)
    if not dir_verify.valid:
        raise HandoverError(
            "Handover bundle self-verification FAILED: " + "; ".join(dir_verify.errors),
            exit_code=1,
            details={"verification": dir_verify.to_dict()},
        )
    zip_verify = verify_handover_bundle(out_zip, require_pq=effective_require_pq)
    if not zip_verify.valid:
        out_zip.unlink(missing_ok=True)
        raise HandoverError(
            "Handover ZIP self-verification FAILED: " + "; ".join(zip_verify.errors),
            exit_code=1,
            details={"zip_verification": zip_verify.to_dict()},
        )

    sigs = [s for s in (passport_doc.get("signature") or []) if isinstance(s, dict)]
    sig_profile = str(sigs[0].get("alg", "unknown")) if sigs else "unknown"
    signer_kid = str(sigs[0].get("kid", cfg.signing_kid)) if sigs else cfg.signing_kid
    signer_pq_kid = str(sigs[0].get("pq_kid")) if (sigs and sigs[0].get("pq_kid")) else None
    trust_level = str((passport_doc.get("cell") or {}).get("trust_level") or "L0_OBSERVE")

    elapsed_ms = int((time.perf_counter() - t0) * 1000)

    return HandoverResult(
        workspace_dir=root,
        output_dir=out_dir,
        zip_path=out_zip,
        buyer_html_path=dst_buyer_html,
        verify_card_path=dst_verify_md,
        passport_path=dst_passport,
        compliance_pack_zip_path=dst_pack_zip,
        public_key_path=dst_pubkey,
        foreseen_path=dst_foreseen,
        changes_dir=dst_changes_dir,
        embodiment=emb_name,
        organization=effective_org,
        integrator=(integrator_payload or {}).get("partner_org"),
        engineer=(integrator_payload or {}).get("commissioning_engineer"),
        commissioned_date=(integrator_payload or {}).get("commissioning_date"),
        lang=norm_lang,
        profile=EU_PROFILE_NAME,
        trust_level=trust_level,
        sim_only=True,
        initialized_workspace=initialized_workspace,
        created_foreseen=created_foreseen,
        change_seq=change_seq,
        change_verdict=change_verdict,
        change_record_count=len(all_change_records),
        passport_id=str(passport_doc.get("passport_id") or ""),
        passport_sha256=str(passport_doc.get("passport_sha256") or ""),
        manifest_sha256=str(pack.manifest_sha256),
        signature_profile=sig_profile,
        signer_kid=signer_kid,
        signer_pq_kid=signer_pq_kid,
        files_verified=dir_verify.files_verified,
        private_keys_bundled=0,
        elapsed_ms=elapsed_ms,
        verification=dir_verify,
        zip_verification=zip_verify,
    )


def format_handover_summary(result: HandoverResult) -> str:
    """Return a crisp 5-line plain-English summary of a verified handover bundle."""
    who = result.integrator or result.organization
    if result.engineer:
        who = f"{who} ({result.engineer})"
    pq_part = f", pq_kid={result.signer_pq_kid}" if result.signer_pq_kid else ""
    lines = [
        f"Handover bundle verified ({result.elapsed_ms}ms): {result.output_dir} (+ {result.zip_path.name})",
        f"Cell: {result.embodiment} ({result.trust_level}, sim-only check PASS) | Integrator: {who}",
        f"Passport: {result.passport_id} ({result.passport_sha256[:19]}...) | {result.signature_profile} (kid={result.signer_kid}{pq_part})",
        f"Pack: {result.profile} (lang={result.lang}, {result.files_verified} files, {result.change_record_count} change record(s), 0 private keys)",
        f"Next: open {result.buyer_html_path} or drop any file on {VERIFY_WEB_URL} (0 bytes uploaded; 0 PL/SIL, keep ISO 13850 E-stop)",
    ]
    return "\n".join(lines)


run_handover = run_handover_wizard


__all__ = [
    "BUYER_HTML_FILENAME",
    "DEFAULT_HANDOVER_DIRNAME",
    "EXTRA_HANDOVER_PRESETS",
    "HANDOVER_BOUNDARY_STATEMENT",
    "HANDOVER_PRESET_CHOICES",
    "HandoverError",
    "HandoverResult",
    "HandoverVerifyResult",
    "VERIFY_WEB_URL",
    "format_handover_summary",
    "render_buyer_start_here_html",
    "render_handover_verify_md",
    "run_handover",
    "run_handover_wizard",
    "verify_handover_bundle",
]
