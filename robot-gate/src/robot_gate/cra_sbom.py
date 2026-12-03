"""EU Cyber Resilience Act (EU) 2024/2847 SBOM, OpenVEX, and ISO 10218-1/-2:2025 Hardening Checker.

Produces machine-readable software bill of materials and vulnerability exchange artifacts:
  - CycloneDX 1.6 (`sbom/bom.cdx.json`)
  - SPDX 2.3 (`sbom/bom.spdx.json`)
  - OpenVEX v0.2.0 (`sbom/vex.openvex.json`)

Also provides `run_cra_hardening_check()` evaluating ISO 10218-1:2025 Clause 5.1.16 and
ISO 10218-2:2025 Clause 5.2.16 cell cybersecurity hygiene offline (0 PL/SIL credit).

Guardrails (CHARTER.md):
  - Entity: Craig Merry, sole proprietor, Carmichael, California. Product: Graft Robotics.
  - Software claims 0 PL/SIL credit and is NOT an ISO 13850 emergency stop.
  - Plain writing: zero em-dashes in generated strings.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import time
import uuid
from dataclasses import asdict, dataclass, field
from importlib import metadata as importlib_metadata
from pathlib import Path
from typing import Any

from . import SAFETY_BOUNDARY_STATEMENT, __version__
from .bounded_bridge import bounded_embodiment_version, graft_core_version, rust_kernel_active
from .changes import load_foreseen
from .constants import DEFAULT_CONSOLE_PORT
from .gate import GateConfig, _resolve_verify_public_key
from .gate import resolve_key_file as _rkf
from .manifest import load_manifest, verify_manifest_signature

CRA_VENDOR_NAME = "Craig Merry, sole proprietor, Carmichael, California (Graft Robotics)"
CRA_SECURITY_CONTACT = "mailto:security@graftrobotics.ai"
CRA_SECURITY_TXT_URL = "https://graftrobotics.ai/.well-known/security.txt"

_CORE_SBOM_PACKAGES: tuple[str, ...] = (
    "robot-gate",
    "graft-core",
    "bounded-embodiment",
    "robot-md",
    "robot-md-gateway",
    "rcan",
    "cryptography",
    "pyyaml",
    "pydantic",
    "fastapi",
    "uvicorn",
    "mujoco",
)

_PRIVATE_KEY_MARKERS: tuple[bytes, ...] = (
    b"-----BEGIN PRIVATE KEY-----",
    b"-----BEGIN ENCRYPTED PRIVATE KEY-----",
    b"-----BEGIN RSA PRIVATE KEY-----",
    b"-----BEGIN EC PRIVATE KEY-----",
    b"-----BEGIN OPENSSH PRIVATE KEY-----",
)


def _installed_packages() -> list[dict[str, str]]:
    """Collect deterministic sorted inventory of installed Python packages relevant to the robot cell."""
    seen: dict[str, dict[str, str]] = {}
    for pkg in _CORE_SBOM_PACKAGES:
        try:
            dist = importlib_metadata.distribution(pkg)
        except importlib_metadata.PackageNotFoundError:
            continue
        name = str(dist.metadata.get("Name") or pkg).strip()
        version = str(dist.version or "0.0.0").strip()
        lic = str(dist.metadata.get("License") or "").strip()
        if len(lic) > 80:
            lic = lic.splitlines()[0].strip()[:80]
        norm = name.lower().replace("_", "-")
        seen[norm] = {
            "name": name,
            "version": version,
            "purl": f"pkg:pypi/{norm}@{version}",
            "license": lic or "NOASSERTION",
        }
    if "robot-gate" not in seen:
        seen["robot-gate"] = {
            "name": "robot-gate",
            "version": __version__,
            "purl": f"pkg:pypi/robot-gate@{__version__}",
            "license": "Apache-2.0",
        }
    gc_ver = graft_core_version()
    if gc_ver and "graft-core" not in seen:
        seen["graft-core"] = {
            "name": "graft-core",
            "version": str(gc_ver),
            "purl": f"pkg:pypi/graft-core@{gc_ver}",
            "license": "Apache-2.0",
        }
    return [seen[k] for k in sorted(seen)]


def generate_cyclonedx_sbom(
    workspace_root: Path,
    *,
    embodiment: str = "unknown",
    organization: str = "Unspecified Organization",
    evidence_files_meta: list[dict[str, Any]] | None = None,
    generated_at_utc: str | None = None,
) -> dict[str, Any]:
    """Generate a CycloneDX 1.6 JSON SBOM covering installed packages and hashed workspace artifacts."""
    root = workspace_root.resolve()
    ts = generated_at_utc or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    packages = _installed_packages()
    seed_material = f"cdx:{root.name}:{embodiment}:{ts}:{len(packages)}".encode("utf-8")
    serial_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, hashlib.sha256(seed_material).hexdigest()))

    components: list[dict[str, Any]] = []
    for pkg in packages:
        comp: dict[str, Any] = {
            "type": "library",
            "bom-ref": pkg["purl"],
            "name": pkg["name"],
            "version": pkg["version"],
            "purl": pkg["purl"],
        }
        if pkg["license"] != "NOASSERTION":
            comp["licenses"] = [{"license": {"name": pkg["license"]}}]
        components.append(comp)

    for ev in evidence_files_meta or []:
        rel = str(ev.get("workspace_rel_path") or ev.get("bundle_path") or "")
        digest = str(ev.get("sha256") or "")
        cat = str(ev.get("category") or "evidence")
        if not rel or not digest:
            continue
        components.append(
            {
                "type": "file",
                "bom-ref": f"cell-artifact:{rel}",
                "name": rel,
                "version": digest[:12],
                "hashes": [{"alg": "SHA-256", "content": digest}],
                "properties": [
                    {"name": "graft:category", "value": cat},
                    {"name": "graft:software_pl_sil_credit", "value": "0"},
                ],
            }
        )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{serial_uuid}",
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "robot-gate",
                        "version": __version__,
                        "supplier": {"name": CRA_VENDOR_NAME},
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": f"cell:{root.name}:{embodiment}",
                "name": f"{root.name}-{embodiment}",
                "version": __version__,
                "supplier": {"name": organization},
                "description": (
                    "Deterministic software pre-flight boundary and signed record configuration "
                    "(0 PL/SIL credit; not an ISO 13850 hardware E-stop)."
                ),
            },
            "properties": [
                {"name": "graft:regulation", "value": "Regulation (EU) 2024/2847 (CRA)"},
                {"name": "graft:rust_kernel_active", "value": str(bool(rust_kernel_active())).lower()},
                {"name": "graft:bounded_embodiment_version", "value": str(bounded_embodiment_version())},
                {"name": "graft:software_pl_sil_credit", "value": "0"},
            ],
        },
        "components": components,
    }


def _spdx_safe_id(raw: str) -> str:
    cleaned = "".join(ch if (ch.isalnum() or ch in ".-") else "-" for ch in raw)
    return cleaned.strip("-") or "item"


def generate_spdx_sbom(
    workspace_root: Path,
    *,
    embodiment: str = "unknown",
    organization: str = "Unspecified Organization",
    evidence_files_meta: list[dict[str, Any]] | None = None,
    generated_at_utc: str | None = None,
) -> dict[str, Any]:
    """Generate an SPDX 2.3 JSON SBOM covering installed packages and hashed workspace files."""
    root = workspace_root.resolve()
    ts = generated_at_utc or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    packages = _installed_packages()
    doc_slug = _spdx_safe_id(f"{root.name}-{embodiment}")
    ns_hash = hashlib.sha256(f"spdx:{doc_slug}:{ts}".encode("utf-8")).hexdigest()[:16]

    spdx_packages: list[dict[str, Any]] = []
    relationships: list[dict[str, str]] = []
    for pkg in packages:
        spdx_id = f"SPDXRef-Package-{_spdx_safe_id(pkg['name'])}"
        spdx_packages.append(
            {
                "SPDXID": spdx_id,
                "name": pkg["name"],
                "versionInfo": pkg["version"],
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "licenseConcluded": "NOASSERTION",
                "licenseDeclared": pkg["license"],
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": pkg["purl"],
                    }
                ],
            }
        )
        relationships.append(
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": spdx_id,
            }
        )

    spdx_files: list[dict[str, Any]] = []
    for idx, ev in enumerate(evidence_files_meta or [], start=1):
        rel = str(ev.get("workspace_rel_path") or ev.get("bundle_path") or "")
        digest = str(ev.get("sha256") or "")
        if not rel or not digest:
            continue
        file_id = f"SPDXRef-File-{idx}-{_spdx_safe_id(rel)}"
        spdx_files.append(
            {
                "SPDXID": file_id,
                "fileName": f"./{rel}",
                "checksums": [{"algorithm": "SHA256", "checksumValue": digest}],
                "licenseConcluded": "NOASSERTION",
                "copyrightText": "NOASSERTION",
            }
        )
        relationships.append(
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": file_id,
            }
        )

    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"graft-cell-{doc_slug}",
        "documentNamespace": f"https://graftrobotics.ai/spdx/{doc_slug}-{ns_hash}",
        "creationInfo": {
            "created": ts,
            "creators": [
                f"Tool: robot-gate-{__version__}",
                f"Organization: {organization}",
            ],
            "comment": (
                "Offline SPDX 2.3 SBOM for Regulation (EU) 2024/2847 (CRA) Annex I Part II "
                "readiness. Software claims 0 PL/SIL credit."
            ),
        },
        "packages": spdx_packages,
        "files": spdx_files,
        "relationships": relationships,
    }


def generate_openvex_doc(
    workspace_root: Path,
    *,
    embodiment: str = "unknown",
    cdx_sbom: dict[str, Any] | None = None,
    generated_at_utc: str | None = None,
) -> dict[str, Any]:
    """Generate an OpenVEX v0.2.0 advisory document for CRA (EU) 2024/2847 vulnerability tracking."""
    root = workspace_root.resolve()
    ts = generated_at_utc or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    purls = [
        str(c["purl"])
        for c in ((cdx_sbom or {}).get("components") or [])
        if isinstance(c, dict) and isinstance(c.get("purl"), str)
    ]
    if not purls:
        purls = [p["purl"] for p in _installed_packages()]
    doc_hash = hashlib.sha256(f"vex:{root.name}:{embodiment}:{ts}".encode("utf-8")).hexdigest()[:16]
    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://graftrobotics.ai/vex/{_spdx_safe_id(root.name)}-{doc_hash}",
        "author": CRA_VENDOR_NAME,
        "role": "Open-source software maintainer (non-safety-component pre-flight tooling)",
        "timestamp": ts,
        "version": 1,
        "tooling": f"robot-gate {__version__}",
        "statements": [
            {
                "vulnerability": {
                    "name": "GRAFT-BASELINE-NO-KNOWN-EXPLOITED-CVE",
                    "description": (
                        "Offline baseline OpenVEX record at compliance-pack export time. "
                        "Operators and manufacturers should pair this SBOM with continuous CVE "
                        "scanning and Regulation (EU) 2024/2847 Article 14 24h/72h CSIRT reporting."
                    ),
                },
                "timestamp": ts,
                "products": [
                    {
                        "@id": f"pkg:pypi/robot-gate@{__version__}",
                        "subcomponents": [{"@id": p} for p in purls],
                    }
                ],
                "status": "not_affected",
                "justification": "component_not_present",
                "impact_statement": (
                    "No actively exploited vulnerability is declared in this offline baseline snapshot. "
                    f"Report security vulnerabilities to {CRA_SECURITY_CONTACT} ({CRA_SECURITY_TXT_URL})."
                ),
            }
        ],
    }


@dataclass(frozen=True)
class HardeningCheckItem:
    id: str
    clause: str
    status: str  # PASS | WARN | FAIL
    summary: str
    remediation: str = ""


@dataclass(frozen=True)
class CraHardeningReport:
    passed: bool
    workspace: str
    checked_at_utc: str
    checks: tuple[HardeningCheckItem, ...] = field(default_factory=tuple)
    software_pl_sil_credit: int = 0
    statement: str = (
        "This hardening check inspects local software configuration against ISO 10218-1:2025 "
        "Clause 5.1.16, ISO 10218-2:2025 Clause 5.2.16, and CRA (EU) 2024/2847 hygiene items. "
        "Software claims 0 PL/SIL credit and does not replace OT network segmentation or a formal risk assessment."
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "workspace": self.workspace,
            "checked_at_utc": self.checked_at_utc,
            "software_pl_sil_credit": self.software_pl_sil_credit,
            "statement": self.statement,
            "safety_boundary": SAFETY_BOUNDARY_STATEMENT,
            "summary": {
                "pass": sum(1 for c in self.checks if c.status == "PASS"),
                "warn": sum(1 for c in self.checks if c.status == "WARN"),
                "fail": sum(1 for c in self.checks if c.status == "FAIL"),
            },
            "checks": [asdict(c) for c in self.checks],
        }


def _contains_priv_marker(path: Path) -> bool:
    try:
        if path.stat().st_size > 256_000:
            return False
        raw = path.read_bytes()
    except OSError:
        return False
    for marker in _PRIVATE_KEY_MARKERS:
        if marker in raw:
            return True
    if (b'"kty"' in raw and b'"d"' in raw) or b'"sec"' in raw or b'"seed"' in raw:
        try:
            doc = json.loads(raw.decode("utf-8"))
        except Exception:
            return False
        from .pqsig import looks_like_private_key_json

        if looks_like_private_key_json(doc):
            return True
    return False


def run_cra_hardening_check(
    workspace_root: Path | str,
    config: GateConfig | None = None,
    *,
    bind_host: str = "127.0.0.1",
) -> CraHardeningReport:
    """Evaluate ISO 10218-1 Cl. 5.1.16, ISO 10218-2 Cl. 5.2.16, and CRA 2024/2847 cell hygiene."""
    root = Path(workspace_root).resolve()
    gate_yaml = root / "gate.yaml"
    cfg = config if config is not None else (GateConfig.load(gate_yaml) if gate_yaml.is_file() else GateConfig())
    checks: list[HardeningCheckItem] = []

    # 1. Signed ROBOT.md manifest
    manifest_path = root / cfg.manifest_path
    if not manifest_path.is_file():
        checks.append(
            HardeningCheckItem(
                id="signed_manifest",
                clause="ISO 10218-1:2025 Cl. 5.1.16 / 10218-2 Cl. 5.2.16",
                status="FAIL",
                summary=f"{cfg.manifest_path} is missing",
                remediation="Run `robot-gate init --sign` to create and sign ROBOT.md.",
            )
        )
    else:
        manifest_kid: str | None = None
        try:
            manifest_kid = load_manifest(manifest_path).signature_kid
        except Exception:  # noqa: BLE001
            manifest_kid = None
        pub_path, matched_configured_key = _resolve_verify_public_key(root, cfg, kid=manifest_kid)
        enforce_kid = cfg.signing_kid if (cfg.require_signed_manifest or matched_configured_key) else None
        sig_res = verify_manifest_signature(manifest_path, pub_path, expected_kid=enforce_kid)
        if sig_res.valid:
            checks.append(
                HardeningCheckItem(
                    id="signed_manifest",
                    clause="ISO 10218-1:2025 Cl. 5.1.16 / 10218-2 Cl. 5.2.16",
                    status="PASS",
                    summary=f"ROBOT.md signature verified ({sig_res.profile}, kid={sig_res.kid})",
                )
            )
        else:
            checks.append(
                HardeningCheckItem(
                    id="signed_manifest",
                    clause="ISO 10218-1:2025 Cl. 5.1.16 / 10218-2 Cl. 5.2.16",
                    status="FAIL",
                    summary=f"ROBOT.md signature not verified: {sig_res.reason}",
                    remediation="Run `robot-gate sign --dir .` with your signing key (ML-DSA-65 + Ed25519).",
                )
            )

    # 2. Signed foreseen_changes.yaml (fail if present and unsigned/invalid; warn if absent)
    fs_res = load_foreseen(root, cfg)
    if fs_res.status == "valid":
        checks.append(
            HardeningCheckItem(
                id="signed_foreseen_changes",
                clause="EU 2023/1230 Art. 3(16) / ISO 10218-2 Cl. 5.2.16",
                status="PASS",
                summary=f"foreseen_changes.yaml signature valid (declared_by={fs_res.declared_by})",
            )
        )
    elif fs_res.status == "absent":
        checks.append(
            HardeningCheckItem(
                id="signed_foreseen_changes",
                clause="EU 2023/1230 Art. 3(16) / ISO 10218-2 Cl. 5.2.16",
                status="WARN",
                summary="foreseen_changes.yaml is not present; every cell change requires manual review",
                remediation="Run `robot-gate foreseen init` and `robot-gate foreseen sign` when risk assessment covers foreseen changes.",
            )
        )
    else:
        checks.append(
            HardeningCheckItem(
                id="signed_foreseen_changes",
                clause="EU 2023/1230 Art. 3(16) / ISO 10218-2 Cl. 5.2.16",
                status="FAIL",
                summary=f"foreseen_changes.yaml is {fs_res.status}: {fs_res.error}",
                remediation="Fix and re-sign with `robot-gate foreseen sign --dir .`.",
            )
        )

    # 3. Private key file permissions (mode 0600 or 0400, no group/other bits)
    env_key = (os.environ.get("GRAFT_SIGNING_KEY_PATH") or "").strip()
    priv_candidates: list[Path] = []
    if env_key:
        p = Path(env_key).expanduser().resolve()
        if p.is_file():
            priv_candidates.append(p)
    else:
        if cfg.private_key_path:
            p = _rkf((root / cfg.private_key_path).resolve())
            if p is not None and p.is_file():
                priv_candidates.append(p)
        robot_md_key_dir = (root / "keys").resolve()
        if robot_md_key_dir.is_dir():
            for kp in sorted(robot_md_key_dir.glob("*.pem")):
                if kp.is_file() and _contains_priv_marker(kp):
                    if kp.resolve() not in priv_candidates:
                        priv_candidates.append(kp.resolve())
            for kp in sorted(robot_md_key_dir.glob("*.key.json")):
                if kp.is_file() and kp.resolve() not in priv_candidates:
                    priv_candidates.append(kp.resolve())
    if not priv_candidates:
        checks.append(
            HardeningCheckItem(
                id="private_key_permissions",
                clause="ISO 10218-1:2025 Cl. 5.1.16 / CRA Annex I Part I",
                status="WARN",
                summary="No local private key file found (acceptable when signing offline or via external custody)",
            )
        )
    else:
        bad_perms = [p for p in priv_candidates if stat.S_IMODE(p.stat().st_mode) & 0o077]
        if bad_perms:
            first = bad_perms[0]
            mode = stat.S_IMODE(first.stat().st_mode)
            checks.append(
                HardeningCheckItem(
                    id="private_key_permissions",
                    clause="ISO 10218-1:2025 Cl. 5.1.16 / CRA Annex I Part I",
                    status="FAIL",
                    summary=f"Private key {first.name} has overly permissive mode {oct(mode)} (group/other accessible)",
                    remediation=f"Run `chmod 0600 {first}` (or store outside workspace via GRAFT_SIGNING_KEY_PATH with mode 0400).",
                )
            )
        else:
            names = ", ".join(p.name for p in priv_candidates[:3])
            mode = stat.S_IMODE(priv_candidates[0].stat().st_mode)
            checks.append(
                HardeningCheckItem(
                    id="private_key_permissions",
                    clause="ISO 10218-1:2025 Cl. 5.1.16 / CRA Annex I Part I",
                    status="PASS",
                    summary=f"Private key {names} permissions restricted ({oct(mode)})",
                )
            )

    # 4. Leaked private key / secret scan outside .robot-gate/keys/ and robot-md keys/
    allowed_key_dirs = (
        (root / ".robot-gate" / "keys").resolve(),
        (root / "keys").resolve(),
    )
    leaked: list[str] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        if any(part in {".git", "__pycache__", ".venv", "compliance_pack"} for part in p.parts):
            continue
        resolved = p.resolve()
        if any(kd in resolved.parents for kd in allowed_key_dirs):
            continue
        if p.suffix.lower() in {".pem", ".key", ".json", ".yaml", ".yml", ".txt", ".env"} and _contains_priv_marker(resolved):
            leaked.append(resolved.relative_to(root).as_posix())
    if leaked:
        checks.append(
            HardeningCheckItem(
                id="no_leaked_private_keys",
                clause="ISO 10218-2:2025 Cl. 5.2.16 / CRA Annex I Part I",
                status="FAIL",
                summary=f"Private key material found outside .robot-gate/keys/ or keys/: {', '.join(leaked[:5])}",
                remediation="Move private keys to isolated custody (GRAFT_SIGNING_KEY_PATH, mode 0400) and rotate compromised keys.",
            )
        )
    else:
        checks.append(
            HardeningCheckItem(
                id="no_leaked_private_keys",
                clause="ISO 10218-2:2025 Cl. 5.2.16 / CRA Annex I Part I",
                status="PASS",
                summary="No private key material detected outside designated key directories (.robot-gate/keys/, keys/)",
            )
        )

    # 5. Zero-phone-home posture
    vault_key_set = bool((os.environ.get("GRAFT_VAULT_API_KEY") or "").strip())
    if not vault_key_set:
        checks.append(
            HardeningCheckItem(
                id="zero_phone_home",
                clause="CRA (EU) 2024/2847 / GDPR Art. 25",
                status="PASS",
                summary="GRAFT_VAULT_API_KEY unset: zero outbound network calls (air-gap compatible)",
            )
        )
    else:
        checks.append(
            HardeningCheckItem(
                id="zero_phone_home",
                clause="CRA (EU) 2024/2847 / GDPR Art. 25",
                status="PASS",
                summary="GRAFT_VAULT_API_KEY explicitly configured (opt-in Fleet Vault sync active)",
            )
        )

    # 6. Loopback bind default for local server/console
    if bind_host in {"127.0.0.1", "localhost", "::1"}:
        checks.append(
            HardeningCheckItem(
                id="loopback_bind_default",
                clause="ISO 10218-2:2025 Cl. 5.2.16",
                status="PASS",
                summary=f"Local console bind host restricted to loopback ({bind_host}:{DEFAULT_CONSOLE_PORT})",
            )
        )
    else:
        checks.append(
            HardeningCheckItem(
                id="loopback_bind_default",
                clause="ISO 10218-2:2025 Cl. 5.2.16",
                status="FAIL",
                summary=f"Console bind host '{bind_host}' exposes unauthenticated local interface beyond loopback",
                remediation="Bind local console strictly to 127.0.0.1 and use isolated OT VLAN / TLS proxy if remote access is required.",
            )
        )

    passed = all(c.status != "FAIL" for c in checks)
    return CraHardeningReport(
        passed=passed,
        workspace=str(root),
        checked_at_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        checks=tuple(checks),
    )


__all__ = [
    "CRA_SECURITY_CONTACT",
    "CRA_SECURITY_TXT_URL",
    "CRA_VENDOR_NAME",
    "CraHardeningReport",
    "HardeningCheckItem",
    "generate_cyclonedx_sbom",
    "generate_openvex_doc",
    "generate_spdx_sbom",
    "run_cra_hardening_check",
]
