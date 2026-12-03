"""Verifiable Cell Passport, 10-Year EU 2023/1230 Annex IV Lineage Chain & Offline Verification Card.

Implements schema `graft.cell_passport/0.1`:
  - Compact, privacy-safe, signed **Verifiable Cell Passport** (`GRAFT_CELL_PASSPORT.json`)
    for Factory EHS Officers, Commercial Insurers, Enterprise Buyers, and EU Notified Bodies
    — zero proprietary trajectories, source code, or private keys ever enter a passport.
  - Cryptographic 10-year **Annex IV Lineage Chain** (`supersedes_passport_sha256` & `chain_root_sha256`)
    verified strictly offline and fail-closed via `verify_passport_lineage()`.
  - Plain-English **Offline Auditor Verification Card** (`VERIFY_OFFLINE.md`) with 1-command CLI
    verification, zero-upload browser verification, explicit 0 PL/SIL ISO 13850 hardware safety
    boundary, Systems Integrator attribution, and a copy-paste Standard Procurement / RFP Clause.

Signatures use profile pqc-hybrid-v1 (Ed25519 + ML-DSA-65, both must verify) in the
bounded-embodiment `signature` list slot, over the same RFC 8785 JCS signing input:
`{"alg": "pqc-hybrid-v1", "kid": <RFC 7638 thumbprint of the Ed25519 key>, "pq_kid": <8 hex>,
"sig": "pqc-hybrid-v1.<ed25519>.<ml_dsa>"}`. Legacy `Ed25519` entries still verify as classical
signature only, unless the signer's key has an ML-DSA-65 half or `require_pq` is set.
"""

from __future__ import annotations

import copy
import json
import re
import time
import uuid
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from bounded_embodiment.signing import (
    ED25519 as _BE_ED25519,
    keyring_from_entries as _be_keyring_from_entries,
)

from . import SAFETY_BOUNDARY_STATEMENT, pqsig

try:  # optional Rust kernel; also carries graft-verify, an independent second verifier
    from graft_core import verify_json as _gv_verify_json  # type: ignore[attr-defined]
except Exception:  # pragma: no cover - absent or older graft-core
    _gv_verify_json = None
from .bounded_bridge import (
    public_pem_to_jwk,
    sha256_canonical,
)

CELL_PASSPORT_SCHEMA = "graft.cell_passport/0.1"
PASSPORT_LINEAGE_SCHEMA = "graft.cell_passport_lineage/0.1"
PASSPORT_RETENTION_YEARS = 10
PASSPORT_FILENAME = "GRAFT_CELL_PASSPORT.json"
VERIFY_OFFLINE_FILENAME = "VERIFY_OFFLINE.md"
PASSPORT_LINEAGE_REL_PATH = ".robot-gate/passport_lineage.json"
OFFLINE_WEB_VERIFIER_URL = "https://graftrobotics.ai/compliance/#verify"

_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
# RRF Robot Registration Number (rcan-spec; robot-md frontmatter `rrn`). Resolve at RRN_RESOLVER + rrn.
RRN_RE = re.compile(r"^RRN-[0-9]{12}$")
RRN_RESOLVER = "https://rcan.dev/api/v1/resolve/"
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_KID_THUMBPRINT_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
_PRIVATE_KEY_MARKERS: tuple[str, ...] = (
    "BEGIN PRIVATE KEY",
    "BEGIN ENCRYPTED PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
    "BEGIN EC PRIVATE KEY",
    "BEGIN OPENSSH PRIVATE KEY",
    "BEGIN PGP PRIVATE KEY BLOCK",
)


def _utc_now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _normalize_sha256(value: str | None) -> str | None:
    if value is None:
        return None
    s = str(value).strip()
    if not s:
        return None
    if _SHA256_RE.fullmatch(s):
        return s
    if _HEX64_RE.fullmatch(s):
        return f"sha256:{s}"
    return s


def _contains_private_key_in_obj(obj: Any) -> bool:
    """Recursively fail-closed check ensuring zero private key scalars or PEM blocks enter a passport."""
    if isinstance(obj, Mapping):
        if obj.get("kty") == "OKP" and obj.get("d"):
            return True
        if obj.get("kty") == "AKP" and obj.get("priv"):
            return True
        if pqsig.looks_like_private_key_json({k: obj[k] for k in ("ed25519", "ml_dsa", "kind") if k in obj}):
            return True
        for k, v in obj.items():
            if str(k) in {"private_key", "private_key_pem", "private_jwk"} and v:
                return True
            if _contains_private_key_in_obj(v):
                return True
        return False
    if isinstance(obj, (list, tuple)):
        return any(_contains_private_key_in_obj(item) for item in obj)
    if isinstance(obj, str):
        upper = obj.upper()
        return any(marker in upper for marker in _PRIVATE_KEY_MARKERS)
    if isinstance(obj, (bytes, bytearray)):
        upper_b = bytes(obj).upper()
        return any(marker.encode("ascii") in upper_b for marker in _PRIVATE_KEY_MARKERS)
    return False


def _normalize_integrator(integrator: Mapping[str, Any] | None) -> dict[str, str | None] | None:
    if not integrator:
        return None
    if not isinstance(integrator, Mapping):
        raise ValueError("integrator must be a mapping or None")
    norm: dict[str, str | None] = {
        "partner_org": str(integrator["partner_org"]).strip() if integrator.get("partner_org") else None,
        "partner_id": str(integrator["partner_id"]).strip() if integrator.get("partner_id") else None,
        "commissioning_engineer": (
            str(integrator["commissioning_engineer"]).strip()
            if integrator.get("commissioning_engineer")
            else None
        ),
        "commissioning_date": (
            str(integrator["commissioning_date"]).strip()
            if integrator.get("commissioning_date")
            else None
        ),
    }
    if not any(norm.values()):
        return None
    return norm


def _be_thumbprint(jwk: Mapping[str, Any]) -> str:
    return pqsig.jwk_thumbprint(str(jwk["x"]))


def _public_jwk_from_pem_bytes(raw: bytes) -> dict[str, str]:
    return pqsig.load_public_keys(raw).okp_jwk()


def _clean_public_jwk(key_obj: Mapping[str, Any]) -> dict[str, str]:
    """OKP JWK members we keep: kty, crv, x, and for hybrid keys pq_kid + pqc_public_key."""
    return pqsig.load_public_keys(
        {k: key_obj[k] for k in ("kty", "crv", "x", "pq_kid", "pqc_public_key") if k in key_obj}
    ).okp_jwk()


def _coerce_public_jwk(key_obj: Any) -> dict[str, str]:
    """Convert a public key (Path, PEM bytes/str, hybrid key-file JSON, JWK dict, or key-0.1 entry)
    to a public OKP JWK. Hybrid keys keep `pq_kid` and `pqc_public_key` (ML-DSA-65)."""
    if isinstance(key_obj, Path):
        if not key_obj.is_file():
            raise ValueError(f"Public key file does not exist: {key_obj}")
        raw = key_obj.read_bytes()
        if b"PRIVATE KEY" in raw.upper():
            raise ValueError("Refusing private key where public key is required")
        if raw.lstrip().startswith(b"{"):
            parsed = json.loads(raw.decode("utf-8"))
            return _coerce_public_jwk(parsed)
        return public_pem_to_jwk(key_obj)

    if isinstance(key_obj, bytes):
        if b"PRIVATE KEY" in key_obj.upper():
            raise ValueError("Refusing private key bytes where public key is required")
        return _public_jwk_from_pem_bytes(key_obj)

    if isinstance(key_obj, str):
        text = key_obj.strip()
        if "PRIVATE KEY" in text.upper():
            raise ValueError("Refusing private key PEM where public key is required")
        if "BEGIN PUBLIC KEY" in text:
            return _public_jwk_from_pem_bytes(text.encode("utf-8"))
        if text.startswith("{"):
            return _coerce_public_jwk(json.loads(text))
        candidate = Path(text)
        if candidate.is_file():
            return _coerce_public_jwk(candidate)
        raise ValueError("Public key string must be a public PEM, public key JSON, or an existing key file path")

    if isinstance(key_obj, Mapping):
        if "d" in key_obj or "private_jwk" in key_obj or pqsig.looks_like_private_key_json(key_obj):
            raise ValueError("Refusing private key material where a public key is required")
        if "public_jwk" in key_obj and isinstance(key_obj["public_jwk"], Mapping):
            return _coerce_public_jwk(key_obj["public_jwk"])
        if key_obj.get("kty") == "OKP" and key_obj.get("crv") == _BE_ED25519 and isinstance(key_obj.get("x"), str):
            return _clean_public_jwk(key_obj)
        if isinstance(key_obj.get("ed25519"), Mapping):
            return pqsig.load_public_keys(key_obj).okp_jwk()
        raise ValueError("Unsupported public key mapping format")

    raise ValueError(f"Unsupported public key type: {type(key_obj).__name__}")


def _keyring_from_list(entries: Sequence[Any]) -> dict[str, dict[str, str]]:
    """Keyring from a list of key-0.1 entries or bare JWKs (RCAN rcan-keys.json `keys`).

    key-0.1 entries go through bounded-embodiment (validity, revocation); a hybrid
    `pqc_public_key` on the entry's public_jwk is carried over so downgrade is refused."""
    ring: dict[str, dict[str, str]] = {}
    be_entries = []
    for e in entries:
        if isinstance(e, Mapping) and e.get("key_version") == "0.1":
            be_entries.append(e)
        elif isinstance(e, Mapping) and e.get("kty") == "OKP" and e.get("crv") == _BE_ED25519:
            if e.get("revoked") or e.get("revoked_at"):
                continue
            jwk = _clean_public_jwk(e)
            ring[_be_thumbprint(jwk)] = jwk
    if be_entries:
        for kid, jwk in _be_keyring_from_entries(be_entries).items():
            full = dict(jwk)
            for e in be_entries:
                pj = e.get("public_jwk") if isinstance(e.get("public_jwk"), Mapping) else {}
                if pj.get("x") == jwk.get("x") and pj.get("pqc_public_key"):
                    full = _clean_public_jwk(pj)
            ring[kid] = full
    return ring


def _normalize_keyring(public_keys_by_kid: Mapping[str, Any] | Path | str | None) -> dict[str, dict[str, str]]:
    """Normalize a public key Path, single JWK/PEM, key-file JSON, keyring JSON, or `{kid: key}`
    mapping into `{kid: OKP JWK}` (hybrid JWKs carry `pqc_public_key`)."""
    if public_keys_by_kid is None:
        return {}

    if isinstance(public_keys_by_kid, (str, Path)):
        p = Path(public_keys_by_kid)
        if isinstance(public_keys_by_kid, str) and "BEGIN PUBLIC KEY" in public_keys_by_kid:
            jwk = _coerce_public_jwk(public_keys_by_kid)
            return {_be_thumbprint(jwk): jwk}
        if not p.is_file():
            raise ValueError(f"Public key / keyring path not found: {p}")
        raw = p.read_bytes()
        if raw.lstrip().startswith((b"{", b"[")):
            parsed = json.loads(raw.decode("utf-8"))
            if isinstance(parsed, list):
                return _keyring_from_list(parsed)
            if isinstance(parsed, Mapping):
                return _normalize_keyring(parsed)
            raise ValueError("Keyring JSON must be an object or list of key entries")
        jwk = _coerce_public_jwk(p)
        return {_be_thumbprint(jwk): jwk}

    if isinstance(public_keys_by_kid, Mapping):
        if pqsig.looks_like_private_key_json(public_keys_by_kid):
            raise ValueError("Refusing private key material where a public keyring is required")
        # Single JWK dict directly, or a robot-gate key file
        if (public_keys_by_kid.get("kty") == "OKP" and "x" in public_keys_by_kid) or isinstance(
            public_keys_by_kid.get("ed25519"), Mapping
        ):
            jwk = _coerce_public_jwk(public_keys_by_kid)
            return {_be_thumbprint(jwk): jwk}
        # Keyring JSON object {"keys": [...]}
        if "keys" in public_keys_by_kid and isinstance(public_keys_by_kid["keys"], list):
            return _keyring_from_list(public_keys_by_kid["keys"])
        # Single key-0.1 entry dict
        if public_keys_by_kid.get("key_version") == "0.1" and "public_jwk" in public_keys_by_kid:
            return _keyring_from_list([public_keys_by_kid])

        ring: dict[str, dict[str, str]] = {}
        for raw_kid, key_val in public_keys_by_kid.items():
            jwk = _coerce_public_jwk(key_val)
            actual_tp = _be_thumbprint(jwk)
            kid_str = str(raw_kid)
            # If the caller supplied an RFC 7638 thumbprint key, strictly verify it matches
            if _KID_THUMBPRINT_RE.fullmatch(kid_str) and kid_str != actual_tp:
                raise ValueError(
                    f"Keyring kid '{kid_str}' does not match public key RFC 7638 thumbprint '{actual_tp}'"
                )
            ring[actual_tp] = jwk
        return ring

    raise ValueError(f"Unsupported public_keys_by_kid type: {type(public_keys_by_kid).__name__}")


def _coerce_signing_key(private_key: Path | str | Mapping[str, Any]) -> pqsig.SigningKey:
    """Load a signing key from a key file path, PEM text, hybrid key-file JSON, or a private OKP JWK.

    Passports are always signed pqc-hybrid-v1, so an Ed25519-only key raises
    `pqsig.LegacySigningKeyError` at signing time."""
    if isinstance(private_key, Path):
        return pqsig.load_signing_key(private_key)
    if isinstance(private_key, str):
        if "BEGIN" in private_key and "PRIVATE KEY" in private_key:
            return pqsig.load_signing_key(private_key.encode("utf-8"))
        return pqsig.load_signing_key(Path(private_key))
    if isinstance(private_key, Mapping):
        if private_key.get("kty") == "OKP" and private_key.get("crv") == _BE_ED25519 and private_key.get("d"):
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

            return pqsig.SigningKey(Ed25519PrivateKey.from_private_bytes(pqsig.decode_b64_any(str(private_key["d"]))))
        if isinstance(private_key.get("ed25519"), Mapping):
            return pqsig.load_signing_key(private_key)
        raise ValueError("Private key must be a pqc-hybrid-v1 key file or an Ed25519 OKP JWK with 'x' and 'd'")
    raise ValueError(f"Unsupported private key type: {type(private_key).__name__}")


def compute_passport_sha256(passport: Mapping[str, Any]) -> str:
    """Compute canonical RFC 8785 JCS SHA-256 digest of a passport body (excluding digest & signature)."""
    body = {k: v for k, v in passport.items() if k not in {"passport_sha256", "signature"}}
    return sha256_canonical(body)


def build_cell_passport(
    *,
    organization: str,
    embodiment: str,
    robot_md_sha256: str,
    trust_level: str = "L0_OBSERVE",
    stage2_measured: bool = False,
    sensor_fabric_manifest_sha256: str | None = None,
    integrator: Mapping[str, Any] | None = None,
    sequence_number: int = 1,
    supersedes_passport_sha256: str | None = None,
    chain_root_sha256: str | None = None,
    retention_years: int = PASSPORT_RETENTION_YEARS,
    passport_id: str | None = None,
    issued_at_utc: str | None = None,
    zip_filename: str = "graft-compliance-pack.zip",
    rrn: str | None = None,
    hazard_registry_manifest_sha256: str | None = None,
    hazard_coverage_pct: float | None = None,
    hazard_critical_exposed: int | None = None,
) -> dict[str, Any]:
    """Build a compact, privacy-safe Verifiable Cell Passport (`graft.cell_passport/0.1`).

    For a cell's birth certificate (`sequence_number == 1`), `supersedes_passport_sha256` is `None`
    and `chain_root_sha256` is `None` (this passport's own `passport_sha256` establishes the chain root).
    For every subsequent EU 2023/1230 Art. 3(16) revision (`sequence_number >= 2`), both
    `supersedes_passport_sha256` (prior passport's canonical SHA-256) and `chain_root_sha256`
    (birth certificate's canonical SHA-256) are required.
    """
    import math

    if isinstance(sequence_number, bool) or not isinstance(sequence_number, int) or sequence_number < 1:
        raise ValueError("sequence_number must be an integer >= 1")
    if isinstance(retention_years, bool) or not isinstance(retention_years, int) or retention_years < PASSPORT_RETENTION_YEARS:
        raise ValueError(f"retention_years must be an integer >= {PASSPORT_RETENTION_YEARS} (EU 2023/1230 Annex IV)")

    norm_supersedes = _normalize_sha256(supersedes_passport_sha256)
    norm_chain_root = _normalize_sha256(chain_root_sha256)

    if sequence_number == 1:
        if norm_supersedes is not None:
            raise ValueError("Birth certificate (sequence_number=1) must have supersedes_passport_sha256=None")
    else:
        if norm_supersedes is None or not _SHA256_RE.fullmatch(norm_supersedes):
            raise ValueError(
                f"Revision sequence_number={sequence_number} requires valid supersedes_passport_sha256 ('sha256:<64-hex>')"
            )
        if norm_chain_root is None:
            if sequence_number == 2:
                norm_chain_root = norm_supersedes
            else:
                raise ValueError(
                    f"Revision sequence_number={sequence_number} requires chain_root_sha256 ('sha256:<64-hex>')"
                )
        if not _SHA256_RE.fullmatch(norm_chain_root):
            raise ValueError("chain_root_sha256 must match 'sha256:<64-hex>'")

    norm_rrn = str(rrn).strip() if rrn else None
    if norm_rrn and not RRN_RE.fullmatch(norm_rrn):
        raise ValueError(f"rrn must be an RRF Robot Registration Number like RRN-000000000015, got {rrn!r}")
    norm_robot_sha = _normalize_sha256(robot_md_sha256) or ""
    norm_sensor_sha = _normalize_sha256(sensor_fabric_manifest_sha256)
    norm_hazard_sha = _normalize_sha256(hazard_registry_manifest_sha256)
    if norm_hazard_sha is not None and not _SHA256_RE.fullmatch(norm_hazard_sha):
        raise ValueError("hazard_registry_manifest_sha256 must match 'sha256:<64-hex>' or 64-hex")
    norm_hazard_cov: float | None = None
    if hazard_coverage_pct is not None:
        if isinstance(hazard_coverage_pct, bool) or not isinstance(hazard_coverage_pct, (int, float)):
            raise ValueError("hazard_coverage_pct must be a number in [0.0, 100.0]")
        cov_f = float(hazard_coverage_pct)
        if not math.isfinite(cov_f) or cov_f < 0.0 or cov_f > 100.0:
            raise ValueError("hazard_coverage_pct must be finite and in [0.0, 100.0]")
        norm_hazard_cov = round(cov_f, 1)
    norm_hazard_crit: int | None = None
    if hazard_critical_exposed is not None:
        if isinstance(hazard_critical_exposed, bool) or not isinstance(hazard_critical_exposed, int) or hazard_critical_exposed < 0:
            raise ValueError("hazard_critical_exposed must be an integer >= 0")
        norm_hazard_crit = int(hazard_critical_exposed)
    norm_integrator = _normalize_integrator(integrator)

    pid = str(passport_id).strip() if passport_id else f"gcp-{uuid.uuid4().hex[:16]}"
    issued = str(issued_at_utc).strip() if issued_at_utc else _utc_now_iso()

    body: dict[str, Any] = {
        "schema": CELL_PASSPORT_SCHEMA,
        "passport_id": pid,
        "issued_at_utc": issued,
        "cell": {
            "organization": str(organization).strip() or "Unspecified Organization",
            "embodiment": str(embodiment).strip() or "unknown",
            "robot_md_sha256": norm_robot_sha,
            "trust_level": str(trust_level).strip() or "L0_OBSERVE",
            "stage2_measured": bool(stage2_measured),
            "sensor_fabric_manifest_sha256": norm_sensor_sha,
            **({"rrn": norm_rrn} if norm_rrn else {}),
            **({"hazard_registry_manifest_sha256": norm_hazard_sha} if norm_hazard_sha else {}),
            **({"hazard_coverage_pct": norm_hazard_cov} if norm_hazard_cov is not None else {}),
            **({"hazard_critical_exposed": norm_hazard_crit} if norm_hazard_crit is not None else {}),
        },
        "integrator": norm_integrator,
        "lineage": {
            "retention_years": int(retention_years),
            "sequence_number": int(sequence_number),
            "supersedes_passport_sha256": norm_supersedes,
            "chain_root_sha256": norm_chain_root,
        },
        "verification": {
            "offline_cli": f"uvx robot-gate compliance-pack --verify {zip_filename}",
            "offline_web_verifier": OFFLINE_WEB_VERIFIER_URL,
            "zero_upload_required": True,
        },
        "safety_boundary": {
            "software_pl_sil_credit": 0,
            "replaces_iso_13850_estop": False,
            "standards": [
                "ISO 13850",
                "ISO 13849-1:2023",
                "ANSI/A3 R15.06-2025",
                "ISO 12100",
            ],
            "statement": SAFETY_BOUNDARY_STATEMENT,
        },
    }

    if _contains_private_key_in_obj(body):
        raise ValueError("SECURITY VIOLATION: private key material must never enter a cell passport")

    digest = compute_passport_sha256(body)
    return {**body, "passport_sha256": digest}


def sign_cell_passport(
    passport: Mapping[str, Any],
    private_key: Path | str | Mapping[str, Any],
) -> dict[str, Any]:
    """Sign a Verifiable Cell Passport with pqc-hybrid-v1 (Ed25519 + ML-DSA-65).

    Computes/verifies canonical RFC 8785 JCS `passport_sha256` before signing, appends a
    signature entry `{"alg": "pqc-hybrid-v1", "kid": <rfc7638-thumbprint>, "pq_kid": <8 hex>,
    "sig": "pqc-hybrid-v1.<ed25519>.<ml_dsa>"}`, and asserts zero private key material ever
    enters the returned passport object.
    """
    if not isinstance(passport, Mapping):
        raise ValueError("passport must be a mapping")
    if passport.get("schema") != CELL_PASSPORT_SCHEMA:
        raise ValueError(f"Unsupported passport schema: {passport.get('schema')!r}")
    if _contains_private_key_in_obj(passport):
        raise ValueError("SECURITY VIOLATION: private key material detected in passport body")

    doc = copy.deepcopy(dict(passport))
    expected_digest = compute_passport_sha256(doc)
    existing_digest = doc.get("passport_sha256")
    if existing_digest is None:
        doc["passport_sha256"] = expected_digest
    elif existing_digest != expected_digest:
        raise ValueError(
            f"passport_sha256 mismatch before signing: recorded {existing_digest}, computed {expected_digest}"
        )

    key = _coerce_signing_key(private_key)
    signed, _kid = pqsig.sign_doc(doc, key)
    if _contains_private_key_in_obj(signed):
        raise RuntimeError("SECURITY ASSERTION FAILED: private key material leaked into signed passport")
    return signed


def verify_cell_passport(
    passport: Mapping[str, Any],
    public_keys_by_kid: Mapping[str, Any] | Path | str | None = None,
    *,
    require_signature: bool = True,
    require_pq: bool = False,
) -> dict[str, Any]:
    """Offline fail-closed verification of a single Verifiable Cell Passport.

    Verifies:
      1. Schema (`graft.cell_passport/0.1`), required fields, and zero private key contamination.
      2. Mandatory ISO 13850 / ISO 13849-1 hardware boundary (`software_pl_sil_credit == 0`,
         `replaces_iso_13850_estop is False`).
      3. EU 2023/1230 Annex IV lineage invariants (`retention_years >= 10`, `sequence_number >= 1`,
         digest links consistent with birth vs revision semantics).
      4. Canonical RFC 8785 JCS `passport_sha256` exact match.
      5. Signature verification against `public_keys_by_kid` (fails closed on any missing/invalid
         signature): pqc-hybrid-v1 entries need both halves; legacy Ed25519 entries verify as
         classical signature only, are rejected when the signer key has an ML-DSA-65 half, and
         are rejected when `require_pq` is set.
    """
    errors: list[str] = []
    warnings: list[str] = []

    if not isinstance(passport, Mapping):
        return {
            "valid": False,
            "schema": None,
            "passport_id": None,
            "passport_sha256": None,
            "sequence_number": None,
            "signed": False,
            "signature_verified": False,
            "signer_kids": [],
            "signature_profile": None,
            "errors": ["passport must be a JSON object"],
            "warnings": [],
        }

    schema = passport.get("schema")
    passport_id = passport.get("passport_id")
    recorded_sha = passport.get("passport_sha256")
    lineage = passport.get("lineage") if isinstance(passport.get("lineage"), Mapping) else {}
    seq_val = lineage.get("sequence_number") if isinstance(lineage, Mapping) else None

    if _contains_private_key_in_obj(passport):
        errors.append("SECURITY VIOLATION: private key material detected inside cell passport")

    if schema != CELL_PASSPORT_SCHEMA:
        errors.append(f"invalid passport schema: expected '{CELL_PASSPORT_SCHEMA}', got {schema!r}")

    for req_field in ("passport_id", "issued_at_utc", "cell", "lineage", "verification", "safety_boundary", "passport_sha256"):
        if req_field not in passport:
            errors.append(f"missing required passport field: '{req_field}'")

    # Cell block checks
    cell = passport.get("cell")
    if not isinstance(cell, Mapping):
        errors.append("'cell' must be an object")
    else:
        for req_c in ("organization", "embodiment", "robot_md_sha256", "trust_level", "stage2_measured"):
            if req_c not in cell:
                errors.append(f"missing required cell field: 'cell.{req_c}'")
        if "stage2_measured" in cell and not isinstance(cell.get("stage2_measured"), bool):
            errors.append("'cell.stage2_measured' must be a boolean")
        if "hazard_registry_manifest_sha256" in cell and cell.get("hazard_registry_manifest_sha256") is not None:
            h_sha = cell.get("hazard_registry_manifest_sha256")
            if not isinstance(h_sha, str) or not _SHA256_RE.fullmatch(h_sha):
                errors.append("'cell.hazard_registry_manifest_sha256' must match 'sha256:<64-hex>'")
        if "hazard_coverage_pct" in cell and cell.get("hazard_coverage_pct") is not None:
            h_cov = cell.get("hazard_coverage_pct")
            if isinstance(h_cov, bool) or not isinstance(h_cov, (int, float)) or not (0.0 <= float(h_cov) <= 100.0):
                errors.append("'cell.hazard_coverage_pct' must be a number in [0.0, 100.0]")
        if "hazard_critical_exposed" in cell and cell.get("hazard_critical_exposed") is not None:
            h_crit = cell.get("hazard_critical_exposed")
            if isinstance(h_crit, bool) or not isinstance(h_crit, int) or h_crit < 0:
                errors.append("'cell.hazard_critical_exposed' must be an integer >= 0")

    # Safety boundary checks (fail closed on any false PL/SIL or E-stop claim)
    sb = passport.get("safety_boundary")
    if not isinstance(sb, Mapping):
        errors.append("'safety_boundary' must be an object")
    else:
        if sb.get("software_pl_sil_credit") != 0 or isinstance(sb.get("software_pl_sil_credit"), bool):
            errors.append("safety_boundary.software_pl_sil_credit must be strictly 0")
        if sb.get("replaces_iso_13850_estop") is not False:
            errors.append("safety_boundary.replaces_iso_13850_estop must be strictly false")

    # Verification block checks
    ver_blk = passport.get("verification")
    if not isinstance(ver_blk, Mapping):
        errors.append("'verification' must be an object")
    else:
        if ver_blk.get("zero_upload_required") is not True:
            errors.append("verification.zero_upload_required must be true")

    # Lineage block checks
    if not isinstance(passport.get("lineage"), Mapping):
        errors.append("'lineage' must be an object")
    else:
        ret = lineage.get("retention_years")
        if isinstance(ret, bool) or not isinstance(ret, int) or ret < PASSPORT_RETENTION_YEARS:
            errors.append(f"lineage.retention_years must be an integer >= {PASSPORT_RETENTION_YEARS}")
        if isinstance(seq_val, bool) or not isinstance(seq_val, int) or seq_val < 1:
            errors.append("lineage.sequence_number must be an integer >= 1")
        else:
            sup = lineage.get("supersedes_passport_sha256")
            root_sha = lineage.get("chain_root_sha256")
            if seq_val == 1:
                if sup is not None:
                    errors.append("birth certificate (sequence_number=1) must have supersedes_passport_sha256=null")
            else:
                if not isinstance(sup, str) or not _SHA256_RE.fullmatch(sup):
                    errors.append(
                        f"revision sequence_number={seq_val} missing valid supersedes_passport_sha256"
                    )
                if not isinstance(root_sha, str) or not _SHA256_RE.fullmatch(root_sha):
                    errors.append(
                        f"revision sequence_number={seq_val} missing valid chain_root_sha256"
                    )

    # Canonical RFC 8785 JCS passport_sha256 check
    if not isinstance(recorded_sha, str) or not _SHA256_RE.fullmatch(recorded_sha):
        errors.append("passport_sha256 missing or invalid format (expected 'sha256:<64-hex>')")
    else:
        try:
            computed_sha = compute_passport_sha256(passport)
            if computed_sha != recorded_sha:
                errors.append(
                    f"passport_sha256 mismatch (tampering detected): expected {recorded_sha}, computed {computed_sha}"
                )
        except Exception as exc:
            errors.append(f"failed to canonicalize passport for SHA-256 verification: {exc}")

    # Signature check (pqc-hybrid-v1; legacy Ed25519 is classical only)
    raw_sigs = passport.get("signature")
    has_sig = raw_sigs is not None
    sig_verified = False
    keyring: dict[str, dict[str, str]] = {}
    signer_kids: list[str] = []
    sig_profile: str | None = None

    if has_sig or require_signature:
        if not has_sig:
            errors.append("passport is unsigned (missing 'signature')")
        else:
            try:
                keyring = _normalize_keyring(public_keys_by_kid)
            except Exception as exc:
                keyring = {}
                errors.append(f"invalid public verification keyring: {exc}")

            if not keyring:
                errors.append("no public verification key provided for signed passport")
            else:
                res = pqsig.verify_doc(dict(passport), keyring, require_pq=require_pq)
                if not res.ok:
                    for e in res.errors:
                        errors.append(f"signature verification failed: {e}")
                else:
                    sig_verified = True
                    signer_kids = list(res.signer_kids)
                    sig_profile = res.profile
                    if res.classical_only:
                        warnings.append(f"passport signature is {pqsig.CLASSICAL_NOTE}")
    else:
        warnings.append("passport is unsigned (no signature attached)")

    cross_check = _rust_cross_check(passport, keyring if sig_verified else {}, signer_kids, errors)

    return {
        "valid": len(errors) == 0,
        "rust_cross_check": cross_check,
        "schema": str(schema) if isinstance(schema, str) else None,
        "passport_id": str(passport_id) if isinstance(passport_id, str) else None,
        "passport_sha256": recorded_sha if isinstance(recorded_sha, str) else None,
        "sequence_number": seq_val if (isinstance(seq_val, int) and not isinstance(seq_val, bool)) else None,
        "signed": has_sig,
        "signature_verified": sig_verified,
        "signature_profile": sig_profile,
        "signer_kids": signer_kids,
        "errors": errors,
        "warnings": warnings,
    }


def _rust_cross_check(
    passport: Mapping[str, Any],
    keyring: Mapping[str, Mapping[str, str]],
    signer_kids: Sequence[str],
    errors: list[str],
) -> str:
    """Check the passport again with graft-verify (Rust), independently of the Python path.

    The hash is recomputed, and every signature the Python path accepted is verified again.
    A disagreement is an error (fail closed). Returns "agreed", "disagreed" or "unavailable".
    The Python path stays the reference: it uses bounded_embodiment, RRF's implementation.
    """
    if _gv_verify_json is None:
        return "unavailable"
    try:
        text = json.dumps(dict(passport), ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError):
        return "unavailable"  # not JSON; the Python path has already reported it
    before = len(errors)
    recorded = passport.get("passport_sha256")
    hash_reply = json.loads(_gv_verify_json(5, '{"passport":' + text + "}"))
    hash_errors = any("passport_sha256" in e or "canonicalize" in e for e in errors)
    if hash_reply.get("ok") and not hash_errors and hash_reply.get("hash") != recorded:
        errors.append(
            f"verifiers disagree: Python accepted passport_sha256 {recorded}, graft-verify (Rust) computed {hash_reply.get('hash')}"
        )
    sig_checked = True
    for kid in signer_kids:
        jwk = keyring.get(kid)
        if not jwk or not isinstance(jwk.get("x"), str):
            continue
        req: dict[str, Any] = {"kid": kid, "x": jwk["x"]}
        if jwk.get("pqc_public_key"):
            req["pqc_public_key"] = jwk["pqc_public_key"]
        # op 13 applies the pqc-hybrid-v1 policy; graft-core builds before it answer "unknown op".
        sig_reply = json.loads(_gv_verify_json(13, '{"doc":' + text + "," + json.dumps(req)[1:]))
        if sig_reply.get("ok") is not True and "unknown op" in str(sig_reply.get("error", "")):
            entries = [e for e in passport.get("signature") or [] if isinstance(e, Mapping) and e.get("kid") == kid]
            if any(e.get("alg") == pqsig.PROFILE_HYBRID for e in entries) or jwk.get("pqc_public_key"):
                sig_checked = False  # this graft-core predates pqc-hybrid-v1; hash still cross-checked
                continue
            sig_reply = json.loads(_gv_verify_json(4, '{"doc":' + text + ',"x":' + json.dumps(jwk["x"]) + "}"))
        if sig_reply.get("ok") is not True:
            errors.append(f"verifiers disagree: Python accepted the signature by {kid}, graft-verify (Rust) did not")
    if len(errors) != before:
        return "disagreed"
    return "agreed" if sig_checked else "agreed (hash only; installed graft-core predates pqc-hybrid-v1)"


def verify_passport_lineage(
    passports: Sequence[Mapping[str, Any]],
    public_keys_by_kid: Mapping[str, Any] | Path | str,
    *,
    require_signatures: bool = True,
    require_pq: bool = False,
) -> dict[str, Any]:
    """Offline fail-closed verification of a multi-revision 10-year Annex IV passport chain.

    Verifies:
      - Non-empty list of valid `graft.cell_passport/0.1` passports.
      - Every passport passes canonical `passport_sha256` and signature checks (pqc-hybrid-v1).
      - `sequence_number` is strictly monotonic contiguous starting at 1 (1, 2, 3, ...).
      - Revision #1 has `supersedes_passport_sha256 == None` and establishes `chain_root_sha256`.
      - Every subsequent revision #k has `supersedes_passport_sha256 == revision[k-1].passport_sha256`
        and `chain_root_sha256 == revision[0].passport_sha256`.
      - Tampering any single byte in any historical passport breaks the entire chain fail-closed.
    """
    errors: list[str] = []
    warnings: list[str] = []

    if not passports:
        return {
            "valid": False,
            "length": 0,
            "chain_root_sha256": None,
            "head_passport_sha256": None,
            "head_sequence_number": None,
            "retention_years": None,
            "verified_passports": 0,
            "errors": ["passport lineage is empty"],
            "warnings": [],
        }

    try:
        keyring = _normalize_keyring(public_keys_by_kid)
    except Exception as exc:
        return {
            "valid": False,
            "length": len(passports),
            "chain_root_sha256": None,
            "head_passport_sha256": None,
            "head_sequence_number": None,
            "retention_years": None,
            "verified_passports": 0,
            "errors": [f"invalid public verification keyring: {exc}"],
            "warnings": [],
        }

    root_sha256: str | None = None
    prev_sha256: str | None = None
    prev_seq: int | None = None
    min_retention: int | None = None
    verified_count = 0

    for idx, passport in enumerate(passports):
        res = verify_cell_passport(passport, keyring, require_signature=require_signatures, require_pq=require_pq)
        if res["warnings"]:
            warnings.extend(f"revision[{idx}]: {w}" for w in res["warnings"])
        if not res["valid"]:
            errors.extend(f"revision[{idx}]: {e}" for e in res["errors"])
            continue

        lineage = passport["lineage"]
        seq = int(lineage["sequence_number"])
        sup = lineage.get("supersedes_passport_sha256")
        recorded_root = lineage.get("chain_root_sha256")
        cur_sha = str(passport["passport_sha256"])
        ret = int(lineage["retention_years"])
        min_retention = ret if min_retention is None else min(min_retention, ret)

        expected_seq = 1 if idx == 0 else (prev_seq + 1 if prev_seq is not None else idx + 1)
        if seq != expected_seq:
            errors.append(
                f"revision[{idx}]: non-monotonic sequence_number (expected {expected_seq}, got {seq})"
            )

        if idx == 0:
            if sup is not None:
                errors.append("revision[0]: birth certificate must have supersedes_passport_sha256=null")
            if recorded_root is not None and recorded_root != cur_sha:
                errors.append(
                    f"revision[0]: chain_root_sha256 ({recorded_root}) must be null or equal to birth passport_sha256 ({cur_sha})"
                )
            root_sha256 = cur_sha
        else:
            if prev_sha256 is None or sup != prev_sha256:
                errors.append(
                    f"revision[{idx}]: broken lineage link — supersedes_passport_sha256 ({sup}) "
                    f"does not match prior passport_sha256 ({prev_sha256})"
                )
            if root_sha256 is None or recorded_root != root_sha256:
                errors.append(
                    f"revision[{idx}]: chain_root_sha256 ({recorded_root}) "
                    f"does not match birth certificate digest ({root_sha256})"
                )

        prev_sha256 = cur_sha
        prev_seq = seq
        verified_count += 1

    return {
        "valid": len(errors) == 0 and verified_count == len(passports),
        "length": len(passports),
        "chain_root_sha256": root_sha256,
        "head_passport_sha256": prev_sha256,
        "head_sequence_number": prev_seq,
        "retention_years": min_retention,
        "verified_passports": verified_count,
        "errors": errors,
        "warnings": warnings,
    }


def load_passport_lineage(lineage_path: Path) -> list[dict[str, Any]]:
    """Load prior cell passports from `.robot-gate/passport_lineage.json` (returns `[]` if absent)."""
    if not lineage_path.is_file():
        return []
    try:
        raw = json.loads(lineage_path.read_text(encoding="utf-8"))
    except Exception:
        return []
    if isinstance(raw, Mapping) and isinstance(raw.get("passports"), list):
        return [dict(p) for p in raw["passports"] if isinstance(p, Mapping)]
    if isinstance(raw, list):
        return [dict(p) for p in raw if isinstance(p, Mapping)]
    return []


def save_passport_lineage(lineage_path: Path, passports: Sequence[Mapping[str, Any]]) -> None:
    """Persist the 10-year cell passport lineage chain (strictly asserting zero private keys)."""
    for idx, p in enumerate(passports):
        if _contains_private_key_in_obj(p):
            raise ValueError(f"SECURITY VIOLATION: private key material detected in passport[{idx}]")
    lineage_path.parent.mkdir(parents=True, exist_ok=True)
    doc = {
        "schema": PASSPORT_LINEAGE_SCHEMA,
        "retention_years": PASSPORT_RETENTION_YEARS,
        "updated_at_utc": _utc_now_iso(),
        "passports": [dict(p) for p in passports],
    }
    lineage_path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _card_profile(passport: Mapping[str, Any]) -> str:
    algs = {str(s.get("alg")) for s in passport.get("signature") or [] if isinstance(s, Mapping)}
    if not algs:
        return "not signed"
    if algs == {pqsig.PROFILE_HYBRID}:
        return "pqc-hybrid-v1: signed with ML-DSA-65 (FIPS 204) and Ed25519; both must verify"
    return "Ed25519 (classical signature only)"


def render_verify_offline_card(
    passport: Mapping[str, Any],
    zip_filename: str = "graft-compliance-pack.zip",
    *,
    key_filename: str | None = None,
    log_entry: Mapping[str, Any] | None = None,
    public_url: str | None = None,
) -> str:
    """Render `VERIFY_OFFLINE.md`: a plain one-page note for whoever receives the cell's records
    (the end customer, their safety team, an insurer or an auditor), saying what they got, who
    commissioned the cell, how to check it without an account, and what a passing check does not mean.
    """
    cell = passport.get("cell") if isinstance(passport.get("cell"), Mapping) else {}
    lineage = passport.get("lineage") if isinstance(passport.get("lineage"), Mapping) else {}
    integrator = passport.get("integrator") if isinstance(passport.get("integrator"), Mapping) else None
    sb = passport.get("safety_boundary") if isinstance(passport.get("safety_boundary"), Mapping) else {}

    passport_sha = str(passport.get("passport_sha256", "unknown"))
    seq_num = lineage.get("sequence_number", 1)
    retention_years = lineage.get("retention_years", PASSPORT_RETENTION_YEARS)
    supersedes = lineage.get("supersedes_passport_sha256")
    root = lineage.get("chain_root_sha256") or passport_sha
    kids = [str(s.get("kid")) for s in passport.get("signature") or [] if isinstance(s, Mapping) and s.get("kid")]
    key_hint = f"`{key_filename}`" if key_filename else "the public key the sender gave you"

    if integrator and integrator.get("partner_org"):
        who = f"{integrator.get('partner_org')}"
        if integrator.get("commissioning_engineer"):
            who += f", engineer {integrator.get('commissioning_engineer')}"
        if integrator.get("commissioning_date"):
            who += f", on {integrator.get('commissioning_date')}"
        if integrator.get("partner_id"):
            who += f" (partner id `{integrator.get('partner_id')}`)"
    else:
        who = "Not named in this passport"

    rows = [
        ("Cell owner", str(cell.get("organization", "not given"))),
        ("Commissioned by", who),
        ("Robot", f"`{cell.get('embodiment', 'unknown')}`"),
        *([("Registered robot (RRF)", f"`{cell.get('rrn')}`, look it up at {RRN_RESOLVER}{cell.get('rrn')}")] if cell.get("rrn") else []),
        ("Trust level", f"`{cell.get('trust_level', 'L0_OBSERVE')}`"),
        ("Live telemetry measured", "yes" if cell.get("stage2_measured") else "no, checked in simulation only"),
        ("Limits file (`ROBOT.md`) hash", f"`{cell.get('robot_md_sha256', 'unknown')}`"),
        *(
            [
                (
                    "Hazard registry audit",
                    ", ".join(
                        part
                        for part in (
                            f"{float(cell['hazard_coverage_pct']):.1f}% covered"
                            if cell.get("hazard_coverage_pct") is not None
                            else None,
                            f"{int(cell['hazard_critical_exposed'])} critical exposed"
                            if cell.get("hazard_critical_exposed") is not None
                            else None,
                            f"manifest `{cell['hazard_registry_manifest_sha256']}`"
                            if cell.get("hazard_registry_manifest_sha256")
                            else None,
                        )
                        if part
                    ),
                )
            ]
            if (
                cell.get("hazard_registry_manifest_sha256")
                or cell.get("hazard_coverage_pct") is not None
                or cell.get("hazard_critical_exposed") is not None
            )
            else []
        ),
        ("Issued (UTC)", f"`{passport.get('issued_at_utc', 'unknown')}`"),
        ("Passport id", f"`{passport.get('passport_id', 'unknown')}`"),
        ("Passport hash", f"`{passport_sha}`"),
        ("Signed by key", ", ".join(f"`{k}`" for k in kids) if kids else "not signed"),
        ("Signature profile", _card_profile(passport)),
    ]
    if seq_num == 1 or not supersedes:
        history = "This is the first passport for this cell."
    else:
        history = (f"This is revision {seq_num} for this cell. It replaces passport `{supersedes}`, "
                   f"and the cell's first passport is `{root}`.")
    if log_entry:
        log_line = (f"It was added to the public log as entry {log_entry.get('log_index')} on "
                    f"{log_entry.get('logged_at')} (entry hash `{log_entry.get('entry_hash')}`).")
    else:
        log_line = "It has not been added to the public log yet, or the log entry was not included here."

    lines = [
        "# Graft Cell Passport: how to check it",
        "",
        "You have received the signed records for a robot cell. This note says what they are, who",
        "commissioned the cell, and how to check them yourself. You don't need an account, and the",
        "checks run on your own computer.",
        "",
        "| | |",
        "| --- | --- |",
        *[f"| {k} | {v} |" for k, v in rows],
        "",
        f"{history} Each change to the cell's limits produces a new passport that names the one before it.",
        f"Keep these records for at least {retention_years} years, the period an EU 2023/1230 Annex IV technical file is kept.",
        "",
        log_line,
        "",
        *([f"It is published at {public_url}, where anyone with the link can see it and check it.", ""] if public_url else []),
        "## Check it",
        "",
        "First, confirm the signing key. Ask whoever commissioned the cell to confirm the key id above",
        "by a different route than the one this file came by, for example their website or a message",
        "from someone you know there. A key sent together with the file proves only that the two came together.",
        "",
        "**In a browser** (nothing uploaded): open https://graftrobotics.ai/verify/, follow the link to the",
        f"checker ({OFFLINE_WEB_VERIFIER_URL}), drop in `{PASSPORT_FILENAME}` and paste {key_hint}.",
        "It checks the hash, the signature and the safety statement, and can look the passport up in the public log.",
        "",
        "**On the command line:**",
        "",
        "```bash",
        f"uvx robot-gate passport verify {PASSPORT_FILENAME} --key {key_filename or 'signer.pub.pem'} --check-log",
        f"uvx robot-gate compliance-pack --verify {zip_filename}",
        "```",
        "",
        "The first checks the passport and asks the public log when it was first logged (only the hash is sent).",
        "The second checks the evidence pack: every file's hash, and that it holds no private keys.",
        "",
        "## What a passing check does not mean",
        "",
        "It means the records are unchanged since they were signed, and were signed by that key. It does not",
        "mean the cell is safe or that the limits are right for the work. Those are for the risk assessment.",
        "",
        f"> {sb.get('statement') or SAFETY_BOUNDARY_STATEMENT}",
        ">",
        "> In the passport: 0 PL/SIL credit, `replaces_iso_13850_estop: false`. The cell still needs its",
        "> hardwired ISO 13850 emergency stop, ISO 13849-1 safety relays, guarding, and an ISO 12100 /",
        "> ANSI/A3 R15.06 risk assessment.",
        "",
        "## Asking for these records in a contract",
        "",
        "Buyers and insurers can ask suppliers to deliver signed cell records. Wording you can copy is at",
        "https://graftrobotics.ai/verify/#clause. The format (`graft.cell_passport/0.1`) is open and the",
        "tools are Apache-2.0, so the records can be checked without Graft Robotics.",
        "",
        "Questions about the format: support@graftrobotics.ai. Questions about this cell: whoever commissioned it.",
        "",
    ]
    return "\n".join(lines)


__all__ = [
    "CELL_PASSPORT_SCHEMA",
    "OFFLINE_WEB_VERIFIER_URL",
    "PASSPORT_FILENAME",
    "PASSPORT_LINEAGE_REL_PATH",
    "PASSPORT_LINEAGE_SCHEMA",
    "PASSPORT_RETENTION_YEARS",
    "VERIFY_OFFLINE_FILENAME",
    "build_cell_passport",
    "compute_passport_sha256",
    "load_passport_lineage",
    "render_verify_offline_card",
    "save_passport_lineage",
    "sign_cell_passport",
    "submit_lineage_to_log",
    "verify_cell_passport",
    "verify_passport_lineage",
]


# --------------------------------------------------------------------------- public passport log

PASSPORT_LOG_API = "https://graftrobotics.ai/api/log"


def _log_request(url: str, body: Mapping[str, Any] | None, timeout: float) -> tuple[int, dict[str, Any]]:
    import urllib.error
    import urllib.request

    from . import __version__

    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        method="GET" if body is None else "POST",
        headers={"content-type": "application/json", "user-agent": f"robot-gate/{__version__}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - fixed https endpoint or caller's --api
            return resp.status, json.loads(resp.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read().decode("utf-8") or "{}")
        except ValueError:
            return exc.code, {"ok": False, "errors": [f"HTTP {exc.code}"]}


def public_jwk_for_passport(passport: Mapping[str, Any], public_keys_by_kid: Mapping[str, Any] | Path | str) -> dict[str, str]:
    """Pick the public JWK (from a PEM, JWK or keyring) whose RFC 7638 thumbprint signed this passport."""
    ring = _normalize_keyring(public_keys_by_kid)
    kids = [s.get("kid") for s in passport.get("signature") or [] if isinstance(s, Mapping)]
    for kid in kids:
        if kid in ring:
            return dict(ring[kid])  # hybrid keys include pq_kid and pqc_public_key
    raise ValueError("none of the given public keys signed this passport")


def submit_passport_to_log(
    passport: Mapping[str, Any],
    public_keys_by_kid: Mapping[str, Any] | Path | str,
    *,
    api: str = PASSPORT_LOG_API,
    timeout: float = 15.0,
) -> tuple[int, dict[str, Any]]:
    """Add a signed passport's hash to the public log. Only the hash, key id, revision links and time are kept."""
    if _contains_private_key_in_obj(passport):
        raise ValueError("SECURITY VIOLATION: private key material in passport; refusing to send")
    jwk = public_jwk_for_passport(passport, public_keys_by_kid)
    return _log_request(api.rstrip("/") + "/passports", {"passport": dict(passport), "public_jwk": jwk}, timeout)


def lookup_passport_in_log(passport_sha256: str, *, api: str = PASSPORT_LOG_API, timeout: float = 15.0) -> tuple[int, dict[str, Any]]:
    """Look a passport hash up in the public log (sends only the hash)."""
    norm = _normalize_sha256(passport_sha256)
    if not norm:
        raise ValueError("passport_sha256 must be 'sha256:<64 hex>'")
    return _log_request(api.rstrip("/") + "/passports/" + norm.split(":", 1)[1], None, timeout)


def submit_lineage_to_log(
    passports: Sequence[Mapping[str, Any]],
    public_keys_by_kid: Mapping[str, Any] | Path | str,
    *,
    api: str = PASSPORT_LOG_API,
    publish_head: bool = False,
    passports_api: str | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Walk a passport lineage chain in ascending `sequence_number` order and anchor ancestors first.

    Prevents HTTP 409 predecessor-missing rejections when multiple local compliance packs are
    generated before the first log submission. Treats `200`/`201` (including `already_logged`)
    idempotently. Fails closed locally if any passport fails signature/digest verification or
    contains private key material (zero network calls sent on local failure).
    """
    if not passports:
        raise ValueError("passport lineage is empty")

    # Deduplicate by passport_sha256 while preserving ascending sequence_number order
    dedup: dict[str, dict[str, Any]] = {}
    ordered_raw: list[dict[str, Any]] = []
    for item in passports:
        if not isinstance(item, Mapping):
            raise ValueError("every lineage item must be a passport mapping")
        if _contains_private_key_in_obj(item):
            raise ValueError("SECURITY VIOLATION: private key material in passport lineage; refusing to send")
        doc = dict(item)
        sha = str(doc.get("passport_sha256") or "")
        if sha:
            if sha in dedup:
                continue
            dedup[sha] = doc
        ordered_raw.append(doc)

    ordered = sorted(
        ordered_raw,
        key=lambda p: (
            int((p.get("lineage") or {}).get("sequence_number") or 0)
            if isinstance(p.get("lineage"), Mapping)
            else 0
        ),
    )

    # Local fail-closed verification of every passport in the chain before any HTTP request
    local_errors: list[str] = []
    for idx, p in enumerate(ordered):
        ver = verify_cell_passport(p, public_keys_by_kid, require_signature=True)
        if not ver.get("valid"):
            for err in ver.get("errors") or ["invalid passport"]:
                local_errors.append(f"revision[{idx}]: {err}")
    if local_errors:
        return {
            "ok": False,
            "status": 0,
            "submitted_count": 0,
            "ancestors_logged": 0,
            "already_logged": False,
            "entry": None,
            "url": None,
            "results": [],
            "errors": local_errors,
        }

    results: list[dict[str, Any]] = []
    last_status = 0
    last_body: dict[str, Any] = {}

    for idx, p in enumerate(ordered):
        is_head = idx == len(ordered) - 1
        seq = int((p.get("lineage") or {}).get("sequence_number") or (idx + 1))
        sha = str(p.get("passport_sha256") or "")
        if is_head and publish_head:
            status, body = publish_passport(
                p,
                public_keys_by_kid,
                api=passports_api or PASSPORTS_API,
                timeout=timeout,
            )
        else:
            status, body = submit_passport_to_log(p, public_keys_by_kid, api=api, timeout=timeout)
        last_status = int(status)
        last_body = body if isinstance(body, dict) else {}

        already = bool(last_body.get("already_logged") or last_body.get("already_published"))
        ok_item = status in (200, 201) and bool(last_body.get("ok"))
        results.append(
            {
                "sequence_number": seq,
                "passport_sha256": sha,
                "status": last_status,
                "ok": ok_item,
                "already_logged": already,
                "entry": last_body.get("entry"),
                **({"url": last_body["url"]} if last_body.get("url") else {}),
            }
        )
        if not ok_item:
            return {
                "ok": False,
                "status": last_status,
                "submitted_count": len(results),
                "ancestors_logged": idx,
                "already_logged": False,
                "failed_sequence_number": seq,
                "failed_passport_sha256": sha,
                "entry": None,
                "url": None,
                "results": results,
                "errors": list(last_body.get("errors") or [f"HTTP {last_status}"]),
            }

    return {
        "ok": True,
        "status": last_status,
        "submitted_count": len(results),
        "ancestors_logged": max(0, len(results) - 1),
        "already_logged": bool(last_body.get("already_logged") or last_body.get("already_published")),
        "entry": last_body.get("entry"),
        "url": last_body.get("url"),
        "results": results,
        "errors": [],
    }


# --------------------------------------------------------------------------- signer directory

# Signers publish their keys as an RCAN §8.6 key set at https://<domain>/.well-known/rcan-keys.json.
# Each key carries `domain_proof`: a pqc-hybrid-v1 signature (Ed25519 + ML-DSA-65) by that key over
# signer_proof_message(), so no other site can list it as its own. kid is the RFC 7638 thumbprint of
# the Ed25519 half, matching passport signatures; hybrid keys also publish `pq_kid` and
# `pqc_public_key` (base64url ML-DSA-65 public key, the RCAN field name).
SIGNERS_WELL_KNOWN_PATH = "/.well-known/rcan-keys.json"
SIGNER_PROOF_PREFIX = "rcan-keys domain-proof/1"
SIGNERS_API = "https://graftrobotics.ai/api/signers"
MAX_KEY_VALID_DAYS = 365  # RCAN §8.6: exp at most 365 days after iat


def signer_proof_message(domain: str, kid: str) -> str:
    return f"{SIGNER_PROOF_PREFIX} domain={domain} kid={kid}"


def _normalize_domain(domain: str) -> str:
    d = domain.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0].rstrip(".")
    if not re.fullmatch(r"([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", d):
        raise ValueError(f"not a public domain name: {domain!r}")
    return d


def build_signer_file(
    private_keys: Sequence[Path | str],
    *,
    domain: str,
    organization: str | None = None,
    valid_days: int = MAX_KEY_VALID_DAYS,
    now: int | None = None,
) -> dict[str, Any]:
    """Build the RCAN key set (rcan-keys.json) a signer publishes at https://<domain>/.well-known/rcan-keys.json.

    Only public keys, validity times and proofs go in the file. Merge the keys into an existing
    rcan-keys.json if the site already publishes one for its robots.
    """
    if not 1 <= int(valid_days) <= MAX_KEY_VALID_DAYS:
        raise ValueError(f"valid_days must be 1 to {MAX_KEY_VALID_DAYS} (RCAN §8.6)")
    d = _normalize_domain(domain)
    iat = int(now if now is not None else time.time())
    exp = iat + int(valid_days) * 86400
    keys: list[dict[str, Any]] = []
    for kp in private_keys:
        key = pqsig.load_signing_key(Path(kp))
        jwk = key.public.okp_jwk()
        kid = _be_thumbprint(jwk)
        proof = key.sign(signer_proof_message(d, kid).encode("utf-8"))
        entry: dict[str, Any] = {
            "kty": "OKP", "crv": "Ed25519", "kid": kid, "use": "sig", "key_ops": ["verify"], "x": jwk["x"],
        }
        entry["pq_kid"] = jwk["pq_kid"]
        entry["pqc_public_key"] = jwk["pqc_public_key"]
        entry.update({"iat": iat, "exp": exp, "revoked_at": None, "domain_proof": proof})
        keys.append(entry)
    doc: dict[str, Any] = {"keys": keys}
    if (organization or "").strip():
        doc["organization"] = organization.strip()  # type: ignore[union-attr]
    if _contains_private_key_in_obj(doc):
        raise RuntimeError("SECURITY ASSERTION FAILED: private key material in signer file")
    return doc


def key_valid_at(entry: Mapping[str, Any], when_iso: str | None) -> bool:
    """Was a directory key valid when the passport was signed? Signed-while-valid counts for good."""
    from datetime import datetime

    def ts(v: Any) -> float | None:
        if not v:
            return None
        return datetime.fromisoformat(str(v).replace("Z", "+00:00")).timestamp()

    if not when_iso:
        return entry.get("revoked_at") is None
    when = ts(when_iso)
    vf, vu, rv = ts(entry.get("valid_from")), ts(entry.get("valid_until")), ts(entry.get("revoked_at"))
    if vf is not None and when < vf:
        return False
    if vu is not None and when > vu:
        return False
    if rv is not None and when >= rv:
        return False
    return True


def register_signer_domain(domain: str, *, api: str = SIGNERS_API, timeout: float = 20.0) -> tuple[int, dict[str, Any]]:
    """Ask graftrobotics.ai to fetch and record https://<domain>/.well-known/rcan-keys.json."""
    return _log_request(api.rstrip("/"), {"domain": domain}, timeout)


def lookup_signer(kid: str, *, api: str = SIGNERS_API, timeout: float = 15.0) -> tuple[int, dict[str, Any]]:
    """Which domains publish this signing key (sends only the key id)."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", kid or ""):
        raise ValueError("a key id is 43 characters of base64url")
    return _log_request(api.rstrip("/") + "/" + kid, None, timeout)


# --------------------------------------------------------------------------- published passports

PASSPORTS_API = "https://graftrobotics.ai/api/passports"
UNPUBLISH_PREFIX = "graft passport unpublish/1"


def publish_passport(
    passport: Mapping[str, Any],
    public_keys_by_kid: Mapping[str, Any] | Path | str,
    *,
    api: str = PASSPORTS_API,
    timeout: float = 15.0,
) -> tuple[int, dict[str, Any]]:
    """Publish a signed passport at https://graftrobotics.ai/p/<hash> (this also logs it).

    The passport's contents, including company names, become public. Only the signer can unpublish.
    """
    if _contains_private_key_in_obj(passport):
        raise ValueError("SECURITY VIOLATION: private key material in passport; refusing to send")
    jwk = public_jwk_for_passport(passport, public_keys_by_kid)
    return _log_request(api.rstrip("/"), {"passport": dict(passport), "public_jwk": jwk}, timeout)


def unpublish_passport(
    passport_sha256: str,
    private_key: Path | str,
    *,
    api: str = PASSPORTS_API,
    timeout: float = 15.0,
) -> tuple[int, dict[str, Any]]:
    """Take a published passport down, signed by the passport's own key. Its log entry stays."""
    norm = _normalize_sha256(passport_sha256)
    if not norm:
        raise ValueError("passport_sha256 must be 'sha256:<64 hex>'")
    sig = pqsig.load_signing_key(Path(private_key)).sign(f"{UNPUBLISH_PREFIX} {norm}".encode("utf-8"))
    return _log_request(api.rstrip("/") + "/" + norm.split(":", 1)[1] + "/unpublish", {"signature": sig}, timeout)
