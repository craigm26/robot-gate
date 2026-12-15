"""Deterministic Single Point of Control (SPOC) Authority Lease (ISO 10218-2:2025).

Prevents AI planners, MCP clients, or ROS 2 bridges from issuing motion commands whenever a
higher-priority local controller (`teach_pendant`, `safety_plc`, or `local_operator`) holds
active exclusive control of the cell.

Storage: `<workspace>/.robot-gate/spoc_lease.json` with RFC 8785 JCS SHA-256 digest.
Fail-closed posture:
  - If `spoc_lease.json` does not exist: no exclusive SPOC lock is active (normal pre-flight).
  - If `spoc_lease.json` exists and is unreadable, malformed, or tampered: DENY (fail-closed).
  - If `spoc_lease.json` holds an active unexpired lease for `teach_pendant`, `safety_plc`,
    or `local_operator` (or any holder different from `requester`): DENY AI/MCP/ROS 2 commands!

Guardrails (CHARTER.md):
  - Deterministic software gate claiming 0 PL/SIL credit; NOT a replacement for a hardware
    ISO 10218-1/2 mode selector switch or safety PLC SPOC interlock.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import time
import uuid
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from . import SAFETY_BOUNDARY_STATEMENT, pqsig
from .audit import append_audit_record
from .bounded_bridge import canonical_json_bytes, graft_core_version

try:
    import graft_core as _graft_core  # type: ignore[import-not-found]
except Exception:  # noqa: BLE001
    _graft_core = None

_RUST_CHECK_SPOC = getattr(_graft_core, "check_spoc_authority", None) if _graft_core is not None else None
_RUST_CHECK_SEGMENT_SPOC = (
    getattr(_graft_core, "check_segment_spoc_authority", None) if _graft_core is not None else None
)

SPOC_LEASE_REL_PATH = ".robot-gate/spoc_lease.json"
SPOC_SCHEMA_VERSION = "0.1-draft"

VALID_SPOC_HOLDERS: frozenset[str] = frozenset(
    {
        "teach_pendant",
        "safety_plc",
        "local_operator",
        "ai_planner",
        "mcp_client",
        "ros2_node",
        "ros2_bridge",
    }
)

EXCLUSIVE_HARDWARE_HOLDERS: frozenset[str] = frozenset(
    {
        "teach_pendant",
        "safety_plc",
        "local_operator",
    }
)


@dataclass(frozen=True)
class SpocCheckResult:
    allowed: bool
    requester: str
    active_holder: str | None
    lease_present: bool
    expired: bool
    reason: str
    lease_sha256: str | None = None
    software_pl_sil_credit: int = 0
    engine: str = "python:spoc"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _lease_path(root: Path) -> Path:
    return root.resolve() / SPOC_LEASE_REL_PATH


def _compute_lease_sha(body: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json_bytes(body)).hexdigest()


def claim_spoc_lease(
    workspace_root: Path | str,
    holder: str,
    *,
    actor: str = "operator",
    ttl_s: int = 3600,
    reason: str = "",
    now_epoch: float | None = None,
) -> dict[str, Any]:
    """Claim exclusive SPOC authority lease for `holder` (e.g. `teach_pendant`, `safety_plc`)."""
    norm_holder = str(holder).strip().lower()
    if norm_holder not in VALID_SPOC_HOLDERS:
        raise ValueError(f"Unsupported SPOC holder '{holder}'. Valid: {sorted(VALID_SPOC_HOLDERS)}")
    ttl = max(1, int(ttl_s))
    now = float(now_epoch) if now_epoch is not None else time.time()
    expires = now + ttl
    body: dict[str, Any] = {
        "schema_version": SPOC_SCHEMA_VERSION,
        "status": "active",
        "holder": norm_holder,
        "actor": str(actor).strip() or "operator",
        "reason": str(reason).strip(),
        "claimed_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "claimed_epoch_s": round(now, 3),
        "expires_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(expires)),
        "expires_epoch_s": round(expires, 3),
        "ttl_s": ttl,
        "software_pl_sil_credit": 0,
        "safety_boundary": SAFETY_BOUNDARY_STATEMENT,
    }
    doc = {**body, "lease_sha256": _compute_lease_sha(body)}
    lp = _lease_path(Path(workspace_root))
    lp.parent.mkdir(parents=True, exist_ok=True)
    lp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return doc


def release_spoc_lease(
    workspace_root: Path | str,
    *,
    actor: str = "operator",
    reason: str = "",
    now_epoch: float | None = None,
) -> dict[str, Any]:
    """Release an active SPOC lease (marks status='released' with updated SHA-256)."""
    now = float(now_epoch) if now_epoch is not None else time.time()
    body: dict[str, Any] = {
        "schema_version": SPOC_SCHEMA_VERSION,
        "status": "released",
        "holder": None,
        "actor": str(actor).strip() or "operator",
        "reason": str(reason).strip() or "SPOC authority released",
        "released_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "released_epoch_s": round(now, 3),
        "expires_epoch_s": 0.0,
        "software_pl_sil_credit": 0,
        "safety_boundary": SAFETY_BOUNDARY_STATEMENT,
    }
    doc = {**body, "lease_sha256": _compute_lease_sha(body)}
    lp = _lease_path(Path(workspace_root))
    lp.parent.mkdir(parents=True, exist_ok=True)
    lp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return doc


def load_spoc_lease(workspace_root: Path | str) -> tuple[dict[str, Any] | None, str | None]:
    """Load and verify `.robot-gate/spoc_lease.json`. Returns `(doc, error)`."""
    lp = _lease_path(Path(workspace_root))
    if not lp.is_file():
        return None, None
    try:
        raw = json.loads(lp.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return None, "spoc_lease.json root must be a JSON object"
    except Exception as exc:  # noqa: BLE001
        return None, f"spoc_lease.json unreadable: {exc}"
    recorded_sha = raw.get("lease_sha256")
    if not isinstance(recorded_sha, str) or len(recorded_sha) != 64:
        return None, "spoc_lease.json missing valid lease_sha256 (fail-closed)"
    body = {k: v for k, v in raw.items() if k != "lease_sha256"}
    expected_sha = _compute_lease_sha(body)
    if recorded_sha != expected_sha:
        return None, "spoc_lease.json lease_sha256 mismatch (tampering detected; fail-closed)"
    return raw, None


def _evaluate_spoc_rule(
    active_holder: str | None,
    norm_req: str,
    *,
    force_python: bool = False,
) -> tuple[bool, str | None, str, str]:
    """Evaluate pure SPOC authority rule via Rust `graft_core.check_spoc_authority` or Python fallback."""
    if not force_python and _RUST_CHECK_SPOC is not None:
        rv = _RUST_CHECK_SPOC(active_holder, norm_req)
        return (
            bool(rv["allowed"]),
            str(rv["active_holder"]) if rv.get("active_holder") is not None else None,
            str(rv["reason"]),
            f"rust:graft_core:{graft_core_version() or 'unknown'}",
        )

    if not norm_req or norm_req not in VALID_SPOC_HOLDERS:
        return (
            False,
            active_holder,
            f"UNKNOWN_SPOC_REQUESTER: '{norm_req}' is not a recognized SPOC actor (fail-closed)",
            "python:spoc",
        )
    if active_holder is None:
        return True, None, "No exclusive SPOC lease active", "python:spoc"
    if active_holder not in VALID_SPOC_HOLDERS:
        return (
            False,
            active_holder,
            f"UNKNOWN_SPOC_HOLDER: '{active_holder}' is not a recognized SPOC holder (fail-closed)",
            "python:spoc",
        )
    if active_holder in EXCLUSIVE_HARDWARE_HOLDERS and norm_req != active_holder:
        return (
            False,
            active_holder,
            f"SPOC_EXCLUSIVE_LOCK: '{active_holder}' holds exclusive Single Point of Control authority; '{norm_req}' denied until released",
            "python:spoc",
        )
    if active_holder != norm_req:
        return (
            False,
            active_holder,
            f"SPOC_CONFLICT: '{active_holder}' holds active control lease; '{norm_req}' denied",
            "python:spoc",
        )
    return True, active_holder, f"SPOC authority held by '{active_holder}'", "python:spoc"


def check_spoc_authority(
    workspace_root: Path | str,
    *,
    requester: str = "ai_planner",
    now_epoch: float | None = None,
    force_python: bool = False,
) -> SpocCheckResult:
    """Check whether `requester` is permitted to run under the cell's active SPOC authority lease."""
    norm_req = str(requester).strip().lower()
    now = float(now_epoch) if now_epoch is not None else time.time()
    doc, err = load_spoc_lease(workspace_root)
    if err is not None:
        return SpocCheckResult(
            allowed=False,
            requester=norm_req,
            active_holder=None,
            lease_present=True,
            expired=False,
            reason=f"SPOC_INTEGRITY_ERROR: {err}",
        )

    lease_present = doc is not None
    lease_sha: str | None = None
    expired = False
    active_holder: str | None = None
    status_reason_override: str | None = None

    if doc is not None:
        status = str(doc.get("status") or "").lower()
        holder = str(doc.get("holder") or "").strip().lower() or None
        lease_sha = str(doc.get("lease_sha256") or "")
        exp_epoch = float(doc.get("expires_epoch_s") or 0.0)
        if status == "released" or holder is None:
            status_reason_override = "SPOC lease is released"
        elif exp_epoch > 0.0 and now > exp_epoch:
            expired = True
            status_reason_override = f"Prior SPOC lease for '{holder}' expired"
        else:
            active_holder = holder

    allowed, evaluated_holder, reason, engine = _evaluate_spoc_rule(
        active_holder, norm_req, force_python=force_python
    )
    if allowed and status_reason_override is not None:
        reason = status_reason_override
    elif (
        not allowed
        and doc is not None
        and active_holder is not None
        and active_holder in EXCLUSIVE_HARDWARE_HOLDERS
        and norm_req != active_holder
        and doc.get("actor")
    ):
        reason = (
            f"SPOC_EXCLUSIVE_LOCK: '{active_holder}' holds active Single Point of Control authority "
            f"(actor={doc.get('actor')}); '{norm_req}' commands denied until released"
        )

    return SpocCheckResult(
        allowed=allowed,
        requester=norm_req,
        active_holder=evaluated_holder,
        lease_present=lease_present,
        expired=expired,
        reason=reason,
        lease_sha256=lease_sha,
        engine=engine,
    )


# ---------------------------------------------------------------------------
# P3 Signed Segment SPOC with RBAC (pqc-hybrid-v1 / Ed25519, 0 PL/SIL)
# ---------------------------------------------------------------------------

SEGMENT_SPOC_REL_PATH = ".robot-gate/segment_spoc_leases.json"
SEGMENT_SPOC_SCHEMA_VERSION = "graft.segment_spoc_lease/0.3"
SEGMENT_SPOC_REGISTRY_SCHEMA = "graft.segment_spoc_registry/0.3"

SPOC_RBAC_ROLE_RANKS: dict[str, int] = {
    "viewer": 10,
    "teleoperator": 20,
    "commissioning_admin": 30,
    "safety_officer": 40,
}

SPOC_RBAC_ROLES: frozenset[str] = frozenset(SPOC_RBAC_ROLE_RANKS.keys())

SPOC_RBAC_PERMISSIONS: dict[str, frozenset[str]] = {
    "viewer": frozenset({"observe", "hold"}),
    "teleoperator": frozenset({"observe", "hold", "propose", "actuate", "handoff"}),
    "commissioning_admin": frozenset(
        {"observe", "hold", "propose", "actuate", "commission", "preempt", "handoff"}
    ),
    "safety_officer": frozenset(
        {"observe", "hold", "propose", "actuate", "commission", "preempt", "handoff", "safety_lockout"}
    ),
}

VALID_SEGMENT_SPOC_ACTIONS: frozenset[str] = frozenset(
    {"observe", "hold", "propose", "actuate", "commission", "preempt", "handoff", "safety_lockout"}
)

NON_HUMAN_SPOC_ACTORS: frozenset[str] = frozenset(
    {
        "ai_planner",
        "mcp_client",
        "ros2_node",
        "ros2_bridge",
        "llm_agent",
        "autonomous_agent",
        "ai",
        "mcp",
    }
)

_NON_HUMAN_PREFIXES: tuple[str, ...] = ("ai:", "mcp:", "agent:", "llm:", "bot:", "ros2:")
_SCOPE_SEG_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


@dataclass(frozen=True)
class SegmentSpocCheckResult:
    allowed: bool
    code: str
    reason: str
    requester_principal: str
    requester_role: str
    target_scope: str
    action: str
    active_principal: str | None = None
    active_role: str | None = None
    active_scope: str | None = None
    lease_id: str | None = None
    signature_valid: bool | None = None
    signature_profile: str | None = None
    expired: bool = False
    software_pl_sil_credit: int = 0
    engine: str = "python:segment_spoc"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def is_non_human_spoc_identity(principal_id: str, role: str = "") -> bool:
    p = str(principal_id or "").strip().lower()
    r = str(role or "").strip().lower()
    if p in NON_HUMAN_SPOC_ACTORS or r in NON_HUMAN_SPOC_ACTORS:
        return True
    return any(p.startswith(pfx) for pfx in _NON_HUMAN_PREFIXES)


def normalize_segment_scope_uri(raw: str) -> str:
    """Validate and normalize a hierarchical scope URI (parity with Rust graft-core)."""
    if not isinstance(raw, str):
        raise ValueError("scope_uri must be a string")
    trimmed = raw.strip()
    if not trimmed:
        raise ValueError("scope_uri must be non-empty")
    if len(trimmed) > 256:
        raise ValueError("scope_uri exceeds 256 characters")
    if not trimmed.startswith("scope://"):
        raise ValueError(f"scope_uri must start with 'scope://', got '{trimmed}'")
    rest = trimmed[len("scope://") :].rstrip("/")
    if not rest:
        raise ValueError("scope_uri must contain at least one path segment after 'scope://'")
    segments = rest.split("/")
    if len(segments) > 16:
        raise ValueError("scope_uri exceeds maximum depth of 16 segments")
    for seg in segments:
        if not seg or seg in (".", "..") or not _SCOPE_SEG_RE.fullmatch(seg):
            raise ValueError(f"invalid scope segment '{seg}' in '{trimmed}'")
    return "scope://" + "/".join(segments)


def scope_covers(lease_scope: str, target_scope: str) -> bool:
    """True when ``lease_scope`` equals or is an ancestor prefix of ``target_scope``."""
    return lease_scope == target_scope or target_scope.startswith(lease_scope + "/")


def scopes_overlap(scope_a: str, scope_b: str) -> bool:
    """True when either scope covers the other (hierarchical overlap)."""
    return scope_covers(scope_a, scope_b) or scope_covers(scope_b, scope_a)


def _segment_registry_path(root: Path) -> Path:
    return root.resolve() / SEGMENT_SPOC_REL_PATH


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.tmp-{os.getpid()}-{secrets.token_hex(6)}")
    data = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            view = view[n:]
        os.fsync(fd)
    except Exception:
        os.close(fd)
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    os.close(fd)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


def _coerce_signing_key(key: Any) -> pqsig.SigningKey:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    if isinstance(key, pqsig.SigningKey):
        return key
    if isinstance(key, Ed25519PrivateKey):
        return pqsig.SigningKey(key)
    return pqsig.load_signing_key(key)


def _coerce_public_keys(key: Any) -> pqsig.PublicKeys:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

    if isinstance(key, pqsig.PublicKeys):
        return key
    if isinstance(key, pqsig.SigningKey):
        return key.public
    if isinstance(key, Ed25519PublicKey):
        return pqsig.PublicKeys(key)
    if isinstance(key, Ed25519PrivateKey):
        return pqsig.PublicKeys(key.public_key())
    return pqsig.load_public_keys(key)


def _resolve_verifier_key(
    verifier_keys: Any,
    *,
    principal_id: str | None = None,
    kid: str | None = None,
) -> tuple[pqsig.PublicKeys | None, str | None]:
    if verifier_keys is None:
        return None, "no verifier public key or keyring supplied"
    if isinstance(verifier_keys, (pqsig.PublicKeys, pqsig.SigningKey)):
        return _coerce_public_keys(verifier_keys), None
    if isinstance(verifier_keys, Mapping):
        # Detect if this mapping is itself a single key JSON / JWK object
        if "ed25519" in verifier_keys or verifier_keys.get("kty") == "OKP":
            try:
                return _coerce_public_keys(verifier_keys), None
            except Exception as exc:  # noqa: BLE001
                return None, f"verifier key unreadable: {exc}"
        for lookup in (principal_id, kid):
            if lookup and lookup in verifier_keys:
                try:
                    return _coerce_public_keys(verifier_keys[lookup]), None
                except Exception as exc:  # noqa: BLE001
                    return None, f"verifier key for '{lookup}' unreadable: {exc}"
        return None, f"no verifier key registered for principal='{principal_id}' or kid='{kid}'"
    try:
        return _coerce_public_keys(verifier_keys), None
    except Exception as exc:  # noqa: BLE001
        return None, f"verifier key unreadable: {exc}"


def _sign_canonical_object(doc_without_sig: dict[str, Any], signing_key: Any) -> dict[str, Any]:
    key = _coerce_signing_key(signing_key)
    pub = key.public
    kid = pqsig.jwk_thumbprint(pqsig.b64url(pub.ed25519_raw))
    msg = canonical_json_bytes(doc_without_sig)
    if key.is_hybrid:
        sig_entry: dict[str, Any] = {
            "alg": pqsig.PROFILE_HYBRID,
            "kid": kid,
            "pq_kid": pub.pq_kid,
            "sig": key.sign(msg),
        }
    else:
        sig_entry = {
            "alg": pqsig.PROFILE_ED25519,
            "kid": kid,
            "sig": pqsig.b64url(key.sign_ed25519_only(msg)),
        }
    return {**doc_without_sig, "signature": sig_entry}


def sign_segment_spoc_lease(body: dict[str, Any], signing_key: Any) -> dict[str, Any]:
    """Compute ``lease_sha256`` and attach a ``pqc-hybrid-v1`` (or Ed25519) signature."""
    clean = {k: v for k, v in body.items() if k not in ("lease_sha256", "signature")}
    with_sha = {**clean, "lease_sha256": _compute_lease_sha(clean)}
    return _sign_canonical_object(with_sha, signing_key)


def verify_segment_spoc_signature(
    doc: Mapping[str, Any],
    verifier_keys: Any,
    *,
    require_pq: bool = False,
) -> tuple[bool, str | None, str]:
    """Cryptographically verify a signed Segment SPOC Lease (and any attached handoff receipt)."""
    if not isinstance(doc, Mapping):
        return False, None, "segment SPOC lease must be a JSON object"
    recorded_sha = doc.get("lease_sha256")
    if not isinstance(recorded_sha, str) or len(recorded_sha) != 64:
        return False, None, "segment SPOC lease missing valid lease_sha256"
    body_only = {k: v for k, v in doc.items() if k not in ("lease_sha256", "signature")}
    if recorded_sha != _compute_lease_sha(body_only):
        return False, None, "segment SPOC lease_sha256 mismatch (tampering detected)"

    sig_obj = doc.get("signature")
    if not isinstance(sig_obj, Mapping):
        return False, None, "segment SPOC lease is unsigned (missing signature object)"
    sig_val = sig_obj.get("sig")
    alg = sig_obj.get("alg")
    kid = sig_obj.get("kid") if isinstance(sig_obj.get("kid"), str) else None
    pq_kid = sig_obj.get("pq_kid") if isinstance(sig_obj.get("pq_kid"), str) else None
    principal_id = str(doc.get("principal_id") or "").strip() or None

    pub, err = _resolve_verifier_key(verifier_keys, principal_id=principal_id, kid=kid)
    if pub is None:
        return False, None, err or "verifier public key unavailable"

    msg = canonical_json_bytes({k: v for k, v in doc.items() if k != "signature"})
    vres = pqsig.verify(
        pub,
        msg,
        sig_val if isinstance(sig_val, str) else None,
        alg=str(alg) if alg is not None else None,
        require_pq=require_pq,
        pq_kid=pq_kid,
    )
    if not vres.ok:
        return False, vres.profile, f"segment SPOC signature rejected: {vres.reason}"

    # If the lease carries shift handoff metadata or receipt, bind and verify outgoing operator's signature
    has_handoff_meta = (
        doc.get("handoff_from_principal_id") is not None
        or doc.get("handoff_from_lease_id") is not None
    )
    handoff = doc.get("handoff_receipt")
    if has_handoff_meta and handoff is None:
        return False, vres.profile, "handoff metadata present without signed handoff_receipt"
    if handoff is not None:
        if not isinstance(handoff, Mapping) or not isinstance(handoff.get("signature"), Mapping):
            return False, vres.profile, "handoff_receipt malformed or unsigned"
        if handoff.get("schema_version") != "graft.segment_spoc_handoff/0.3":
            return False, vres.profile, "handoff_receipt has invalid schema_version"
        doc_principal = str(doc.get("principal_id") or "").strip()
        doc_role = str(doc.get("role") or "").strip().lower()
        doc_scope = str(doc.get("scope_uri") or "").strip()
        doc_from_p = str(doc.get("handoff_from_principal_id") or "").strip()
        doc_from_lid = str(doc.get("handoff_from_lease_id") or "").strip()
        h_to_p = str(handoff.get("to_principal_id") or "").strip()
        h_to_r = str(handoff.get("to_role") or "").strip().lower()
        h_scope = str(handoff.get("scope_uri") or "").strip()
        h_from_p = str(handoff.get("from_principal_id") or "").strip()
        h_from_lid = str(handoff.get("from_lease_id") or "").strip()
        if not h_from_p or not h_from_lid or not h_to_p or not h_to_r or not h_scope:
            return False, vres.profile, "handoff_receipt missing required binding fields"
        if (
            h_to_p != doc_principal
            or h_to_r != doc_role
            or h_scope != doc_scope
            or h_from_p != doc_from_p
            or h_from_lid != doc_from_lid
        ):
            return (
                False,
                vres.profile,
                "handoff_receipt binding mismatch with enclosing Segment SPOC lease (splicing/tampering detected)",
            )
        h_sig = handoff["signature"]
        h_kid = h_sig.get("kid") if isinstance(h_sig.get("kid"), str) else None
        h_pub, h_err = _resolve_verifier_key(verifier_keys, principal_id=h_from_p, kid=h_kid)
        if h_pub is None:
            return False, vres.profile, f"handoff signer key unavailable: {h_err}"
        h_msg = canonical_json_bytes({k: v for k, v in handoff.items() if k != "signature"})
        h_vres = pqsig.verify(
            h_pub,
            h_msg,
            h_sig.get("sig") if isinstance(h_sig.get("sig"), str) else None,
            alg=str(h_sig.get("alg")) if h_sig.get("alg") is not None else None,
            require_pq=require_pq,
            pq_kid=h_sig.get("pq_kid") if isinstance(h_sig.get("pq_kid"), str) else None,
        )
        if not h_vres.ok:
            return False, vres.profile, f"handoff_receipt signature rejected: {h_vres.reason}"

    return True, vres.profile, f"verified ({vres.profile})"


def evaluate_segment_spoc_rule(
    *,
    active_principal: str | None,
    active_role: str | None,
    active_scope: str | None,
    active_sig_valid: bool,
    active_expired: bool,
    requester_principal: str,
    requester_role: str,
    target_scope: str,
    action: str,
    force_python: bool = False,
) -> tuple[bool, str, str, str]:
    """Evaluate pure Segment SPOC + RBAC rule via Rust ``graft_core`` or exact-parity Python."""
    if not force_python and _RUST_CHECK_SEGMENT_SPOC is not None:
        rv = _RUST_CHECK_SEGMENT_SPOC(
            active_principal,
            active_role,
            active_scope,
            bool(active_sig_valid),
            bool(active_expired),
            requester_principal,
            requester_role,
            target_scope,
            action,
        )
        return (
            bool(rv["allowed"]),
            str(rv["code"]),
            str(rv["reason"]),
            f"rust:graft_core:{graft_core_version() or 'unknown'}",
        )

    req_p = str(requester_principal or "").strip()
    req_r = str(requester_role or "").strip().lower()
    act = str(action or "").strip().lower()
    act_p = str(active_principal).strip() if active_principal is not None and str(active_principal).strip() else None
    act_r = str(active_role).strip().lower() if active_role is not None and str(active_role).strip() else None
    act_s_raw = str(active_scope).strip() if active_scope is not None and str(active_scope).strip() else None

    try:
        norm_target = normalize_segment_scope_uri(target_scope)
    except ValueError as exc:
        return False, "INVALID_SCOPE_URI", f"INVALID_SCOPE_URI: {exc}", "python:segment_spoc"

    if not req_p or is_non_human_spoc_identity(req_p, req_r):
        return (
            False,
            "SEGMENT_SPOC_AI_DENIED",
            f"SEGMENT_SPOC_AI_DENIED: non-human, AI, or empty requester (principal='{req_p}', role='{req_r}') is denied Segment SPOC authority (fail-closed)",
            "python:segment_spoc",
        )

    req_rank = SPOC_RBAC_ROLE_RANKS.get(req_r)
    if req_rank is None:
        return (
            False,
            "UNKNOWN_RBAC_ROLE",
            f"UNKNOWN_RBAC_ROLE: '{req_r}' is not a valid Segment SPOC RBAC role (fail-closed)",
            "python:segment_spoc",
        )

    if act not in VALID_SEGMENT_SPOC_ACTIONS:
        return (
            False,
            "UNKNOWN_SPOC_ACTION",
            f"UNKNOWN_SPOC_ACTION: '{act}' is not a recognized Segment SPOC action (fail-closed)",
            "python:segment_spoc",
        )

    if act not in SPOC_RBAC_PERMISSIONS[req_r]:
        return (
            False,
            "RBAC_PERMISSION_DENIED",
            f"RBAC_PERMISSION_DENIED: role '{req_r}' is not permitted to perform '{act}'",
            "python:segment_spoc",
        )

    if act == "hold":
        return (
            True,
            "SEGMENT_SPOC_HOLD_ALLOWED",
            f"Software HOLD allowed for human role '{req_r}' on '{norm_target}' (0 PL/SIL)",
            "python:segment_spoc",
        )

    has_lease = (act_p is not None) or (act_r is not None) or (act_s_raw is not None)
    if has_lease:
        if act_s_raw is None:
            return (
                False,
                "SEGMENT_SPOC_INVALID_SCOPE",
                "SEGMENT_SPOC_INVALID_SCOPE: active lease missing scope_uri (fail-closed)",
                "python:segment_spoc",
            )
        try:
            norm_active_scope = normalize_segment_scope_uri(act_s_raw)
        except ValueError as exc:
            return (
                False,
                "SEGMENT_SPOC_INVALID_SCOPE",
                f"SEGMENT_SPOC_INVALID_SCOPE: active lease has invalid scope ({exc}); fail-closed",
                "python:segment_spoc",
            )

        if scopes_overlap(norm_active_scope, norm_target):
            if not active_sig_valid:
                return (
                    False,
                    "SEGMENT_SPOC_INVALID_SIGNATURE",
                    f"SEGMENT_SPOC_INVALID_SIGNATURE: lease on '{norm_active_scope}' failed cryptographic signature verification (fail-closed)",
                    "python:segment_spoc",
                )
            if not active_expired:
                if act_p is None:
                    return (
                        False,
                        "SEGMENT_SPOC_INVALID_HOLDER",
                        "SEGMENT_SPOC_INVALID_HOLDER: active lease missing principal_id (fail-closed)",
                        "python:segment_spoc",
                    )
                if act_r is None:
                    return (
                        False,
                        "UNKNOWN_ACTIVE_RBAC_ROLE",
                        "UNKNOWN_ACTIVE_RBAC_ROLE: active lease missing role (fail-closed)",
                        "python:segment_spoc",
                    )
                if is_non_human_spoc_identity(act_p, act_r):
                    return (
                        False,
                        "SEGMENT_SPOC_AI_DENIED",
                        f"SEGMENT_SPOC_AI_DENIED: active lease holder '{act_p}' is non-human (fail-closed)",
                        "python:segment_spoc",
                    )
                holder_rank = SPOC_RBAC_ROLE_RANKS.get(act_r)
                if holder_rank is None:
                    return (
                        False,
                        "UNKNOWN_ACTIVE_RBAC_ROLE",
                        f"UNKNOWN_ACTIVE_RBAC_ROLE: active lease role '{act_r}' is unrecognized (fail-closed)",
                        "python:segment_spoc",
                    )

                if act_p == req_p and scope_covers(norm_active_scope, norm_target):
                    if req_rank > holder_rank or act not in SPOC_RBAC_PERMISSIONS[act_r]:
                        return (
                            False,
                            "RBAC_PERMISSION_DENIED",
                            f"RBAC_PERMISSION_DENIED: signed lease role '{act_r}' for '{act_p}' does not permit requester role '{req_r}' or action '{act}'",
                            "python:segment_spoc",
                        )
                    return (
                        True,
                        "SEGMENT_SPOC_HELD_BY_REQUESTER",
                        f"Segment SPOC authority held by '{act_p}' ({act_r}) covering '{norm_target}'",
                        "python:segment_spoc",
                    )

                if act == "observe":
                    return (
                        True,
                        "SEGMENT_SPOC_OBSERVE_ALLOWED",
                        f"Read-only observation allowed for '{req_p}' ({req_r}) on '{norm_target}'",
                        "python:segment_spoc",
                    )

                if act in ("preempt", "safety_lockout"):
                    if req_rank > holder_rank:
                        return (
                            True,
                            "SEGMENT_SPOC_PREEMPT_ALLOWED",
                            f"Supervisor '{req_p}' ({req_r}) permitted to preempt '{act_p}' ({act_r}) on '{norm_target}'",
                            "python:segment_spoc",
                        )
                    return (
                        False,
                        "SEGMENT_SPOC_PREEMPT_DENIED",
                        f"SEGMENT_SPOC_PREEMPT_DENIED: role '{req_r}' cannot preempt active holder '{act_p}' with role '{act_r}'",
                        "python:segment_spoc",
                    )

                return (
                    False,
                    "SEGMENT_SPOC_CONFLICT",
                    f"SEGMENT_SPOC_CONFLICT: '{act_p}' ({act_r}) holds active Segment SPOC lease on '{norm_active_scope}'; '{req_p}' denied '{act}' on '{norm_target}'",
                    "python:segment_spoc",
                )

    if act in ("actuate", "commission", "handoff"):
        code = "SEGMENT_SPOC_LEASE_EXPIRED" if (has_lease and active_expired) else "SEGMENT_SPOC_LEASE_REQUIRED"
        return (
            False,
            code,
            f"{code}: action '{act}' on '{norm_target}' requires an active signed Segment SPOC lease held by '{req_p}'",
            "python:segment_spoc",
        )

    return (
        True,
        "NO_ACTIVE_SEGMENT_SPOC",
        f"No conflicting Segment SPOC lease active on '{norm_target}'",
        "python:segment_spoc",
    )


def load_segment_spoc_registry(workspace_root: Path | str) -> tuple[dict[str, Any] | None, str | None]:
    """Load `.robot-gate/segment_spoc_leases.json`. Returns ``(registry_dict, error)``."""
    rp = _segment_registry_path(Path(workspace_root))
    if not rp.is_file():
        return None, None
    try:
        raw = json.loads(rp.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return None, "segment_spoc_leases.json root must be a JSON object"
        leases = raw.get("leases")
        if not isinstance(leases, dict):
            return None, "segment_spoc_leases.json missing 'leases' mapping"
    except Exception as exc:  # noqa: BLE001
        return None, f"segment_spoc_leases.json unreadable: {exc}"
    return raw, None


def _save_segment_spoc_registry(workspace_root: Path | str, registry: dict[str, Any]) -> None:
    rp = _segment_registry_path(Path(workspace_root))
    _atomic_write_json(rp, registry)


def _active_overlapping_leases(
    registry: Mapping[str, Any] | None,
    target_scope: str,
    now_epoch: float,
) -> list[dict[str, Any]]:
    if not registry:
        return []
    out: list[dict[str, Any]] = []
    for _scope_key, lease in (registry.get("leases") or {}).items():
        if not isinstance(lease, dict):
            continue
        if str(lease.get("status") or "").lower() != "active":
            continue
        l_scope_raw = str(lease.get("scope_uri") or _scope_key)
        try:
            l_scope = normalize_segment_scope_uri(l_scope_raw)
        except ValueError:
            # Malformed scope on disk must still surface as overlapping fail-closed error
            out.append(lease)
            continue
        if not scopes_overlap(l_scope, target_scope):
            continue
        out.append(lease)
    # Sort: unexpired first, then highest RBAC rank, then most specific scope
    def _sort_key(item: dict[str, Any]) -> tuple[int, int, int]:
        exp = float(item.get("expires_epoch_s") or 0.0)
        is_unexpired = 1 if (exp <= 0.0 or now_epoch <= exp) else 0
        rank = SPOC_RBAC_ROLE_RANKS.get(str(item.get("role") or "").lower(), 0)
        depth = len(str(item.get("scope_uri") or "").split("/"))
        return (is_unexpired, rank, depth)

    out.sort(key=_sort_key, reverse=True)
    return out


def _audit_segment_spoc(
    audit_path: Path | str | None,
    event: str,
    decision: str,
    details: dict[str, Any],
) -> None:
    if audit_path is None:
        return
    append_audit_record(Path(audit_path), event=event, decision=decision, details=details)


def claim_segment_spoc_lease(
    workspace_root: Path | str,
    *,
    principal_id: str,
    role: str,
    scope_uri: str,
    signing_key: Any,
    ttl_s: int = 3600,
    reason: str = "",
    now_epoch: float | None = None,
    audit_path: Path | str | None = None,
) -> dict[str, Any]:
    """Claim a cryptographically signed Segment SPOC Lease for a human operator role."""
    norm_p = str(principal_id or "").strip()
    norm_r = str(role or "").strip().lower()
    norm_scope = normalize_segment_scope_uri(scope_uri)
    if not norm_p or is_non_human_spoc_identity(norm_p, norm_r):
        raise ValueError(f"SEGMENT_SPOC_AI_DENIED: non-human or empty principal '{norm_p}' cannot claim Segment SPOC")
    if norm_r not in SPOC_RBAC_ROLES:
        raise ValueError(f"UNKNOWN_RBAC_ROLE: unsupported role '{role}'. Valid: {sorted(SPOC_RBAC_ROLES)}")
    if "actuate" not in SPOC_RBAC_PERMISSIONS[norm_r]:
        raise ValueError(f"RBAC_PERMISSION_DENIED: role '{norm_r}' is read-only and cannot claim control Segment SPOC")

    ttl = max(1, int(ttl_s))
    now = float(now_epoch) if now_epoch is not None else time.time()
    registry, err = load_segment_spoc_registry(workspace_root)
    if err is not None:
        raise ValueError(f"SEGMENT_SPOC_REGISTRY_CORRUPT: {err}")
    if registry is None:
        registry = {
            "schema_version": SEGMENT_SPOC_REGISTRY_SCHEMA,
            "leases": {},
            "history": [],
            "software_pl_sil_credit": 0,
        }

    overlaps = _active_overlapping_leases(registry, norm_scope, now)
    for existing in overlaps:
        exp = float(existing.get("expires_epoch_s") or 0.0)
        if exp > 0.0 and now > exp:
            continue
        if str(existing.get("principal_id") or "").strip() != norm_p:
            raise ValueError(
                f"SEGMENT_SPOC_CONFLICT: '{existing.get('principal_id')}' ({existing.get('role')}) "
                f"holds active lease on '{existing.get('scope_uri')}'; use supervisor preemption or shift handoff"
            )

    expires = now + ttl
    lease_id = f"spoc-{uuid.uuid4().hex[:12]}"
    body: dict[str, Any] = {
        "schema_version": SEGMENT_SPOC_SCHEMA_VERSION,
        "lease_id": lease_id,
        "status": "active",
        "principal_id": norm_p,
        "role": norm_r,
        "scope_uri": norm_scope,
        "reason": str(reason or "").strip(),
        "claimed_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "claimed_epoch_s": round(now, 3),
        "expires_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(expires)),
        "expires_epoch_s": round(expires, 3),
        "ttl_s": ttl,
        "software_pl_sil_credit": 0,
        "safety_boundary": SAFETY_BOUNDARY_STATEMENT,
    }
    signed = sign_segment_spoc_lease(body, signing_key)
    registry["leases"][norm_scope] = signed
    _save_segment_spoc_registry(workspace_root, registry)
    _audit_segment_spoc(
        audit_path,
        "spoc.segment.claim",
        "ALLOW",
        {
            "lease_id": lease_id,
            "principal_id": norm_p,
            "role": norm_r,
            "scope_uri": norm_scope,
            "alg": signed["signature"]["alg"],
            "software_pl_sil_credit": 0,
        },
    )
    return signed


def preempt_segment_spoc_lease(
    workspace_root: Path | str,
    *,
    supervisor_principal_id: str,
    supervisor_role: str,
    scope_uri: str,
    signing_key: Any,
    ttl_s: int = 3600,
    reason: str = "supervisor_preemption",
    now_epoch: float | None = None,
    audit_path: Path | str | None = None,
) -> dict[str, Any]:
    """Supervisor preemption of lower-rank overlapping Segment SPOC leases (strictly higher RBAC rank)."""
    sup_p = str(supervisor_principal_id or "").strip()
    sup_r = str(supervisor_role or "").strip().lower()
    norm_scope = normalize_segment_scope_uri(scope_uri)
    now = float(now_epoch) if now_epoch is not None else time.time()

    if not sup_p or is_non_human_spoc_identity(sup_p, sup_r):
        raise ValueError(f"SEGMENT_SPOC_AI_DENIED: non-human principal '{sup_p}' cannot preempt Segment SPOC")
    if sup_r not in SPOC_RBAC_ROLES or "preempt" not in SPOC_RBAC_PERMISSIONS[sup_r]:
        raise PermissionError(f"RBAC_PERMISSION_DENIED: role '{sup_r}' cannot preempt Segment SPOC leases")

    registry, err = load_segment_spoc_registry(workspace_root)
    if err is not None:
        raise ValueError(f"SEGMENT_SPOC_REGISTRY_CORRUPT: {err}")
    if registry is None:
        registry = {
            "schema_version": SEGMENT_SPOC_REGISTRY_SCHEMA,
            "leases": {},
            "history": [],
            "software_pl_sil_credit": 0,
        }

    overlaps = _active_overlapping_leases(registry, norm_scope, now)
    preempted_ids: list[str] = []
    for existing in overlaps:
        exp = float(existing.get("expires_epoch_s") or 0.0)
        if exp > 0.0 and now > exp:
            continue
        allowed, code, why, _ = evaluate_segment_spoc_rule(
            active_principal=str(existing.get("principal_id") or ""),
            active_role=str(existing.get("role") or ""),
            active_scope=str(existing.get("scope_uri") or ""),
            active_sig_valid=True,
            active_expired=False,
            requester_principal=sup_p,
            requester_role=sup_r,
            target_scope=norm_scope,
            action="preempt",
        )
        if not allowed:
            _audit_segment_spoc(
                audit_path,
                "spoc.segment.preempt",
                "DENY",
                {
                    "supervisor_principal_id": sup_p,
                    "supervisor_role": sup_r,
                    "scope_uri": norm_scope,
                    "code": code,
                    "reason": why[:240],
                },
            )
            raise PermissionError(why)

    for existing in overlaps:
        exp = float(existing.get("expires_epoch_s") or 0.0)
        if exp > 0.0 and now > exp:
            continue
        old_scope = str(existing.get("scope_uri") or "")
        old_id = str(existing.get("lease_id") or "")
        preempted_ids.append(old_id)
        archived = {
            **existing,
            "status": "preempted",
            "preempted_by_principal_id": sup_p,
            "preempted_by_role": sup_r,
            "preempted_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        }
        registry.setdefault("history", []).append(archived)
        registry["leases"].pop(old_scope, None)

    ttl = max(1, int(ttl_s))
    expires = now + ttl
    lease_id = f"spoc-{uuid.uuid4().hex[:12]}"
    body: dict[str, Any] = {
        "schema_version": SEGMENT_SPOC_SCHEMA_VERSION,
        "lease_id": lease_id,
        "status": "active",
        "principal_id": sup_p,
        "role": sup_r,
        "scope_uri": norm_scope,
        "reason": str(reason or "supervisor_preemption").strip(),
        "preempted_lease_ids": preempted_ids,
        "claimed_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "claimed_epoch_s": round(now, 3),
        "expires_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(expires)),
        "expires_epoch_s": round(expires, 3),
        "ttl_s": ttl,
        "software_pl_sil_credit": 0,
        "safety_boundary": SAFETY_BOUNDARY_STATEMENT,
    }
    signed = sign_segment_spoc_lease(body, signing_key)
    registry["leases"][norm_scope] = signed
    _save_segment_spoc_registry(workspace_root, registry)
    _audit_segment_spoc(
        audit_path,
        "spoc.segment.preempt",
        "ALLOW",
        {
            "lease_id": lease_id,
            "supervisor_principal_id": sup_p,
            "supervisor_role": sup_r,
            "scope_uri": norm_scope,
            "preempted_lease_ids": preempted_ids,
            "alg": signed["signature"]["alg"],
            "software_pl_sil_credit": 0,
        },
    )
    return signed


def handoff_segment_spoc_lease(
    workspace_root: Path | str,
    *,
    from_principal_id: str,
    from_signing_key: Any,
    to_principal_id: str,
    to_role: str,
    to_signing_key: Any,
    scope_uri: str,
    verifier_keys: Any = None,
    ttl_s: int = 3600,
    reason: str = "shift_handoff",
    now_epoch: float | None = None,
    audit_path: Path | str | None = None,
) -> dict[str, Any]:
    """Dual-signed cryptographic shift handoff from outgoing holder to incoming human operator."""
    from_p = str(from_principal_id or "").strip()
    to_p = str(to_principal_id or "").strip()
    to_r = str(to_role or "").strip().lower()
    norm_scope = normalize_segment_scope_uri(scope_uri)
    now = float(now_epoch) if now_epoch is not None else time.time()

    if not from_p or is_non_human_spoc_identity(from_p):
        raise ValueError(f"SEGMENT_SPOC_AI_DENIED: invalid outgoing principal '{from_p}'")
    if not to_p or is_non_human_spoc_identity(to_p, to_r):
        raise ValueError(f"SEGMENT_SPOC_AI_DENIED: non-human incoming principal '{to_p}' denied shift handoff")
    if to_r not in SPOC_RBAC_ROLES or "actuate" not in SPOC_RBAC_PERMISSIONS[to_r]:
        raise ValueError(f"RBAC_PERMISSION_DENIED: incoming role '{to_r}' cannot receive Segment SPOC control lease")

    registry, err = load_segment_spoc_registry(workspace_root)
    if err is not None or registry is None:
        raise ValueError(f"SEGMENT_SPOC_LEASE_REQUIRED: no active lease to hand off ({err or 'none'})")

    existing = (registry.get("leases") or {}).get(norm_scope)
    if not isinstance(existing, dict) or str(existing.get("status") or "").lower() != "active":
        raise ValueError(f"SEGMENT_SPOC_LEASE_REQUIRED: no active Segment SPOC lease on '{norm_scope}'")
    if str(existing.get("principal_id") or "").strip() != from_p:
        raise PermissionError(
            f"SEGMENT_SPOC_CONFLICT: '{from_p}' does not hold the active lease on '{norm_scope}' "
            f"(held by '{existing.get('principal_id')}')"
        )
    exp = float(existing.get("expires_epoch_s") or 0.0)
    if exp > 0.0 and now > exp:
        raise ValueError(f"SEGMENT_SPOC_LEASE_EXPIRED: lease on '{norm_scope}' already expired")

    # Verify the existing lease signature before handing off
    check_keys = verifier_keys if verifier_keys is not None else {from_p: _coerce_signing_key(from_signing_key).public}
    sig_ok, _, sig_why = verify_segment_spoc_signature(existing, check_keys)
    if not sig_ok:
        raise PermissionError(f"SEGMENT_SPOC_INVALID_SIGNATURE: cannot hand off unverified lease ({sig_why})")

    from_lease_id = str(existing.get("lease_id") or "")
    handoff_body: dict[str, Any] = {
        "schema_version": "graft.segment_spoc_handoff/0.3",
        "from_lease_id": from_lease_id,
        "from_principal_id": from_p,
        "to_principal_id": to_p,
        "to_role": to_r,
        "scope_uri": norm_scope,
        "handed_off_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "reason": str(reason or "shift_handoff").strip(),
    }
    signed_handoff = _sign_canonical_object(handoff_body, from_signing_key)

    archived = {
        **existing,
        "status": "handed_off",
        "handed_off_to_principal_id": to_p,
        "handed_off_at_utc": handoff_body["handed_off_at_utc"],
    }
    registry.setdefault("history", []).append(archived)

    ttl = max(1, int(ttl_s))
    expires = now + ttl
    new_lease_id = f"spoc-{uuid.uuid4().hex[:12]}"
    new_body: dict[str, Any] = {
        "schema_version": SEGMENT_SPOC_SCHEMA_VERSION,
        "lease_id": new_lease_id,
        "status": "active",
        "principal_id": to_p,
        "role": to_r,
        "scope_uri": norm_scope,
        "reason": str(reason or "shift_handoff").strip(),
        "handoff_from_lease_id": from_lease_id,
        "handoff_from_principal_id": from_p,
        "handoff_receipt": signed_handoff,
        "claimed_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "claimed_epoch_s": round(now, 3),
        "expires_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(expires)),
        "expires_epoch_s": round(expires, 3),
        "ttl_s": ttl,
        "software_pl_sil_credit": 0,
        "safety_boundary": SAFETY_BOUNDARY_STATEMENT,
    }
    signed_new = sign_segment_spoc_lease(new_body, to_signing_key)
    registry["leases"][norm_scope] = signed_new
    _save_segment_spoc_registry(workspace_root, registry)
    _audit_segment_spoc(
        audit_path,
        "spoc.segment.handoff",
        "ALLOW",
        {
            "from_lease_id": from_lease_id,
            "from_principal_id": from_p,
            "to_lease_id": new_lease_id,
            "to_principal_id": to_p,
            "to_role": to_r,
            "scope_uri": norm_scope,
            "alg": signed_new["signature"]["alg"],
            "software_pl_sil_credit": 0,
        },
    )
    return signed_new


def release_segment_spoc_lease(
    workspace_root: Path | str,
    *,
    principal_id: str,
    role: str,
    scope_uri: str,
    reason: str = "released",
    now_epoch: float | None = None,
    audit_path: Path | str | None = None,
) -> dict[str, Any]:
    """Release an active Segment SPOC Lease (allowed for lease holder or strictly higher-rank supervisor)."""
    norm_p = str(principal_id or "").strip()
    norm_r = str(role or "").strip().lower()
    norm_scope = normalize_segment_scope_uri(scope_uri)
    now = float(now_epoch) if now_epoch is not None else time.time()

    if not norm_p or is_non_human_spoc_identity(norm_p, norm_r):
        raise ValueError(f"SEGMENT_SPOC_AI_DENIED: non-human principal '{norm_p}' cannot release Segment SPOC")
    if norm_r not in SPOC_RBAC_ROLES:
        raise ValueError(f"UNKNOWN_RBAC_ROLE: unsupported role '{role}'")

    registry, err = load_segment_spoc_registry(workspace_root)
    if err is not None or registry is None:
        raise ValueError(f"SEGMENT_SPOC_NOT_FOUND: no active lease on '{norm_scope}'")
    existing = (registry.get("leases") or {}).get(norm_scope)
    if not isinstance(existing, dict) or str(existing.get("status") or "").lower() != "active":
        raise ValueError(f"SEGMENT_SPOC_NOT_FOUND: no active lease on '{norm_scope}'")

    holder_p = str(existing.get("principal_id") or "").strip()
    holder_r = str(existing.get("role") or "").strip().lower()
    if holder_p != norm_p:
        if SPOC_RBAC_ROLE_RANKS.get(norm_r, 0) <= SPOC_RBAC_ROLE_RANKS.get(holder_r, 0):
            raise PermissionError(
                f"SEGMENT_SPOC_RELEASE_DENIED: '{norm_p}' ({norm_r}) cannot release lease held by '{holder_p}' ({holder_r})"
            )

    released = {
        **existing,
        "status": "released",
        "released_by_principal_id": norm_p,
        "released_by_role": norm_r,
        "released_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "release_reason": str(reason or "released").strip(),
    }
    registry.setdefault("history", []).append(released)
    registry["leases"].pop(norm_scope, None)
    _save_segment_spoc_registry(workspace_root, registry)
    _audit_segment_spoc(
        audit_path,
        "spoc.segment.release",
        "ALLOW",
        {
            "lease_id": existing.get("lease_id"),
            "released_by_principal_id": norm_p,
            "scope_uri": norm_scope,
            "software_pl_sil_credit": 0,
        },
    )
    return released


def check_segment_spoc_authority(
    workspace_root: Path | str,
    *,
    requester_principal: str,
    requester_role: str,
    target_scope: str,
    action: str = "actuate",
    verifier_keys: Any = None,
    require_pq: bool = False,
    now_epoch: float | None = None,
    force_python: bool = False,
) -> SegmentSpocCheckResult:
    """Verify cryptographic Segment SPOC Lease and evaluate RBAC + scope authority (fail-closed)."""
    now = float(now_epoch) if now_epoch is not None else time.time()
    req_p = str(requester_principal or "").strip()
    req_r = str(requester_role or "").strip().lower()
    act = str(action or "").strip().lower()

    registry, reg_err = load_segment_spoc_registry(workspace_root)
    if reg_err is not None:
        # Software HOLD stays allowed for valid human roles even if registry file is corrupt
        if act == "hold" and req_p and not is_non_human_spoc_identity(req_p, req_r) and req_r in SPOC_RBAC_ROLES:
            return SegmentSpocCheckResult(
                allowed=True,
                code="SEGMENT_SPOC_HOLD_ALLOWED",
                reason=f"Software HOLD allowed despite registry error ({reg_err}) (0 PL/SIL)",
                requester_principal=req_p,
                requester_role=req_r,
                target_scope=str(target_scope),
                action=act,
                signature_valid=False,
            )
        return SegmentSpocCheckResult(
            allowed=False,
            code="SEGMENT_SPOC_REGISTRY_CORRUPT",
            reason=f"SEGMENT_SPOC_REGISTRY_CORRUPT: {reg_err} (fail-closed)",
            requester_principal=req_p,
            requester_role=req_r,
            target_scope=str(target_scope),
            action=act,
            signature_valid=False,
        )

    try:
        norm_target = normalize_segment_scope_uri(target_scope)
    except ValueError as exc:
        return SegmentSpocCheckResult(
            allowed=False,
            code="INVALID_SCOPE_URI",
            reason=f"INVALID_SCOPE_URI: {exc}",
            requester_principal=req_p,
            requester_role=req_r,
            target_scope=str(target_scope),
            action=act,
        )

    overlaps = _active_overlapping_leases(registry, norm_target, now)
    chosen: dict[str, Any] | None = None
    sig_valid = True
    sig_profile: str | None = None
    sig_err: str | None = None
    expired = False

    # Pass 1 (fail-closed): verify EVERY overlapping lease's signature so a tampered overlapping
    # lease can never be shadowed by another valid lease.
    verified_overlaps: list[tuple[dict[str, Any], bool, str | None]] = []
    for cand in overlaps:
        cand_exp_epoch = float(cand.get("expires_epoch_s") or 0.0)
        cand_expired = cand_exp_epoch > 0.0 and now > cand_exp_epoch
        cand_ok, cand_prof, cand_msg = verify_segment_spoc_signature(
            cand, verifier_keys, require_pq=require_pq
        )
        if not cand_ok:
            chosen = cand
            sig_valid = False
            sig_profile = cand_prof
            sig_err = cand_msg
            expired = cand_expired
            break
        verified_overlaps.append((cand, cand_expired, cand_prof))

    if chosen is not None:
        allowed, code, reason, engine = evaluate_segment_spoc_rule(
            active_principal=str(chosen.get("principal_id") or ""),
            active_role=str(chosen.get("role") or ""),
            active_scope=str(chosen.get("scope_uri") or ""),
            active_sig_valid=False,
            active_expired=expired,
            requester_principal=req_p,
            requester_role=req_r,
            target_scope=norm_target,
            action=act,
            force_python=force_python,
        )
        if not allowed and sig_err and code == "SEGMENT_SPOC_INVALID_SIGNATURE":
            reason = f"{code}: {sig_err}"
    elif verified_overlaps:
        # Pass 2: evaluate all unexpired verified overlapping leases (if any); any denial fails closed.
        unexpired_entries = [item for item in verified_overlaps if not item[1]]
        to_eval = unexpired_entries if unexpired_entries else [verified_overlaps[0]]
        chosen, expired, sig_profile = to_eval[0]
        allowed, code, reason, engine = evaluate_segment_spoc_rule(
            active_principal=str(chosen.get("principal_id") or ""),
            active_role=str(chosen.get("role") or ""),
            active_scope=str(chosen.get("scope_uri") or ""),
            active_sig_valid=True,
            active_expired=expired,
            requester_principal=req_p,
            requester_role=req_r,
            target_scope=norm_target,
            action=act,
            force_python=force_python,
        )
        if allowed and len(to_eval) > 1:
            for cand, cand_exp, cand_prof in to_eval[1:]:
                c_allowed, c_code, c_reason, c_engine = evaluate_segment_spoc_rule(
                    active_principal=str(cand.get("principal_id") or ""),
                    active_role=str(cand.get("role") or ""),
                    active_scope=str(cand.get("scope_uri") or ""),
                    active_sig_valid=True,
                    active_expired=cand_exp,
                    requester_principal=req_p,
                    requester_role=req_r,
                    target_scope=norm_target,
                    action=act,
                    force_python=force_python,
                )
                if not c_allowed:
                    chosen, expired, sig_profile = cand, cand_exp, cand_prof
                    allowed, code, reason, engine = c_allowed, c_code, c_reason, c_engine
                    break
    else:
        allowed, code, reason, engine = evaluate_segment_spoc_rule(
            active_principal=None,
            active_role=None,
            active_scope=None,
            active_sig_valid=True,
            active_expired=False,
            requester_principal=req_p,
            requester_role=req_r,
            target_scope=norm_target,
            action=act,
            force_python=force_python,
        )

    return SegmentSpocCheckResult(
        allowed=allowed,
        code=code,
        reason=reason,
        requester_principal=req_p,
        requester_role=req_r,
        target_scope=norm_target,
        action=act,
        active_principal=(str(chosen.get("principal_id") or "") or None) if chosen is not None else None,
        active_role=(str(chosen.get("role") or "") or None) if chosen is not None else None,
        active_scope=(str(chosen.get("scope_uri") or "") or None) if chosen is not None else None,
        lease_id=(str(chosen.get("lease_id") or "") or None) if chosen is not None else None,
        signature_valid=sig_valid if chosen is not None else None,
        signature_profile=sig_profile,
        expired=expired,
        software_pl_sil_credit=0,
        engine=engine,
    )


__all__ = [
    "EXCLUSIVE_HARDWARE_HOLDERS",
    "NON_HUMAN_SPOC_ACTORS",
    "SEGMENT_SPOC_REGISTRY_SCHEMA",
    "SEGMENT_SPOC_REL_PATH",
    "SEGMENT_SPOC_SCHEMA_VERSION",
    "SPOC_LEASE_REL_PATH",
    "SPOC_RBAC_PERMISSIONS",
    "SPOC_RBAC_ROLE_RANKS",
    "SPOC_RBAC_ROLES",
    "SPOC_SCHEMA_VERSION",
    "SegmentSpocCheckResult",
    "SpocCheckResult",
    "VALID_SEGMENT_SPOC_ACTIONS",
    "VALID_SPOC_HOLDERS",
    "check_segment_spoc_authority",
    "check_spoc_authority",
    "claim_segment_spoc_lease",
    "claim_spoc_lease",
    "evaluate_segment_spoc_rule",
    "handoff_segment_spoc_lease",
    "is_non_human_spoc_identity",
    "load_segment_spoc_registry",
    "load_spoc_lease",
    "normalize_segment_scope_uri",
    "preempt_segment_spoc_lease",
    "release_segment_spoc_lease",
    "release_spoc_lease",
    "scope_covers",
    "scopes_overlap",
    "sign_segment_spoc_lease",
    "verify_segment_spoc_signature",
]
