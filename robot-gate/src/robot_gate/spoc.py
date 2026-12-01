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
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from . import SAFETY_BOUNDARY_STATEMENT
from .bounded_bridge import canonical_json_bytes

SPOC_LEASE_REL_PATH = ".robot-gate/spoc_lease.json"
SPOC_SCHEMA_VERSION = "0.1-draft"

VALID_SPOC_HOLDERS: frozenset[str] = frozenset(
    {
        "teach_pendant",
        "safety_plc",
        "local_operator",
        "ai_planner",
        "mcp_client",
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


def check_spoc_authority(
    workspace_root: Path | str,
    *,
    requester: str = "ai_planner",
    now_epoch: float | None = None,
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
    if doc is None:
        return SpocCheckResult(
            allowed=True,
            requester=norm_req,
            active_holder=None,
            lease_present=False,
            expired=False,
            reason="No exclusive SPOC lease active",
        )

    status = str(doc.get("status") or "").lower()
    holder = str(doc.get("holder") or "").lower() or None
    lease_sha = str(doc.get("lease_sha256") or "")
    if status == "released" or holder is None:
        return SpocCheckResult(
            allowed=True,
            requester=norm_req,
            active_holder=None,
            lease_present=True,
            expired=False,
            reason="SPOC lease is released",
            lease_sha256=lease_sha,
        )

    exp_epoch = float(doc.get("expires_epoch_s") or 0.0)
    if exp_epoch > 0.0 and now > exp_epoch:
        return SpocCheckResult(
            allowed=True,
            requester=norm_req,
            active_holder=None,
            lease_present=True,
            expired=True,
            reason=f"Prior SPOC lease for '{holder}' expired",
            lease_sha256=lease_sha,
        )

    if holder in EXCLUSIVE_HARDWARE_HOLDERS and norm_req != holder:
        return SpocCheckResult(
            allowed=False,
            requester=norm_req,
            active_holder=holder,
            lease_present=True,
            expired=False,
            reason=(
                f"SPOC_EXCLUSIVE_LOCK: '{holder}' holds active Single Point of Control authority "
                f"(actor={doc.get('actor')}); '{norm_req}' commands denied until released"
            ),
            lease_sha256=lease_sha,
        )

    if holder != norm_req:
        return SpocCheckResult(
            allowed=False,
            requester=norm_req,
            active_holder=holder,
            lease_present=True,
            expired=False,
            reason=f"SPOC_CONFLICT: '{holder}' holds active control lease; '{norm_req}' denied",
            lease_sha256=lease_sha,
        )

    return SpocCheckResult(
        allowed=True,
        requester=norm_req,
        active_holder=holder,
        lease_present=True,
        expired=False,
        reason=f"SPOC authority held by '{holder}'",
        lease_sha256=lease_sha,
    )


__all__ = [
    "EXCLUSIVE_HARDWARE_HOLDERS",
    "SPOC_LEASE_REL_PATH",
    "SPOC_SCHEMA_VERSION",
    "SpocCheckResult",
    "VALID_SPOC_HOLDERS",
    "check_spoc_authority",
    "claim_spoc_lease",
    "load_spoc_lease",
    "release_spoc_lease",
]
