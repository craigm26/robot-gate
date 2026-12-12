"""Phase 2 Local Watch Space Autonomy Runner for robot-gate (:8785).

Implements:
  1. Offline verification of `.robot-gate/autonomy_lease.json` (`graft.autonomy_lease/0.1`)
     with strict `pqc-hybrid-v1` (ML-DSA-65 + Ed25519) over RFC 8785 JCS (zero downgrade),
     <= 4-hour lease ceiling, 30-second dead-man heartbeat enforcement, and SHA-256 binding
     to `ROBOT.md` and `envelope.json`.
  2. Deterministic 5-stage Watch Space autonomy state machine matching `scripts/watch-space.mjs`:
     IDLE -> SCAN_WIGGLE -> ALIGN_HOVER -> COMPLIANT_DESCEND -> CLAMP_VERIFY ->
     TEST_LIFT -> TRANSIT_PLACE -> RELEASE_VERIFY -> RATCHET_MEMORY -> HOLD_WATCHDOG
     (max 3 grasp retries).
  3. Fail-closed watchdog enforcement: immediately transitions to `HOLD_WATCHDOG`, revokes
     `.robot-gate/autonomy_lease.json`, and demotes the Trust Ladder to `L0_OBSERVE` on:
     SW HOLD / estop, missed >30s heartbeat, expired lease, `ROBOT.md` or `envelope.json`
     digest change, hand intrusion, iPhone LiDAR stand drift > 15 mm, arm load guard >= 35%
     or >= 8 deg following error, or 3 grasp whiffs.
  4. Default `dry_run=True` (0 torque). Live hardware dispatch occurs ONLY when
     `dry_run is False` AND lease valid AND runtime armed AND estop clear, and ALWAYS routes
     through `ROBOT.md` / Envelope 0.2 gates without ever widening bounds or overriding DENY.

Hardware Safety Boundary: 0 PL/SIL software autonomy runner only. Never widens signed
ROBOT.md / Envelope 0.2 bounds, never overrides deterministic DENY, and never replaces
physical guarding or a hardwired ISO 13850 emergency stop.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import secrets
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from . import pqsig
from .audit import append_audit_record
from .bounded_bridge import canonical_json_bytes, check_swept_path_fast
from .cell_memory import active_memory_path, remember_entry
from .fingerprint import sha256_file
from .gate import resolve_key_file
from .manifest import load_manifest
from .trust import TrustLadder, TrustLevel

AUTONOMY_LEASE_SCHEMA = "graft.autonomy_lease/0.1"
AUTONOMY_LEASE_REL = ".robot-gate/autonomy_lease.json"
WATCH_SPACE_REL = ".robot-gate/watch_space.json"
TRUST_LADDER_REL = ".robot-gate/trust_ladder.json"

DEFAULT_L3_LEASE_MIN = 60
MAX_L3_LEASE_MIN = 240
MAX_L3_LEASE_SECONDS = MAX_L3_LEASE_MIN * 60  # 4 hours hard ceiling
DEFAULT_HEARTBEAT_TIMEOUT_S = 30
MIN_HEARTBEAT_TIMEOUT_S = 10
MAX_HEARTBEAT_TIMEOUT_S = 60

AUTONOMY_STAGES: tuple[str, ...] = (
    "IDLE",
    "WATCHING_IDLE",
    "CONTAINER_OPEN_CHECK",
    "SCAN_WIGGLE",
    "ALIGN_HOVER",
    "COMPLIANT_DESCEND",
    "CLAMP_VERIFY",
    "TEST_LIFT",
    "TRANSIT_PLACE",
    "RELEASE_VERIFY",
    "RATCHET_MEMORY",
    "BOX_CLOSED_STOP",
    "HOLD_WATCHDOG",
)

MAX_GRASP_RETRIES = 3
DEFAULT_GRIPPER_EMPTY_STOP_PCT = 51.0
DEFAULT_GRIPPER_MIN_STOP_MARGIN_PCT = 10.0
DEFAULT_GRIPPER_MIN_LOAD_PCT = 16.0
DEFAULT_ARM_LOAD_GUARD_PCT = 35.0
DEFAULT_ARM_FOLLOWING_ERROR_DEG = 8.0
DEFAULT_STAND_DRIFT_LIMIT_MM = 15.0

HOLD_WATCH_STATUSES = frozenset(
    {
        "HOLD_HAND_INTRUSION",
        "HOLD_STAND_DRIFT",
        "HOLD_SERVO_RESISTANCE",
        "HOLD_SW_HOLD",
    }
)

VALID_RUNNER_ACTIONS = frozenset({"status", "start", "step", "stop", "heartbeat"})

SAFETY_CREDIT = "0_PL_SIL"
AUTONOMY_RUNNER_SAFETY_NOTICE = (
    "0 PL/SIL software Watch Space autonomy runner only: NEVER widens signed ROBOT.md / "
    "Envelope 0.2 bounds, NEVER overrides deterministic DENY, and NEVER replaces physical "
    "guarding or a hardwired ISO 13850 emergency stop."
)

_SAFE_KID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_L3_TRUST_STRINGS = frozenset({"L3_FROZEN", "L3_AUTONOMOUS", "L3_AUTONOMOUS_FROZEN", "L3"})


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _utc_iso(epoch_s: float | None = None) -> str:
    ts = time.time() if epoch_s is None else float(epoch_s)
    dt = datetime.fromtimestamp(ts, tz=timezone.utc)
    return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _parse_utc_iso(raw: Any) -> float | None:
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    try:
        norm = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
        dt = datetime.fromisoformat(norm)
        if dt.tzinfo is None:
            return None
        val = dt.timestamp()
        return val if math.isfinite(val) else None
    except ValueError:
        return None


def _finite_float(raw: Any) -> float | None:
    if raw is None or isinstance(raw, bool):
        return None
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return None
    return val if math.isfinite(val) else None


def _round1(val: float) -> float:
    return round(float(val), 1)


def _safe_read_json(path: Path) -> dict[str, Any] | None:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else None
    except Exception:
        return None


def _atomic_write_json(path: Path, payload: Mapping[str, Any], mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}.{secrets.token_hex(4)}"
    data = (json.dumps(dict(payload), indent=2) + "\n").encode("utf-8")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    try:
        os.chmod(tmp, mode)
    except OSError:
        pass
    os.replace(tmp, path)
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _read_gate_yaml(root: Path) -> dict[str, Any]:
    gate_yaml = root / "gate.yaml"
    if not gate_yaml.is_file():
        return {}
    try:
        parsed = yaml.safe_load(gate_yaml.read_text(encoding="utf-8")) or {}
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def _is_l3_trust_value(val: Any) -> bool:
    if isinstance(val, TrustLevel):
        return val == TrustLevel.L3_AUTONOMOUS_FROZEN
    if isinstance(val, int) and not isinstance(val, bool):
        return val == int(TrustLevel.L3_AUTONOMOUS_FROZEN)
    if isinstance(val, str):
        norm = val.strip().upper()
        return norm in _L3_TRUST_STRINGS
    return False


def _normalize_trust_name(val: Any) -> str:
    if isinstance(val, TrustLevel):
        return val.name
    if isinstance(val, int) and not isinstance(val, bool):
        try:
            return TrustLevel(val).name
        except ValueError:
            return "L0_OBSERVE"
    if isinstance(val, str):
        norm = val.strip().upper()
        if norm in _L3_TRUST_STRINGS:
            return TrustLevel.L3_AUTONOMOUS_FROZEN.name
        if norm in ("L2_SUPERVISED_CHAIN", "L2_SUPERVISED", "L2"):
            return TrustLevel.L2_SUPERVISED_CHAIN.name
        if norm in ("L1_ATOMIC_ASSIST", "L1_ATOMIC", "L1"):
            return TrustLevel.L1_ATOMIC_ASSIST.name
    return TrustLevel.L0_OBSERVE.name


def _read_disk_trust_level(root: Path, robot_id: str | None = None) -> str | None:
    """Read trust level from `.robot-gate/trust_ladder.json` (supports Python and JS schemas)."""
    raw = _safe_read_json(root / TRUST_LADDER_REL)
    if not raw:
        return None
    robots = raw.get("robots")
    if isinstance(robots, dict) and robots:
        if robot_id and isinstance(robots.get(robot_id), dict):
            return _normalize_trust_name(robots[robot_id].get("level"))
        if len(robots) == 1:
            only = next(iter(robots.values()))
            if isinstance(only, dict):
                return _normalize_trust_name(only.get("level"))
        return None
    if "level" in raw:
        return _normalize_trust_name(raw.get("level"))
    return None


def _hash_file_if_exists(path: Path) -> str | None:
    if path.is_file():
        return sha256_file(path)
    return None


# ---------------------------------------------------------------------------
# Offline Key Resolution & pqc-hybrid-v1 Lease Signing / Revocation / Verify
# ---------------------------------------------------------------------------


def resolve_cell_public_keys(
    workspace_root: Path | str,
    *,
    public_key_path: Path | str | None = None,
    kid: str | None = None,
) -> list[tuple[Path, pqsig.PublicKeys]]:
    """Resolve trusted workspace public keys offline in priority order.

    Never treats private key files as trusted public key sources, matching
    `scripts/cell-scaffolder.mjs` `resolveCellPublicKeys`.
    """
    root = Path(workspace_root).resolve()
    raw_cfg = _read_gate_yaml(root)
    candidates: list[Path] = []

    if public_key_path is not None:
        p = Path(public_key_path).expanduser()
        candidates.append(p if p.is_absolute() else (root / p))

    cfg_pub = raw_cfg.get("public_key_path")
    if isinstance(cfg_pub, str) and cfg_pub.strip():
        cp = Path(cfg_pub.strip()).expanduser()
        candidates.append(cp if cp.is_absolute() else (root / cp))

    candidates.extend(
        [
            root / ".robot-gate" / "keys" / "robot_gate.pub.json",
            root / ".robot-gate" / "keys" / "cell.pub",
            root / ".robot-gate" / "keys" / "robot_gate.pub.pem",
            root / "keys" / "manifest-ed25519-public.pem",
        ]
    )

    if isinstance(kid, str) and _SAFE_KID_RE.match(kid):
        candidates.append(root / "keys" / "rrf" / f"{kid}.json")
        candidates.append(root / "keys" / "rrf" / f"{kid}.pem")

    seen: set[Path] = set()
    resolved_keys: list[tuple[Path, pqsig.PublicKeys]] = []
    for cand in candidates:
        resolved = resolve_key_file(cand)
        if resolved is None or not resolved.is_file():
            continue
        real = resolved.resolve()
        if real in seen:
            continue
        seen.add(real)
        try:
            text = real.read_text(encoding="utf-8")
        except OSError:
            continue
        if "PRIVATE KEY" in text:
            continue
        stripped = text.lstrip()
        if stripped.startswith("{"):
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                continue
            if pqsig.looks_like_private_key_json(parsed):
                continue
        pub, _err = pqsig.try_load_public_keys(text)
        if pub is not None:
            resolved_keys.append((real, pub))
    return resolved_keys


def resolve_cell_signing_key(
    workspace_root: Path | str,
    *,
    private_key_path: Path | str | None = None,
) -> tuple[Path, pqsig.SigningKey] | None:
    """Resolve a local `pqc-hybrid-v1` signing key if present on disk."""
    root = Path(workspace_root).resolve()
    raw_cfg = _read_gate_yaml(root)
    candidates: list[Path] = []

    if private_key_path is not None:
        p = Path(private_key_path).expanduser()
        candidates.append(p if p.is_absolute() else (root / p))

    cfg_priv = raw_cfg.get("private_key_path")
    if isinstance(cfg_priv, str) and cfg_priv.strip():
        cp = Path(cfg_priv.strip()).expanduser()
        candidates.append(cp if cp.is_absolute() else (root / cp))

    candidates.extend(
        [
            root / ".robot-gate" / "keys" / "robot_gate.key.json",
            root / ".robot-gate" / "keys" / "cell.key",
            root / ".robot-gate" / "keys" / "robot_gate.key.pem",
        ]
    )

    for cand in candidates:
        resolved = resolve_key_file(cand)
        if resolved is None or not resolved.is_file():
            continue
        try:
            key = pqsig.load_signing_key(resolved)
        except Exception:
            continue
        if key.is_hybrid:
            return resolved.resolve(), key
    return None


def sign_autonomy_lease_doc(
    unsigned_body: Mapping[str, Any],
    signing_key: pqsig.SigningKey,
    *,
    kid: str | None = None,
    now_s: float | None = None,
) -> dict[str, Any]:
    """Sign an autonomy lease body with `pqc-hybrid-v1` over RFC 8785 JCS."""
    if not signing_key.is_hybrid:
        raise pqsig.LegacySigningKeyError(
            "pqc-hybrid-v1 keypair (ML-DSA-65 + Ed25519) required to sign autonomy lease"
        )
    unsigned = {k: v for k, v in unsigned_body.items() if k != "signature"}
    canonical = canonical_json_bytes(unsigned)
    digest = hashlib.sha256(canonical).hexdigest()
    sig = signing_key.sign(canonical)
    resolved_kid = kid or pqsig.jwk_thumbprint(pqsig.b64url(signing_key.public.ed25519_raw))
    return {
        **unsigned,
        "signature": {
            "alg": pqsig.PROFILE_HYBRID,
            "canonicalization": "RFC8785-JCS",
            "kid": resolved_kid,
            "pq_kid": signing_key.pq_kid,
            "sha256": digest,
            "sig": sig,
            "signedAtUtc": _utc_iso(now_s),
        },
    }


def mint_autonomy_lease(
    workspace_root: Path | str,
    *,
    auth_factor: str = "local_challenge",
    operator: str = "graft-workbench",
    lease_minutes: int = DEFAULT_L3_LEASE_MIN,
    heartbeat_timeout_s: int = DEFAULT_HEARTBEAT_TIMEOUT_S,
    standing_order_hash: str | None = None,
    reason: str = "operator_2fa_l3_unlock",
    now_s: float | None = None,
    private_key_path: Path | str | None = None,
    manifest_path: str = "ROBOT.md",
    envelope_path: str = "envelope.json",
    extra_fields: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Mint and persist a `pqc-hybrid-v1` signed `.robot-gate/autonomy_lease.json`.

    ``extra_fields`` adds optional members to the same `graft.autonomy_lease/0.1` body (for a
    lease robot-gate issues on a signed RCAN AUTHORIZE: ``robotId``, ``frozenSkillHashes``,
    ``authority``, ``principal``, ``heartbeatKey``). They are covered by the signature; the
    core members below cannot be overridden by them.
    """
    root = Path(workspace_root).resolve()
    key_pair = resolve_cell_signing_key(root, private_key_path=private_key_path)
    if key_pair is None:
        raise ValueError("pqc-hybrid-v1 private signing key not found for workspace")
    _, signing_key = key_pair

    ts_now = time.time() if now_s is None else float(now_s)
    clamped_min = max(1, min(MAX_L3_LEASE_MIN, round(float(lease_minutes))))
    clamped_hb = max(
        MIN_HEARTBEAT_TIMEOUT_S,
        min(MAX_HEARTBEAT_TIMEOUT_S, round(float(heartbeat_timeout_s))),
    )
    robot_md_sha = _hash_file_if_exists(root / manifest_path)
    env_sha = _hash_file_if_exists(root / envelope_path)
    issued_iso = _utc_iso(ts_now)
    expires_iso = _utc_iso(ts_now + clamped_min * 60.0)
    lease_id = f"lease-{secrets.token_hex(6)}"

    unsigned = {
        "schema": AUTONOMY_LEASE_SCHEMA,
        "leaseId": lease_id,
        "workspaceDir": str(root),
        "tier": "L3_FROZEN",
        "authFactor": str(auth_factor or "local_challenge"),
        "operator": str(operator or "graft-workbench"),
        "reason": str(reason or "operator_2fa_l3_unlock"),
        "robotMdSha256": robot_md_sha,
        "envelopeSha256": env_sha,
        "standingOrderHash": standing_order_hash,
        "leaseMinutes": clamped_min,
        "heartbeatTimeoutS": clamped_hb,
        "issuedAtUtc": issued_iso,
        "expiresAtUtc": expires_iso,
        "lastHeartbeatAtUtc": issued_iso,
        "revoked": False,
        "revokedAtUtc": None,
        "revokeReason": None,
        "safetyNotice": AUTONOMY_RUNNER_SAFETY_NOTICE,
    }
    for k, v in (extra_fields or {}).items():
        if k not in unsigned and k != "signature":
            unsigned[k] = v
    signed = sign_autonomy_lease_doc(unsigned, signing_key, now_s=ts_now)
    _atomic_write_json(root / AUTONOMY_LEASE_REL, signed, mode=0o644)
    return signed


def revoke_autonomy_lease(
    workspace_root: Path | str,
    reason: str = "operator_revoked",
    *,
    now_s: float | None = None,
    private_key_path: Path | str | None = None,
) -> dict[str, Any]:
    """Fail-closed revocation of `.robot-gate/autonomy_lease.json`."""
    root = Path(workspace_root).resolve()
    lease_path = root / AUTONOMY_LEASE_REL
    existing = _safe_read_json(lease_path)
    if existing is None:
        return {"ok": True, "existed": False, "revoked": True, "lease": None}
    if existing.get("revoked") is True:
        return {"ok": True, "existed": True, "revoked": True, "lease": existing}

    ts_now = time.time() if now_s is None else float(now_s)
    unsigned = {k: v for k, v in existing.items() if k != "signature"}
    unsigned["revoked"] = True
    unsigned["revokedAtUtc"] = _utc_iso(ts_now)
    unsigned["revokeReason"] = str(reason or "operator_revoked")

    next_doc: dict[str, Any] = unsigned
    key_pair = resolve_cell_signing_key(root, private_key_path=private_key_path)
    if key_pair is not None:
        try:
            prev_kid = (existing.get("signature") or {}).get("kid") if isinstance(existing.get("signature"), dict) else None
            next_doc = sign_autonomy_lease_doc(unsigned, key_pair[1], kid=prev_kid, now_s=ts_now)
        except Exception:
            # Always persist revoked=True fail-closed even if signing fails.
            next_doc = unsigned

    _atomic_write_json(lease_path, next_doc, mode=0o644)
    return {"ok": True, "existed": True, "revoked": True, "lease": next_doc}


def refresh_autonomy_lease_heartbeat(
    workspace_root: Path | str,
    *,
    now_s: float | None = None,
    private_key_path: Path | str | None = None,
) -> bool:
    """Re-sign the lease with ``lastHeartbeatAtUtc = now``. Returns False when it cannot."""
    root = Path(workspace_root).resolve()
    lease_path = root / AUTONOMY_LEASE_REL
    existing = _safe_read_json(lease_path)
    key_pair = resolve_cell_signing_key(root, private_key_path=private_key_path)
    if existing is None or key_pair is None or existing.get("revoked") is True:
        return False
    ts_now = time.time() if now_s is None else float(now_s)
    unsigned = {k: v for k, v in existing.items() if k != "signature"}
    unsigned["lastHeartbeatAtUtc"] = _utc_iso(ts_now)
    prev_kid = (existing.get("signature") or {}).get("kid") if isinstance(existing.get("signature"), dict) else None
    signed = sign_autonomy_lease_doc(unsigned, key_pair[1], kid=prev_kid, now_s=ts_now)
    _atomic_write_json(lease_path, signed, mode=0o644)
    return True


#: ``authFactor`` of a lease robot-gate issued on a signed RCAN AUTHORIZE (full auto). Only such a
#: lease lets moves inside its frozen skills run without a per-move signature, and only the phone's
#: signed heartbeat keeps it alive (the runner's own heartbeat action does not).
FULL_AUTO_AUTH_FACTOR = "rcan_authorize"


def verify_autonomy_lease(
    workspace_root: Path | str,
    *,
    now_s: float | None = None,
    public_key_path: Path | str | None = None,
    manifest_path: str = "ROBOT.md",
    envelope_path: str = "envelope.json",
    require_trust_tier3: bool = True,
    trust_level_override: str | int | TrustLevel | None = None,
    robot_id: str | None = None,
    check_watchdogs: bool = True,
    software_hold_override: bool | None = None,
) -> dict[str, Any]:
    """Offline fail-closed verification of `.robot-gate/autonomy_lease.json`.

    Checks:
      - schema == "graft.autonomy_lease/0.1"
      - tier == "L3_FROZEN"
      - revoked is False
      - signature.alg == "pqc-hybrid-v1" and valid ML-DSA-65 + Ed25519 over RFC 8785 JCS
        (strict no-downgrade; Ed25519-only signatures are rejected)
      - unexpired expiresAtUtc and <= 4h TTL ceiling
      - fresh dead-man heartbeat (now - lastHeartbeatAtUtc <= heartbeatTimeoutS, default 30s)
      - current ROBOT.md and envelope.json SHA-256 digests match lease
      - Trust Ladder at L3 (when require_trust_tier3=True)
      - Software HOLD clear and Watch Space watchdogs clear (when check_watchdogs=True)
    """
    root = Path(workspace_root).resolve()
    ts_now = time.time() if now_s is None else float(now_s)
    lease_path = root / AUTONOMY_LEASE_REL
    lease = _safe_read_json(lease_path)

    raw_hb = lease.get("heartbeatTimeoutS") if isinstance(lease, dict) else None
    hb_num = _finite_float(raw_hb)
    hb_timeout_s = (
        max(MIN_HEARTBEAT_TIMEOUT_S, min(MAX_HEARTBEAT_TIMEOUT_S, round(hb_num)))
        if hb_num is not None and hb_num > 0
        else DEFAULT_HEARTBEAT_TIMEOUT_S
    )

    def _fail(code: str, reason: str, extra: Mapping[str, Any] | None = None) -> dict[str, Any]:
        out: dict[str, Any] = {
            "valid": False,
            "ok": False,
            "exists": lease is not None,
            "code": code,
            "reason": reason,
            "lease_id": lease.get("leaseId") if isinstance(lease, dict) else None,
            "tier": lease.get("tier") if isinstance(lease, dict) else None,
            "auth_factor": lease.get("authFactor") if isinstance(lease, dict) else None,
            "expires_at_utc": lease.get("expiresAtUtc") if isinstance(lease, dict) else None,
            "last_heartbeat_at_utc": lease.get("lastHeartbeatAtUtc") if isinstance(lease, dict) else None,
            "heartbeat_timeout_s": hb_timeout_s,
            "remaining_s": 0,
            "heartbeat_age_s": None,
            "heartbeat_remaining_s": 0.0,
            "revoked": bool(lease.get("revoked")) if isinstance(lease, dict) else False,
            "profile": None,
            "kid": None,
            "pq_kid": None,
            "safety_credit": SAFETY_CREDIT,
            "safety_notice": AUTONOMY_RUNNER_SAFETY_NOTICE,
            "iso_13850_notice": AUTONOMY_RUNNER_SAFETY_NOTICE,
        }
        if extra:
            out.update(extra)
        return out

    if not lease_path.exists():
        return _fail("NO_ACTIVE_LEASE", "No signed L3 autonomy lease present for this workspace.")
    if lease is None:
        return _fail("INVALID_LEASE_JSON", "Autonomy lease file is unreadable or not a JSON object.")

    if lease.get("schema") != AUTONOMY_LEASE_SCHEMA:
        return _fail(
            "INVALID_LEASE_SCHEMA",
            f"Unexpected lease schema '{lease.get('schema', '')}' (expected '{AUTONOMY_LEASE_SCHEMA}').",
        )

    lease_id = lease.get("leaseId")
    if not isinstance(lease_id, str) or not lease_id.strip():
        return _fail("INVALID_LEASE_SCHEMA", "Autonomy lease missing non-empty leaseId.")

    if lease.get("tier") != "L3_FROZEN":
        return _fail(
            "L3_LEASE_INVALID_TIER",
            f"Autonomy lease tier '{lease.get('tier', '')}' is not 'L3_FROZEN'.",
        )

    if not isinstance(lease.get("revoked"), bool):
        return _fail("INVALID_LEASE_SCHEMA", "Autonomy lease 'revoked' field must be a boolean.")
    if lease.get("revoked") is True:
        return _fail(
            "L3_LEASE_REVOKED",
            f"L3 autonomy lease {lease_id} was revoked ({lease.get('revokeReason') or 'revoked'}).",
        )

    # Cryptographic verification: strict pqc-hybrid-v1 over RFC 8785 JCS (zero downgrade)
    sig_obj = lease.get("signature")
    if not isinstance(sig_obj, dict):
        return _fail("L3_LEASE_INVALID_SIGNATURE", "Autonomy lease missing pqc-hybrid-v1 signature object.")
    sig_alg = sig_obj.get("alg")
    sig_val = sig_obj.get("sig")
    if sig_alg != pqsig.PROFILE_HYBRID or not isinstance(sig_val, str) or not sig_val.startswith(pqsig.HYBRID_PREFIX):
        return _fail(
            "L3_LEASE_INVALID_SIGNATURE",
            "Autonomy lease signature must use pqc-hybrid-v1 (ML-DSA-65 + Ed25519; no downgrade).",
        )
    canon_label = sig_obj.get("canonicalization")
    if canon_label is not None and canon_label != "RFC8785-JCS":
        return _fail(
            "L3_LEASE_INVALID_SIGNATURE",
            f"Unsupported autonomy lease canonicalization '{canon_label}' (expected 'RFC8785-JCS').",
        )

    unsigned = {k: v for k, v in lease.items() if k != "signature"}
    try:
        canonical_bytes = canonical_json_bytes(unsigned)
    except Exception as exc:
        return _fail("L3_LEASE_INVALID_SIGNATURE", f"Autonomy lease failed RFC 8785 JCS canonicalization: {exc}")
    computed_digest = hashlib.sha256(canonical_bytes).hexdigest()
    declared_sha = sig_obj.get("sha256")
    if declared_sha is not None:
        norm_declared = str(declared_sha).strip().removeprefix("sha256:")
        if not hmac.compare_digest(norm_declared, computed_digest):
            return _fail("L3_LEASE_INVALID_SIGNATURE", "Autonomy lease canonical digest mismatch (tampered).")

    sig_kid = sig_obj.get("kid") if isinstance(sig_obj.get("kid"), str) else None
    sig_pq_kid = sig_obj.get("pq_kid") if isinstance(sig_obj.get("pq_kid"), str) else None
    pub_keys = resolve_cell_public_keys(root, public_key_path=public_key_path, kid=sig_kid)
    if not pub_keys:
        return _fail("L3_LEASE_INVALID_SIGNATURE", "No trusted workspace public key found for offline lease verification.")

    verified_pub: pqsig.PublicKeys | None = None
    last_sig_err = "no hybrid ML-DSA-65 + Ed25519 public key available"
    for _kpath, pub in pub_keys:
        if not pub.is_hybrid:
            last_sig_err = "workspace public key is Ed25519-only; pqc-hybrid-v1 ML-DSA-65 key required"
            continue
        vres = pqsig.verify(
            pub,
            canonical_bytes,
            sig_val.strip(),
            alg=pqsig.PROFILE_HYBRID,
            require_pq=True,
            pq_kid=sig_pq_kid,
        )
        if vres.ok:
            verified_pub = pub
            break
        last_sig_err = vres.reason

    if verified_pub is None:
        return _fail(
            "L3_LEASE_INVALID_SIGNATURE",
            f"Autonomy lease pqc-hybrid-v1 signature verification failed: {last_sig_err}",
        )

    # Expiry & 4-hour hard ceiling
    exp_s = _parse_utc_iso(lease.get("expiresAtUtc"))
    if exp_s is None:
        return _fail("L3_LEASE_EXPIRED", "Autonomy lease has missing or invalid expiresAtUtc timestamp.")
    if ts_now >= exp_s:
        return _fail("L3_LEASE_EXPIRED", f"L3 autonomy lease {lease_id} expired at {lease.get('expiresAtUtc')}.")

    raw_lease_min = lease.get("leaseMinutes")
    if raw_lease_min is not None:
        lm = _finite_float(raw_lease_min)
        if lm is None or lm <= 0 or lm > MAX_L3_LEASE_MIN:
            return _fail(
                "L3_LEASE_TTL_EXCEEDED",
                f"Autonomy lease leaseMinutes ({raw_lease_min}) exceeds {MAX_L3_LEASE_MIN} minute (4h) ceiling.",
            )

    issued_s = _parse_utc_iso(lease.get("issuedAtUtc")) if lease.get("issuedAtUtc") is not None else None
    if lease.get("issuedAtUtc") is not None and issued_s is None:
        return _fail("INVALID_LEASE_SCHEMA", "Autonomy lease has invalid issuedAtUtc timestamp.")
    if issued_s is not None and (exp_s - issued_s) > (MAX_L3_LEASE_SECONDS + 1.0):
        return _fail(
            "L3_LEASE_TTL_EXCEEDED",
            f"Autonomy lease duration exceeds hard 4-hour ({MAX_L3_LEASE_SECONDS}s) ceiling.",
        )
    if (exp_s - ts_now) > (MAX_L3_LEASE_SECONDS + 1.0):
        return _fail(
            "L3_LEASE_TTL_EXCEEDED",
            f"Autonomy lease remaining window exceeds hard 4-hour ({MAX_L3_LEASE_SECONDS}s) ceiling.",
        )

    # Dead-man heartbeat freshness (default 30s)
    hb_s = _parse_utc_iso(lease.get("lastHeartbeatAtUtc"))
    if hb_s is None:
        return _fail("L3_HEARTBEAT_EXPIRED", "L3 autonomy lease has no valid dead-man heartbeat timestamp.")
    hb_age_s = max(0.0, ts_now - hb_s)
    if hb_age_s > hb_timeout_s:
        return _fail(
            "L3_HEARTBEAT_EXPIRED",
            f"L3 dead-man heartbeat expired ({hb_age_s:.1f}s > {hb_timeout_s}s limit). Auto-demote to L0_OBSERVE required.",
            {"heartbeat_age_s": _round1(hb_age_s), "heartbeat_remaining_s": 0.0},
        )

    # Charter (ROBOT.md) and envelope.json SHA-256 digest binding
    cur_robot_sha = _hash_file_if_exists(root / manifest_path)
    lease_robot_sha = lease.get("robotMdSha256")
    if lease_robot_sha:
        norm_lease_robot = str(lease_robot_sha).strip().removeprefix("sha256:")
        if cur_robot_sha is None or not hmac.compare_digest(cur_robot_sha, norm_lease_robot):
            return _fail(
                "L3_CHARTER_CHANGED",
                "ROBOT.md changed after L3 lease was minted; re-verify and unlock with fresh 2FA.",
            )
    elif cur_robot_sha is not None:
        return _fail(
            "L3_CHARTER_CHANGED",
            "ROBOT.md exists on disk but L3 lease omits robotMdSha256 digest binding.",
        )

    env_primary = root / envelope_path
    cur_env_sha = _hash_file_if_exists(env_primary)
    lease_env_sha = lease.get("envelopeSha256")
    if lease_env_sha:
        norm_lease_env = str(lease_env_sha).strip().removeprefix("sha256:")
        if cur_env_sha is None or not hmac.compare_digest(cur_env_sha, norm_lease_env):
            return _fail(
                "L3_CHARTER_CHANGED",
                "envelope.json changed after L3 lease was minted; re-verify and unlock with fresh 2FA.",
            )
    elif cur_env_sha is not None:
        return _fail(
            "L3_CHARTER_CHANGED",
            "envelope.json exists on disk but L3 lease omits envelopeSha256 digest binding.",
        )

    # Trust ladder L3 check
    if require_trust_tier3:
        if trust_level_override is not None:
            trust_ok = _is_l3_trust_value(trust_level_override)
            trust_label = _normalize_trust_name(trust_level_override)
        else:
            disk_trust = _read_disk_trust_level(root, robot_id=robot_id)
            trust_label = disk_trust or "L0_OBSERVE"
            trust_ok = _is_l3_trust_value(trust_label)
        if not trust_ok:
            return _fail(
                "L3_TIER_NOT_ACTIVE",
                f"Cell trust tier is '{trust_label}', not L3_FROZEN / L3_AUTONOMOUS_FROZEN.",
            )

    # Software HOLD check
    if software_hold_override is True:
        return _fail("SOFTWARE_ESTOP_LATCHED", "Software HOLD is latched; L3 lease suspended.")
    for rt_name in ("workbench_state.json", "state.json"):
        rt = _safe_read_json(root / ".robot-gate" / rt_name)
        if not rt:
            continue
        estop_obj = rt.get("estop") if isinstance(rt.get("estop"), dict) else {}
        if estop_obj.get("softwareHold") is True or rt.get("softwareHold") is True:
            return _fail("SOFTWARE_ESTOP_LATCHED", "Software HOLD is latched on disk; L3 lease suspended.")

    # Watch Space disk watchdogs
    if check_watchdogs:
        ws = _safe_read_json(root / WATCH_SPACE_REL)
        if ws:
            if ws.get("handIntrusion") is True or ws.get("status") in HOLD_WATCH_STATUSES:
                return _fail(
                    "L3_WATCHDOG_HOLD",
                    f"Watch Space watchdog active ({ws.get('status') or 'HOLD_HAND_INTRUSION'}); L3 lease blocked.",
                )
            ws_auto = ws.get("autonomy") if isinstance(ws.get("autonomy"), dict) else {}
            if ws_auto.get("stage") == "HOLD_WATCHDOG":
                return _fail(
                    "L3_WATCHDOG_HOLD",
                    f"Watch Space autonomy HOLD_WATCHDOG active ({ws_auto.get('watchdogReason') or 'fault'}); L3 lease blocked.",
                )

    remaining_s = max(0, round(exp_s - ts_now))
    hb_age_r = _round1(hb_age_s)
    hb_rem_r = max(0.0, _round1(hb_timeout_s - hb_age_s))
    return {
        "valid": True,
        "ok": True,
        "exists": True,
        "code": "L3_LEASE_VALID",
        "reason": (
            f"Signed L3 autonomy lease {lease_id} active "
            f"({math.ceil(remaining_s / 60)}m left, HB {hb_rem_r}s remaining; 0 PL/SIL)."
        ),
        "lease_id": lease_id,
        "tier": "L3_FROZEN",
        "auth_factor": lease.get("authFactor"),
        "expires_at_utc": lease.get("expiresAtUtc"),
        "last_heartbeat_at_utc": lease.get("lastHeartbeatAtUtc"),
        "heartbeat_timeout_s": hb_timeout_s,
        "remaining_s": remaining_s,
        "heartbeat_age_s": hb_age_r,
        "heartbeat_remaining_s": hb_rem_r,
        "revoked": False,
        "profile": pqsig.PROFILE_HYBRID,
        "kid": sig_kid,
        "pq_kid": sig_pq_kid or verified_pub.pq_kid,
        "safety_credit": SAFETY_CREDIT,
        "safety_notice": AUTONOMY_RUNNER_SAFETY_NOTICE,
        "iso_13850_notice": AUTONOMY_RUNNER_SAFETY_NOTICE,
    }


# ---------------------------------------------------------------------------
# Tactile Grasp, Compliant Arm Load Guard & iPhone LiDAR Stand Drift Watchdogs
# ---------------------------------------------------------------------------


def verify_tactile_grasp(
    servo_telemetry: Mapping[str, Any] | None,
    *,
    empty_stop_pct: float = DEFAULT_GRIPPER_EMPTY_STOP_PCT,
    min_stop_margin_pct: float = DEFAULT_GRIPPER_MIN_STOP_MARGIN_PCT,
    min_gripper_load_pct: float = DEFAULT_GRIPPER_MIN_LOAD_PCT,
) -> dict[str, Any]:
    """Software tactile grasp verification from STS3215 telemetry (0 PL/SIL)."""
    if not isinstance(servo_telemetry, Mapping):
        return {
            "grasped": False,
            "telemetry_available": False,
            "gripper_pct": None,
            "gripper_load_pct": None,
            "empty_stop_pct": empty_stop_pct,
            "stop_delta_pct": None,
            "reason": "No live STS3215 telemetry available",
            "safety_notice": AUTONOMY_RUNNER_SAFETY_NOTICE,
        }

    servos = servo_telemetry.get("servos")
    grip_row: Mapping[str, Any] | None = None
    if isinstance(servos, list):
        for s in servos:
            if isinstance(s, Mapping) and "gripper" in str(s.get("name") or "").lower():
                grip_row = s
                break

    gripper_pct = _finite_float(servo_telemetry.get("gripperPct"))
    if gripper_pct is None:
        gripper_pct = _finite_float(servo_telemetry.get("gripper_position_pct"))
    if gripper_pct is None and grip_row is not None:
        gripper_pct = _finite_float(grip_row.get("position_pct"))
        if gripper_pct is None:
            gripper_pct = _finite_float(grip_row.get("deg"))

    gripper_load_pct: float | None = None
    if grip_row is not None:
        raw_lp = _finite_float(grip_row.get("loadPct"))
        if raw_lp is None:
            raw_lp = _finite_float(grip_row.get("load_pct"))
        if raw_lp is None:
            lr = _finite_float(grip_row.get("load_ratio"))
            if lr is not None:
                raw_lp = lr * 100.0
        if raw_lp is not None:
            gripper_load_pct = abs(raw_lp)
    if gripper_load_pct is None:
        raw_top = _finite_float(servo_telemetry.get("gripperLoadPct"))
        if raw_top is None:
            raw_top = _finite_float(servo_telemetry.get("gripper_load_pct"))
        if raw_top is not None:
            gripper_load_pct = abs(raw_top)

    stop_delta_pct = _round1(gripper_pct - empty_stop_pct) if gripper_pct is not None else None
    hw_flag = bool(
        servo_telemetry.get("gripperObjectDetected")
        or servo_telemetry.get("gripper_object_detected")
    )
    stop_ok = stop_delta_pct is not None and stop_delta_pct >= min_stop_margin_pct
    load_ok = gripper_load_pct is not None and gripper_load_pct >= min_gripper_load_pct
    grasped = bool((stop_ok and load_ok) or (hw_flag and (gripper_load_pct is None or load_ok)))

    if grasped:
        reason = (
            f"Tactile grasp confirmed: gripper {gripper_pct}% (+{stop_delta_pct}% above "
            f"{empty_stop_pct}% empty stop) at {gripper_load_pct}% load (0 PL/SIL)."
        )
    else:
        reason = (
            f"No solid tactile grasp: gripper {gripper_pct}% (delta {stop_delta_pct}%, "
            f"need >= +{min_stop_margin_pct}%) at {gripper_load_pct}% load "
            f"(need >= {min_gripper_load_pct}%)."
        )

    return {
        "grasped": grasped,
        "telemetry_available": True,
        "gripper_pct": gripper_pct,
        "gripper_load_pct": _round1(gripper_load_pct) if gripper_load_pct is not None else None,
        "empty_stop_pct": empty_stop_pct,
        "stop_delta_pct": stop_delta_pct,
        "reason": reason,
        "safety_notice": AUTONOMY_RUNNER_SAFETY_NOTICE,
    }


def check_compliant_load_guard(
    servo_telemetry: Mapping[str, Any] | None,
    *,
    max_arm_load_pct: float = DEFAULT_ARM_LOAD_GUARD_PCT,
    max_following_error_deg: float = DEFAULT_ARM_FOLLOWING_ERROR_DEG,
) -> dict[str, Any]:
    """Arm-only compliant contact-resistance watchdog (0 PL/SIL software sensing).

    Excludes gripper joint so intentional brick clamping never false-trips arm collision guard.
    Trips on any non-gripper arm joint with |load_pct| >= 35% or |following_error_deg| >= 8 deg,
    or non-finite telemetry readings (fail-closed).
    """
    if not isinstance(servo_telemetry, Mapping) or not isinstance(servo_telemetry.get("servos"), list):
        return {
            "tripped": False,
            "max_arm_load_pct": 0.0,
            "peak_joint": None,
            "threshold_load_pct": max_arm_load_pct,
            "threshold_following_error_deg": max_following_error_deg,
            "tripped_joints": [],
            "reason": "Arm load telemetry unavailable",
            "safety_notice": AUTONOMY_RUNNER_SAFETY_NOTICE,
        }

    peak_load = 0.0
    peak_joint: str | None = None
    tripped_joints: list[dict[str, Any]] = []

    for s in servo_telemetry["servos"]:
        if not isinstance(s, Mapping):
            continue
        name = str(s.get("name") or "").strip()
        if not name or "gripper" in name.lower():
            continue

        raw_lp = s.get("loadPct") if "loadPct" in s else s.get("load_pct")
        lp: float | None
        if raw_lp is not None:
            lp = _finite_float(raw_lp)
            if lp is None:
                tripped_joints.append({"name": name, "load_pct": None, "following_error_deg": None, "non_finite": True})
                continue
        else:
            lr = _finite_float(s.get("load_ratio"))
            lp = (lr * 100.0) if lr is not None else 0.0

        raw_fe = s.get("followingErrorDeg") if "followingErrorDeg" in s else s.get("following_error_deg")
        fe: float | None
        if raw_fe is not None:
            fe = _finite_float(raw_fe)
            if fe is None:
                tripped_joints.append({"name": name, "load_pct": _round1(abs(lp)), "following_error_deg": None, "non_finite": True})
                continue
        else:
            fe = 0.0

        abs_lp = abs(lp)
        abs_fe = abs(fe)
        if abs_lp > peak_load:
            peak_load = abs_lp
            peak_joint = name
        if abs_lp >= max_arm_load_pct or abs_fe >= max_following_error_deg:
            tripped_joints.append(
                {
                    "name": name,
                    "load_pct": _round1(abs_lp),
                    "following_error_deg": _round1(abs_fe),
                }
            )

    tripped = len(tripped_joints) > 0
    if tripped:
        summary = ", ".join(
            f"{j['name']} ({j['load_pct']}% load, {j['following_error_deg']}deg err)"
            for j in tripped_joints
        )
        reason = f"Unexpected arm surface/contact resistance on {summary} (0 PL/SIL)."
    else:
        reason = f"Arm joints clear (peak {_round1(peak_load)}% on {peak_joint or 'none'} < {max_arm_load_pct}%)."

    return {
        "tripped": tripped,
        "max_arm_load_pct": _round1(peak_load),
        "peak_joint": peak_joint,
        "threshold_load_pct": max_arm_load_pct,
        "threshold_following_error_deg": max_following_error_deg,
        "tripped_joints": tripped_joints,
        "reason": reason,
        "safety_notice": AUTONOMY_RUNNER_SAFETY_NOTICE,
    }


def check_stand_drift(
    iphone_participant: Mapping[str, Any] | None,
    *,
    max_drift_mm: float = DEFAULT_STAND_DRIFT_LIMIT_MM,
) -> dict[str, Any]:
    """Check iPhone LiDAR stand stability (trips when stand drift > 15 mm or standStable=False)."""
    if not isinstance(iphone_participant, Mapping):
        return {"tripped": False, "stand_moved_mm": None, "limit_mm": max_drift_mm, "reason": "No LiDAR participant telemetry."}

    connected = iphone_participant.get("connected")
    if connected is False:
        return {"tripped": False, "stand_moved_mm": None, "limit_mm": max_drift_mm, "reason": "iPhone LiDAR not connected."}

    raw_stable = iphone_participant.get("standStable") if "standStable" in iphone_participant else iphone_participant.get("stand_stable")
    raw_moved = iphone_participant.get("standMovedMm") if "standMovedMm" in iphone_participant else iphone_participant.get("stand_moved_mm")

    moved_mm: float | None = None
    if raw_moved is not None:
        moved_mm = _finite_float(raw_moved)
        if moved_mm is None:
            return {
                "tripped": True,
                "stand_moved_mm": None,
                "limit_mm": max_drift_mm,
                "reason": "iPhone LiDAR stand drift telemetry is non-finite (fail-closed).",
            }

    if raw_stable is False or (moved_mm is not None and moved_mm > max_drift_mm):
        shown = f"{_round1(moved_mm)} mm" if moved_mm is not None else "unstable"
        return {
            "tripped": True,
            "stand_moved_mm": _round1(moved_mm) if moved_mm is not None else None,
            "limit_mm": max_drift_mm,
            "reason": f"iPhone LiDAR stand moved {shown} (> {max_drift_mm} mm limit); re-anchor stand before resuming.",
        }

    return {
        "tripped": False,
        "stand_moved_mm": _round1(moved_mm) if moved_mm is not None else None,
        "limit_mm": max_drift_mm,
        "reason": "iPhone LiDAR stand stable within 15 mm limit.",
    }


# ---------------------------------------------------------------------------
# Phase 2 Local Watch Space Autonomy Runner
# ---------------------------------------------------------------------------


class LocalAutonomyRunner:
    """Deterministic Phase 2 local Watch Space autonomy runner inside robot-gate (:8785)."""

    def __init__(
        self,
        runtime: Any | None = None,
        *,
        workspace_root: Path | str | None = None,
        config: Any | None = None,
        trust_ladder: TrustLadder | None = None,
        robot_id: str | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.runtime = runtime
        if runtime is not None:
            self.root = Path(runtime.root).resolve()
            self.config = config or runtime.config
            self.trust_ladder: TrustLadder | None = trust_ladder or runtime.trust_ladder
        else:
            if workspace_root is None:
                raise ValueError("Either runtime or workspace_root must be provided")
            self.root = Path(workspace_root).resolve()
            self.config = config
            self.trust_ladder = trust_ladder
        self._explicit_robot_id = robot_id
        self._clock: Callable[[], float] = clock or time.time
        self._lock: threading.RLock = runtime._lock if runtime is not None else threading.RLock()

        self.running: bool = False
        self.dry_run: bool = True
        self.stage: str = "IDLE"
        self.retries: int = 0
        self.max_retries: int = MAX_GRASP_RETRIES
        self.target_label: str = "red_block"
        self.container_label: str = "open_box"
        self.container_state: str | None = None
        self.continuous_loop: bool = False
        self.operator_alert: str | None = None
        self.last_reason: str = "Idle in L0 Shadow default; zero direct motor actuation."
        self.watchdog_reason: str | None = None
        self.watchdog_code: str | None = None
        self.recommended_action: str | None = None
        self.last_transition_at_utc: str | None = None
        self.last_heartbeat_check_at_utc: str | None = None
        self.ratcheted_entry_id: str | None = None
        self.last_tactile_grasp: dict[str, Any] | None = None
        self.last_arm_load_guard: dict[str, Any] | None = None
        self.last_dispatch: dict[str, Any] | None = None
        self.history: list[dict[str, Any]] = []

    def _now(self, now_s: float | None = None) -> float:
        return float(self._clock() if now_s is None else now_s)

    def _manifest_rel(self) -> str:
        return str(getattr(self.config, "manifest_path", "ROBOT.md") or "ROBOT.md")

    def _envelope_rel(self) -> str:
        return str(getattr(self.config, "envelope_path", "envelope.json") or "envelope.json")

    def _audit_path(self) -> Path:
        rel = str(getattr(self.config, "audit_path", ".robot-gate/audit_log.jsonl") or ".robot-gate/audit_log.jsonl")
        return self.root / rel

    def _public_key_path(self) -> Path | None:
        raw = getattr(self.config, "public_key_path", None)
        if not raw:
            return None
        p = Path(str(raw))
        return p if p.is_absolute() else (self.root / p)

    def _private_key_path(self) -> Path | None:
        raw = getattr(self.config, "private_key_path", None)
        if not raw:
            return None
        p = Path(str(raw))
        return p if p.is_absolute() else (self.root / p)

    def _robot_id(self) -> str:
        if self._explicit_robot_id:
            return self._explicit_robot_id
        if self.runtime is not None:
            return str(self.runtime._active_robot_id())
        emb = getattr(self.config, "embodiment", None)
        if emb:
            return str(emb)
        return "robot_cell"

    def _current_trust_level_name(self) -> str:
        rid = self._robot_id()
        # The gate's Trust Ladder is the one authoritative store (it adopts demotions written to
        # disk and ignores raised tiers). A Workbench-written tier counts only in standalone mode.
        if self.trust_ladder is not None:
            return self.trust_ladder.get(rid).level.name
        disk_level = _read_disk_trust_level(self.root, robot_id=rid)
        return disk_level or TrustLevel.L0_OBSERVE.name

    def _is_software_hold_active(self) -> tuple[bool, str | None]:
        if self.runtime is not None and bool(getattr(self.runtime, "estop_latched", False)):
            return True, f"Software HOLD latched ({getattr(self.runtime, 'estop_reason', None) or 'estop'})"
        for rt_name in ("workbench_state.json", "state.json"):
            rt = _safe_read_json(self.root / ".robot-gate" / rt_name)
            if not rt:
                continue
            estop_obj = rt.get("estop") if isinstance(rt.get("estop"), dict) else {}
            if estop_obj.get("softwareHold") is True or rt.get("softwareHold") is True:
                return True, f"Software HOLD latched on disk ({rt_name})"
        ws = _safe_read_json(self.root / WATCH_SPACE_REL)
        if ws and ws.get("status") == "HOLD_SW_HOLD":
            return True, "Watch Space HOLD_SW_HOLD active on disk"
        return False, None

    def _demote_trust_to_l0(self, reason: str, *, now_s: float) -> dict[str, Any]:
        """Fail-closed demotion of the Trust Ladder all the way to L0_OBSERVE."""
        rid = self._robot_id()
        prev_name = self._current_trust_level_name()
        trust_path = self.root / TRUST_LADDER_REL

        if self.trust_ladder is not None:
            dem = self.trust_ladder.demote_on_fault(
                rid,
                reason=reason,
                target_level=TrustLevel.L0_OBSERVE,
            )
            # Also set top-level `level: "L0_OBSERVE"` on disk so JS verifiers see L0 immediately.
            saved = _safe_read_json(trust_path)
            if isinstance(saved, dict):
                saved["level"] = "L0_OBSERVE"
                saved["updatedAt"] = _utc_iso(now_s)
                _atomic_write_json(trust_path, saved, mode=0o644)
            return {
                "robot_id": rid,
                "from": prev_name,
                "to": TrustLevel.L0_OBSERVE.name,
                "reason": reason,
                "sha256": dem.get("sha256"),
            }

        # Standalone mode without a TrustLadder instance: update disk fail-closed.
        disk = _safe_read_json(trust_path) or {}
        disk["level"] = "L0_OBSERVE"
        disk["updatedAt"] = _utc_iso(now_s)
        if isinstance(disk.get("robots"), dict):
            rec = disk["robots"].get(rid)
            if isinstance(rec, dict):
                rec["level"] = int(TrustLevel.L0_OBSERVE)
                rec["clean_runs_at_level"] = 0
                rec["demotions"] = int(rec.get("demotions", 0)) + 1
                rec["last_event"] = f"demoted:{prev_name}->L0_OBSERVE ({reason})"
        _atomic_write_json(trust_path, disk, mode=0o644)
        return {
            "robot_id": rid,
            "from": prev_name,
            "to": TrustLevel.L0_OBSERVE.name,
            "reason": reason,
            "sha256": None,
        }

    def _sync_watch_space_disk(self, *, now_iso: str) -> None:
        ws_path = self.root / WATCH_SPACE_REL
        ws = _safe_read_json(ws_path)
        if ws is None:
            return
        prev_auto = ws.get("autonomy") if isinstance(ws.get("autonomy"), dict) else {}
        ws["autonomy"] = {
            **prev_auto,
            "stage": self.stage,
            "retries": self.retries,
            "maxRetries": self.max_retries,
            "targetLabel": self.target_label,
            "containerLabel": self.container_label,
            "lastTransitionAt": self.last_transition_at_utc or now_iso,
            "lastReason": self.last_reason,
            "watchdogReason": self.watchdog_reason,
            "recommendedAction": self.recommended_action,
            "tactileGrasp": self.last_tactile_grasp,
            "armLoadGuard": self.last_arm_load_guard,
            "ratchetedEntryId": self.ratcheted_entry_id,
            "history": list(self.history[:16]),
        }
        ws["safetyNotice"] = AUTONOMY_RUNNER_SAFETY_NOTICE
        _atomic_write_json(ws_path, ws, mode=0o644)

    def _record_transition(self, prev_stage: str, next_stage: str, event: str, reason: str, now_iso: str) -> None:
        self.stage = next_stage
        self.last_transition_at_utc = now_iso
        self.last_reason = reason
        self.history.insert(
            0,
            {
                "ts_utc": now_iso,
                "from": prev_stage,
                "to": next_stage,
                "event": event,
                "reason": reason,
            },
        )
        self.history = self.history[:32]

    def _verify_lease(self, *, now_s: float, check_watchdogs: bool = True) -> dict[str, Any]:
        sw_hold, _ = self._is_software_hold_active()
        return verify_autonomy_lease(
            self.root,
            now_s=now_s,
            public_key_path=self._public_key_path(),
            manifest_path=self._manifest_rel(),
            envelope_path=self._envelope_rel(),
            require_trust_tier3=True,
            trust_level_override=self._current_trust_level_name(),
            robot_id=self._robot_id(),
            check_watchdogs=check_watchdogs,
            software_hold_override=sw_hold,
        )

    def _evaluate_watchdogs(
        self,
        *,
        servo_telemetry: Mapping[str, Any] | None = None,
        iphone_participant: Mapping[str, Any] | None = None,
        hand_intrusion: bool | None = None,
    ) -> tuple[str | None, str | None, dict[str, Any], dict[str, Any]]:
        """Evaluate SW HOLD, hand intrusion, stand drift (>15mm), and arm load guard (>=35% / >=8deg)."""
        ws = _safe_read_json(self.root / WATCH_SPACE_REL) or {}
        st = servo_telemetry
        if st is None and self.runtime is not None:
            st = getattr(self.runtime, "latest_servo_telemetry", None)
        ip = iphone_participant if iphone_participant is not None else ws.get("iphoneParticipant")

        load_guard = check_compliant_load_guard(st)
        tactile = verify_tactile_grasp(st)
        drift = check_stand_drift(ip if isinstance(ip, Mapping) else None)

        self.last_arm_load_guard = load_guard
        self.last_tactile_grasp = tactile

        sw_hold, sw_reason = self._is_software_hold_active()
        if sw_hold:
            return "SOFTWARE_ESTOP_LATCHED", sw_reason or "Software HOLD latched", tactile, load_guard

        intrusion_active = bool(hand_intrusion is True or ws.get("handIntrusion") is True or ws.get("status") == "HOLD_HAND_INTRUSION")
        if intrusion_active:
            detail = ws.get("handIntrusionDetail") or "Human hand intrusion detected in monitored workspace"
            return "HOLD_HAND_INTRUSION", str(detail), tactile, load_guard

        if drift["tripped"]:
            return "HOLD_STAND_DRIFT", str(drift["reason"]), tactile, load_guard

        if load_guard["tripped"]:
            return "HOLD_SERVO_RESISTANCE", str(load_guard["reason"]), tactile, load_guard

        return None, None, tactile, load_guard

    def _fail_closed_hold(
        self,
        *,
        action: str,
        code: str,
        reason: str,
        now_s: float,
        lease_before: dict[str, Any] | None = None,
        dispatch: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Fail closed to HOLD_WATCHDOG, revoke lease, demote Trust Ladder to L0_OBSERVE, and audit."""
        now_iso = _utc_iso(now_s)
        prev_stage = self.stage
        self.running = False
        self.watchdog_code = code
        self.watchdog_reason = reason
        self.recommended_action = "software_hold"
        if dispatch is not None:
            self.last_dispatch = dispatch

        full_reason = (
            f"Fail-closed HOLD_WATCHDOG ({code}): {reason}. "
            "Autonomy lease revoked and trust ladder demoted to L0_OBSERVE. "
            "Verify hardwired ISO 13850 E-stop and clear fault before re-unlocking."
        )
        self._record_transition(prev_stage, "HOLD_WATCHDOG", f"{action}:fault:{code}", full_reason, now_iso)

        rev = revoke_autonomy_lease(
            self.root,
            reason=f"autonomy_runner:{code}:{reason[:120]}",
            now_s=now_s,
            private_key_path=self._private_key_path(),
        )
        dem = self._demote_trust_to_l0(reason=f"autonomy_runner:{code}:{reason[:120]}", now_s=now_s)
        self._sync_watch_space_disk(now_iso=now_iso)

        lease_after = self._verify_lease(now_s=now_s, check_watchdogs=False)
        audit_rec = append_audit_record(
            self._audit_path(),
            event=f"autonomy.runner.{action}",
            decision="DENY",
            details={
                "code": code,
                "reason": reason[:240],
                "from_stage": prev_stage,
                "to_stage": "HOLD_WATCHDOG",
                "lease_revoked": bool(rev.get("revoked")),
                "demoted_to": dem["to"],
                "demoted_from": dem["from"],
                "dry_run": self.dry_run,
                "executed_on_hardware": False,
                "lease_id": (lease_before or lease_after).get("lease_id"),
            },
        )
        body = self._build_response(
            ok=False,
            decision="DENY",
            action=action,
            code=code,
            reason=full_reason,
            lease=lease_after,
            executed_on_hardware=False,
            audit_hash=audit_rec["hash"],
            extra={
                "lease_revoked": bool(rev.get("revoked")),
                "auto_demoted": True,
                "auto_demote": dem,
                "dispatch": dispatch,
            },
        )
        return 200, body

    def _live_dispatch_eligible(self, lease: Mapping[str, Any]) -> tuple[bool, str | None]:
        if not bool(lease.get("valid")):
            return False, str(lease.get("code") or "NO_ACTIVE_LEASE")
        if self.runtime is None:
            return False, "NO_RUNTIME_ATTACHED"
        if bool(getattr(self.runtime, "estop_latched", False)):
            return False, "SOFTWARE_ESTOP_LATCHED"
        if getattr(self.runtime, "mode", "sim") != "armed":
            return False, "RUNTIME_NOT_ARMED"
        if not _is_l3_trust_value(self._current_trust_level_name()):
            return False, "L3_TIER_NOT_ACTIVE"
        return True, None

    def _build_response(
        self,
        *,
        ok: bool,
        decision: str,
        action: str,
        code: str,
        reason: str,
        lease: dict[str, Any],
        executed_on_hardware: bool = False,
        audit_hash: str | None = None,
        extra: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        live_ok, live_block = self._live_dispatch_eligible(lease)
        out: dict[str, Any] = {
            "ok": ok,
            "decision": decision,
            "action": action,
            "code": code,
            "reason": reason,
            "running": self.running,
            "stage": self.stage,
            "stages": list(AUTONOMY_STAGES),
            "dry_run": self.dry_run,
            "executed_on_hardware": executed_on_hardware,
            "live_dispatch_eligible": (not self.dry_run) and live_ok,
            "live_dispatch_block_reason": None if live_ok else live_block,
            "runtime_mode": getattr(self.runtime, "mode", "sim") if self.runtime is not None else "sim",
            "estop_latched": bool(getattr(self.runtime, "estop_latched", False)) if self.runtime is not None else False,
            "trust_level": self._current_trust_level_name(),
            "retries": self.retries,
            "max_retries": self.max_retries,
            "target_label": self.target_label,
            "container_label": self.container_label,
            "container_state": self.container_state,
            "continuous_loop": self.continuous_loop,
            "operator_alert": self.operator_alert,
            "recommended_action": self.recommended_action,
            "watchdog_code": self.watchdog_code,
            "watchdog_reason": self.watchdog_reason,
            "last_transition_at_utc": self.last_transition_at_utc,
            "last_heartbeat_check_at_utc": self.last_heartbeat_check_at_utc,
            "ratcheted_entry_id": self.ratcheted_entry_id,
            "tactile_grasp": self.last_tactile_grasp,
            "arm_load_guard": self.last_arm_load_guard,
            "lease": lease,
            "heartbeat_remaining_s": lease.get("heartbeat_remaining_s", 0.0),
            "heartbeat_timeout_s": lease.get("heartbeat_timeout_s", DEFAULT_HEARTBEAT_TIMEOUT_S),
            "history": list(self.history[:16]),
            "audit_hash": audit_hash,
            "is_hardware_estop": False,
            "safety_credit": SAFETY_CREDIT,
            "safety_notice": AUTONOMY_RUNNER_SAFETY_NOTICE,
            "iso_13850_notice": AUTONOMY_RUNNER_SAFETY_NOTICE,
        }
        if extra:
            out.update(extra)
        return out

    def _check_robot_md_point_bounds(
        self,
        point_xyz_m: Sequence[Any],
        *,
        label: str,
        force_n: float = 6.0,
    ) -> tuple[bool, str]:
        """Validate a 3D target point against ROBOT.md / Envelope 0.2 bounds (never widens)."""
        if not isinstance(point_xyz_m, (list, tuple)) or len(point_xyz_m) != 3:
            return False, f"INVALID_TARGET_{label}: expected 3-element [x, y, z] in meters"
        coords = [_finite_float(v) for v in point_xyz_m]
        if any(c is None for c in coords):
            return False, f"NON_FINITE_TARGET_{label}: coordinates must be finite numbers"
        pt = (float(coords[0]), float(coords[1]), float(coords[2]))  # type: ignore[arg-type]

        manifest_file = self.root / self._manifest_rel()
        if not manifest_file.is_file():
            return False, f"ROBOT_MD_MISSING: cannot verify {label} without {manifest_file.name}"
        try:
            manifest = load_manifest(manifest_file)
            emb = manifest.get_embodiment(getattr(self.config, "embodiment", None))
        except Exception as exc:
            return False, f"ROBOT_MD_PARSE_FAILED: {exc}"

        allowed, h_margin, reason = emb.evaluate_point(
            pt,
            force_n=float(force_n),
            velocity_mps=min(0.12, emb.max_tcp_velocity_mps),
        )
        if not allowed:
            return False, f"ENVELOPE_0_2_DENY ({label}, h={round(float(h_margin), 4)}m): {reason}"

        swept_ok, swept_margin, violator, _checked, kernel = check_swept_path_fast(
            [pt],
            emb.workspace.bmin,
            emb.workspace.bmax,
            [(ex.name, ex.bmin, ex.bmax) for ex in emb.exclusions],
            samples_per_segment=8,
        )
        if not swept_ok:
            return (
                False,
                f"ENVELOPE_0_2_SWEPT_DENY ({label}, h={round(float(swept_margin), 4)}m, kernel={kernel}): {violator}",
            )
        return True, "ok"

    def _dispatch_live_stage_motion(
        self,
        *,
        stage: str,
        pose: str | None = None,
        grasp_joints_deg: Mapping[str, Any] | None = None,
        place_joints_deg: Mapping[str, Any] | None = None,
        grasp_xyz_m: Sequence[Any] | None = None,
        place_xyz_m: Sequence[Any] | None = None,
        gripper_pct: float | None = None,
        speed_pct: float | None = None,
        force_n: float = 6.0,
        confirm_hardware_estop: bool = False,
        skill_hash: str | None = None,
        port: str | None = None,
    ) -> tuple[bool, bool, dict[str, Any] | None, str]:
        """Dispatch live hardware motion strictly through runtime.move_bob / command_gripper.

        Returns (allowed, executed_on_hardware, dispatch_body, reason).
        Never widens ROBOT.md bounds and never overrides DENY.
        """
        if self.runtime is None:
            return False, False, None, "NO_RUNTIME_ATTACHED: live dispatch requires RobotGateRuntime"

        if stage in ("CLAMP_VERIFY", "RELEASE_VERIFY") and pose is None and grasp_joints_deg is None and place_joints_deg is None and grasp_xyz_m is None and place_xyz_m is None:
            target_grip = gripper_pct if gripper_pct is not None else (5.0 if stage == "CLAMP_VERIFY" else 90.0)
            http_code, body = self.runtime.command_gripper(
                action="set",
                position_pct=target_grip,
                live_hardware=True,
                confirm_hardware_estop=bool(confirm_hardware_estop),
                force_n=force_n,
                port=port,
                skill_hash=skill_hash,
            )
            allowed = http_code == 200 and body.get("decision") == "ALLOW" and bool(body.get("allowed"))
            return allowed, bool(body.get("executed_on_hardware")), body, str(body.get("reason") or "")

        target_joints: dict[str, Any] | None = None
        target_xyz: list[Any] | None = None
        target_pose = pose
        if stage in ("TRANSIT_PLACE", "RELEASE_VERIFY"):
            if place_joints_deg is not None:
                target_joints = dict(place_joints_deg)
            elif place_xyz_m is not None:
                target_xyz = list(place_xyz_m)
        else:
            if grasp_joints_deg is not None:
                target_joints = dict(grasp_joints_deg)
            elif grasp_xyz_m is not None:
                target_xyz = list(grasp_xyz_m)

        if target_joints is None and target_xyz is None and target_pose is None:
            target_pose = "ready"

        http_code, body = self.runtime.move_bob(
            pose=target_pose,
            joints_deg=target_joints,
            xyz_m=target_xyz,
            gripper_pct=gripper_pct,
            speed_pct=speed_pct,
            force_n=force_n,
            live_hardware=True,
            confirm_hardware_estop=bool(confirm_hardware_estop),
            skill_hash=skill_hash,
            port=port,
        )
        allowed = http_code == 200 and body.get("decision") == "ALLOW" and bool(body.get("allowed"))
        return allowed, bool(body.get("executed_on_hardware")), body, str(body.get("reason") or "")

    # -----------------------------------------------------------------------
    # Public Runner Operations
    # -----------------------------------------------------------------------

    def status(self, *, now_s: float | None = None, log_audit: bool = False) -> dict[str, Any]:
        """Return runner status, active stage, offline lease verification, and 30s heartbeat remaining."""
        with self._lock:
            ts_now = self._now(now_s)
            lease = self._verify_lease(now_s=ts_now, check_watchdogs=True)
            audit_hash: str | None = None
            if log_audit:
                rec = append_audit_record(
                    self._audit_path(),
                    event="autonomy.runner.status",
                    decision="ALLOW",
                    details={
                        "running": self.running,
                        "stage": self.stage,
                        "dry_run": self.dry_run,
                        "lease_valid": lease["valid"],
                        "lease_code": lease["code"],
                        "heartbeat_remaining_s": lease["heartbeat_remaining_s"],
                        "trust_level": self._current_trust_level_name(),
                    },
                )
                audit_hash = rec["hash"]
            return self._build_response(
                ok=True,
                decision="ALLOW",
                action="status",
                code=lease["code"] if lease["valid"] else self.watchdog_code or lease["code"],
                reason=self.last_reason,
                lease=lease,
                executed_on_hardware=False,
                audit_hash=audit_hash,
            )

    def start(
        self,
        *,
        dry_run: bool = True,
        target_label: str | None = None,
        container_label: str | None = None,
        servo_telemetry: Mapping[str, Any] | None = None,
        iphone_participant: Mapping[str, Any] | None = None,
        hand_intrusion: bool | None = None,
        now_s: float | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Start the local Watch Space autonomy runner (defaults to dry_run=True, 0 torque)."""
        with self._lock:
            ts_now = self._now(now_s)
            now_iso = _utc_iso(ts_now)
            effective_dry_run = True if dry_run is not False else False

            wd_code, wd_reason, _tactile, _load_guard = self._evaluate_watchdogs(
                servo_telemetry=servo_telemetry,
                iphone_participant=iphone_participant,
                hand_intrusion=hand_intrusion,
            )
            if wd_code is not None:
                return self._fail_closed_hold(
                    action="start",
                    code=wd_code,
                    reason=wd_reason or wd_code,
                    now_s=ts_now,
                )

            lease = self._verify_lease(now_s=ts_now, check_watchdogs=True)
            if not lease["valid"]:
                return self._fail_closed_hold(
                    action="start",
                    code=str(lease["code"]),
                    reason=str(lease["reason"]),
                    now_s=ts_now,
                    lease_before=lease,
                )

            if not effective_dry_run:
                live_ok, live_block = self._live_dispatch_eligible(lease)
                if not live_ok:
                    reason = (
                        f"Live autonomy dispatch refused ({live_block}): live execution requires "
                        "dry_run=false, valid pqc-hybrid-v1 L3 lease, runtime armed, and estop clear."
                    )
                    rec = append_audit_record(
                        self._audit_path(),
                        event="autonomy.runner.start",
                        decision="DENY",
                        details={
                            "code": live_block,
                            "reason": reason,
                            "dry_run": False,
                            "executed_on_hardware": False,
                            "lease_id": lease.get("lease_id"),
                        },
                    )
                    return 200, self._build_response(
                        ok=False,
                        decision="DENY",
                        action="start",
                        code=str(live_block or "LIVE_DISPATCH_BLOCKED"),
                        reason=reason,
                        lease=lease,
                        executed_on_hardware=False,
                        audit_hash=rec["hash"],
                    )
                latch_ok, latch_msg, _ = self.runtime.validate_latch()
                if not latch_ok:
                    return self._fail_closed_hold(
                        action="start",
                        code="HARD_RECEIPT_LATCH_INVALID",
                        reason=f"Hard Receipt Latch invalid before live autonomy start: {latch_msg}",
                        now_s=ts_now,
                        lease_before=lease,
                    )

            # A HOLD may have latched during the checks above (its flag is set without this
            # lock): the latch wins and the runner does not start.
            if self.runtime is not None and bool(getattr(self.runtime, "estop_latched", False)):
                return self._fail_closed_hold(
                    action="start",
                    code="SOFTWARE_ESTOP_LATCHED",
                    reason=f"Software HOLD latched ({getattr(self.runtime, 'estop_reason', None) or 'estop'}) "
                    "before the runner started.",
                    now_s=ts_now,
                    lease_before=lease,
                )

            prev_stage = self.stage
            self.dry_run = effective_dry_run
            self.running = True
            self.retries = 0
            self.watchdog_code = None
            self.watchdog_reason = None
            if target_label:
                self.target_label = str(target_label).strip()[:64] or self.target_label
            if container_label:
                self.container_label = str(container_label).strip()[:64] or self.container_label
            self.recommended_action = "wiggle_scan_plan"
            self.last_heartbeat_check_at_utc = now_iso
            reason = (
                f"Local Watch Space autonomy runner started in {'dry_run (0 torque)' if self.dry_run else 'live-gated'} "
                f"mode at stage SCAN_WIGGLE under lease {lease['lease_id']}."
            )
            self._record_transition(prev_stage, "SCAN_WIGGLE", "start", reason, now_iso)
            self._sync_watch_space_disk(now_iso=now_iso)

            rec = append_audit_record(
                self._audit_path(),
                event="autonomy.runner.start",
                decision="ALLOW",
                details={
                    "lease_id": lease["lease_id"],
                    "dry_run": self.dry_run,
                    "from_stage": prev_stage,
                    "to_stage": self.stage,
                    "target_label": self.target_label,
                    "container_label": self.container_label,
                    "heartbeat_remaining_s": lease["heartbeat_remaining_s"],
                    "executed_on_hardware": False,
                },
            )
            return 200, self._build_response(
                ok=True,
                decision="ALLOW",
                action="start",
                code="RUNNER_STARTED",
                reason=reason,
                lease=lease,
                executed_on_hardware=False,
                audit_hash=rec["hash"],
            )

    def step(
        self,
        *,
        event: str = "step",
        verified_visual: bool = False,
        servo_telemetry: Mapping[str, Any] | None = None,
        iphone_participant: Mapping[str, Any] | None = None,
        hand_intrusion: bool | None = None,
        target_label: str | None = None,
        container_label: str | None = None,
        container_state: str | None = None,
        target_present: bool | None = None,
        continuous_loop: bool | None = None,
        size_mm: Sequence[Any] | None = None,
        grasp_xyz_m: Sequence[Any] | None = None,
        place_xyz_m: Sequence[Any] | None = None,
        grasp_joints_deg: Mapping[str, Any] | None = None,
        place_joints_deg: Mapping[str, Any] | None = None,
        pose: str | None = None,
        gripper_pct: float | None = None,
        speed_pct: float | None = None,
        force_n: float = 6.0,
        dry_run: bool | None = None,
        confirm_hardware_estop: bool = False,
        skill_hash: str | None = None,
        port: str | None = None,
        note: str = "",
        now_s: float | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Advance the deterministic 5-stage Watch Space autonomy state machine by one step."""
        with self._lock:
            ts_now = self._now(now_s)
            now_iso = _utc_iso(ts_now)
            ev = str(event or "step").strip().lower()

            if ev == "reset":
                prev_stage = self.stage
                self.running = False
                self.retries = 0
                self.watchdog_code = None
                self.watchdog_reason = None
                self.operator_alert = None
                self.container_state = None
                self.recommended_action = None
                reason = "Autonomy state machine reset to IDLE (0 torque)."
                self._record_transition(prev_stage, "IDLE", "reset", reason, now_iso)
                self._sync_watch_space_disk(now_iso=now_iso)
                lease = self._verify_lease(now_s=ts_now, check_watchdogs=False)
                rec = append_audit_record(
                    self._audit_path(),
                    event="autonomy.runner.step",
                    decision="ALLOW",
                    details={
                        "event": "reset",
                        "from_stage": prev_stage,
                        "to_stage": "IDLE",
                        "executed_on_hardware": False,
                    },
                )
                return 200, self._build_response(
                    ok=True,
                    decision="ALLOW",
                    action="step",
                    code="RUNNER_RESET",
                    reason=reason,
                    lease=lease,
                    executed_on_hardware=False,
                    audit_hash=rec["hash"],
                )

            if target_label:
                self.target_label = str(target_label).strip()[:64] or self.target_label
            if container_label:
                self.container_label = str(container_label).strip()[:64] or self.container_label

            effective_dry_run = self.dry_run if dry_run is None else (False if dry_run is False else True)
            self.dry_run = effective_dry_run

            # 1) Watchdog checks (SW HOLD, hand intrusion, stand drift >15mm, arm load >=35% / >=8deg)
            wd_code, wd_reason, tactile, _load_guard = self._evaluate_watchdogs(
                servo_telemetry=servo_telemetry,
                iphone_participant=iphone_participant,
                hand_intrusion=hand_intrusion,
            )
            if wd_code is not None:
                return self._fail_closed_hold(
                    action="step",
                    code=wd_code,
                    reason=wd_reason or wd_code,
                    now_s=ts_now,
                )

            # 2) Offline lease & 30s heartbeat check on every step
            lease = self._verify_lease(now_s=ts_now, check_watchdogs=True)
            if not lease["valid"]:
                return self._fail_closed_hold(
                    action="step",
                    code=str(lease["code"]),
                    reason=str(lease["reason"]),
                    now_s=ts_now,
                    lease_before=lease,
                )

            if self.stage == "HOLD_WATCHDOG":
                return self._fail_closed_hold(
                    action="step",
                    code=self.watchdog_code or "HOLD_WATCHDOG",
                    reason=self.watchdog_reason or "Hold active; send event='reset' after clearing fault.",
                    now_s=ts_now,
                    lease_before=lease,
                )

            # 3) ROBOT.md / Envelope 0.2 geometry check on supplied coordinates (never widens bounds)
            if grasp_xyz_m is not None:
                ok_pt, pt_reason = self._check_robot_md_point_bounds(grasp_xyz_m, label="grasp_xyz_m", force_n=force_n)
                if not ok_pt:
                    return self._fail_closed_hold(
                        action="step",
                        code="ENVELOPE_0_2_DENY",
                        reason=pt_reason,
                        now_s=ts_now,
                        lease_before=lease,
                    )
            if place_xyz_m is not None:
                ok_pt, pt_reason = self._check_robot_md_point_bounds(place_xyz_m, label="place_xyz_m", force_n=force_n)
                if not ok_pt:
                    return self._fail_closed_hold(
                        action="step",
                        code="ENVELOPE_0_2_DENY",
                        reason=pt_reason,
                        now_s=ts_now,
                        lease_before=lease,
                    )

            # 4) Live dispatch gate if dry_run=False
            if not effective_dry_run:
                live_ok, live_block = self._live_dispatch_eligible(lease)
                if not live_ok:
                    reason = (
                        f"Live step refused ({live_block}): live dispatch requires "
                        "dry_run=false, valid pqc-hybrid-v1 lease, runtime armed, and estop clear."
                    )
                    rec = append_audit_record(
                        self._audit_path(),
                        event="autonomy.runner.step",
                        decision="DENY",
                        details={
                            "code": live_block,
                            "reason": reason,
                            "stage": self.stage,
                            "dry_run": False,
                            "executed_on_hardware": False,
                        },
                    )
                    return 200, self._build_response(
                        ok=False,
                        decision="DENY",
                        action="step",
                        code=str(live_block or "LIVE_DISPATCH_BLOCKED"),
                        reason=reason,
                        lease=lease,
                        executed_on_hardware=False,
                        audit_hash=rec["hash"],
                    )
                latch_ok, latch_msg, _ = self.runtime.validate_latch()
                if not latch_ok:
                    return self._fail_closed_hold(
                        action="step",
                        code="HARD_RECEIPT_LATCH_INVALID",
                        reason=f"Hard Receipt Latch invalid before live step: {latch_msg}",
                        now_s=ts_now,
                        lease_before=lease,
                    )

            # 5) Deterministic Watch Space state machine transition (parity with scripts/watch-space.mjs)
            prev_stage = self.stage
            next_stage = prev_stage
            reason = ""
            recommended: str | None = None
            raw_cstate = (
                str(container_state).strip().lower()
                if isinstance(container_state, str) and container_state.strip()
                else ("open" if ev == "container_open" else ("closed" if ev == "container_closed" else ("unknown" if ev == "container_unclear" else None)))
            )
            norm_cstate = raw_cstate if raw_cstate in ("open", "closed", "blocked", "unknown") else None
            container_blocked = (
                norm_cstate in ("closed", "blocked", "unknown")
                or ev in ("container_closed", "container_unclear")
            )
            if isinstance(continuous_loop, bool):
                self.continuous_loop = continuous_loop
            self.operator_alert = None

            if ev in ("watch", "parked_clear"):
                next_stage = "WATCHING_IDLE"
                self.retries = 0
                self.container_state = None
                reason = (
                    f"Arm parked high and clear; watching workspace for settled '{self.target_label}' "
                    f"and verifying '{self.container_label}' is open."
                )
                recommended = "watch_workspace"
            elif container_blocked:
                next_stage = "BOX_CLOSED_STOP"
                self.container_state = norm_cstate or "closed"
                self.operator_alert = (
                    f"Target container '{self.container_label}' appears {self.container_state}; "
                    f"stopping and holding clear (0 PL/SIL). Open '{self.container_label}' and resume when ready."
                )
                reason = self.operator_alert
                recommended = "notify_box_closed_stop"
            elif prev_stage == "WATCHING_IDLE":
                if target_present is True or ev == "brick_detected":
                    if norm_cstate == "open":
                        next_stage = "SCAN_WIGGLE"
                        self.retries = 0
                        self.container_state = "open"
                        reason = (
                            f"Settled '{self.target_label}' detected and '{self.container_label}' confirmed open; "
                            "starting active-perception wiggle scan."
                        )
                        recommended = "wiggle_scan_plan"
                    else:
                        next_stage = "CONTAINER_OPEN_CHECK"
                        self.retries = 0
                        reason = (
                            f"Settled '{self.target_label}' detected; checking whether '{self.container_label}' "
                            "is open and unobstructed before descending."
                        )
                        recommended = "verify_container_open"
                else:
                    next_stage = "WATCHING_IDLE"
                    reason = f"Watching workspace (arm parked clear); no settled '{self.target_label}' waiting on pedestal."
                    recommended = "watch_workspace"
            elif prev_stage == "CONTAINER_OPEN_CHECK":
                if norm_cstate == "open" or verified_visual or ev == "container_open":
                    next_stage = "SCAN_WIGGLE"
                    self.retries = 0
                    self.container_state = "open"
                    reason = f"Target container '{self.container_label}' confirmed open and clear; starting active-perception wiggle scan."
                    recommended = "wiggle_scan_plan"
                else:
                    next_stage = "CONTAINER_OPEN_CHECK"
                    reason = f"Awaiting visual confirmation that '{self.container_label}' is open (pass container_state='open' or 'closed')."
                    recommended = "verify_container_open"
            elif prev_stage == "BOX_CLOSED_STOP":
                if norm_cstate == "open" or ev == "container_open":
                    next_stage = "SCAN_WIGGLE"
                    self.retries = 0
                    self.container_state = "open"
                    reason = f"Target container '{self.container_label}' confirmed open; resuming active-perception wiggle scan."
                    recommended = "wiggle_scan_plan"
                else:
                    next_stage = "BOX_CLOSED_STOP"
                    self.operator_alert = (
                        f"Target container '{self.container_label}' is closed or blocked; holding clear until opened."
                    )
                    reason = self.operator_alert
                    recommended = "notify_box_closed_stop"
            elif prev_stage == "IDLE":
                if self.continuous_loop and target_present is False:
                    next_stage = "WATCHING_IDLE"
                    self.retries = 0
                    reason = f"Standing order armed; arm parked clear watching for settled '{self.target_label}'."
                    recommended = "watch_workspace"
                else:
                    next_stage = "SCAN_WIGGLE"
                    self.retries = 0
                    reason = "Start active-perception wiggle scan to clear arm shadow and refresh 3D World Mesh."
                    recommended = "wiggle_scan_plan"
            elif prev_stage == "RATCHET_MEMORY":
                if self.continuous_loop:
                    next_stage = "WATCHING_IDLE"
                    self.retries = 0
                    self.container_state = None
                    reason = f"Cycle completed and ratcheted; returning arm to high-clear WATCHING_IDLE for next '{self.target_label}'."
                    recommended = "park_clear_and_watch"
                else:
                    next_stage = "SCAN_WIGGLE"
                    self.retries = 0
                    reason = "Start active-perception wiggle scan to clear arm shadow and refresh 3D World Mesh."
                    recommended = "wiggle_scan_plan"
            elif prev_stage == "SCAN_WIGGLE":
                next_stage = "ALIGN_HOVER"
                reason = "3D World Mesh refreshed; propose high-arch hover above target object."
                recommended = "propose_hover"
            elif prev_stage == "ALIGN_HOVER":
                if verified_visual or ev == "aligned":
                    next_stage = "COMPLIANT_DESCEND"
                    reason = "Multi-camera XY alignment confirmed; descend vertically watching STS3215 arm loads."
                    recommended = "propose_descend"
                else:
                    next_stage = "ALIGN_HOVER"
                    reason = "Awaiting visual XY alignment verification before compliant descent."
                    recommended = "verify_cameras"
            elif prev_stage == "COMPLIANT_DESCEND":
                next_stage = "CLAMP_VERIFY"
                reason = "Arm settled at grasp height with clear arm loads; propose gripper clamp and verify tactile resistance."
                recommended = "propose_clamp"
            elif prev_stage == "CLAMP_VERIFY":
                if tactile["grasped"]:
                    next_stage = "TEST_LIFT"
                    reason = f"{tactile['reason']} Propose high-arch test lift clear of box rim."
                    recommended = "propose_lift"
                elif self.retries + 1 >= self.max_retries:
                    self.retries += 1
                    return self._fail_closed_hold(
                        action="step",
                        code="GRASP_WHIFF_CAP_REACHED",
                        reason=f"Grasp whiff cap reached ({self.retries}/{self.max_retries}): {tactile['reason']}",
                        now_s=ts_now,
                        lease_before=lease,
                    )
                else:
                    self.retries += 1
                    next_stage = "SCAN_WIGGLE"
                    reason = (
                        f"Grasp whiff ({self.retries}/{self.max_retries}): {tactile['reason']} "
                        "Open jaws, lift clear, and re-scan."
                    )
                    recommended = "retry_rescan"
            elif prev_stage == "TEST_LIFT":
                if tactile["grasped"] and (verified_visual or ev == "airborne"):
                    next_stage = "TRANSIT_PLACE"
                    reason = "Object verified airborne inside jaws (tactile + visual); propose high-arch transit over target box."
                    recommended = "propose_transit_place"
                elif self.retries + 1 >= self.max_retries:
                    self.retries += 1
                    return self._fail_closed_hold(
                        action="step",
                        code="GRASP_WHIFF_CAP_REACHED",
                        reason=f"Object slipped on test lift ({self.retries}/{self.max_retries}); operator inspection required.",
                        now_s=ts_now,
                        lease_before=lease,
                    )
                else:
                    self.retries += 1
                    next_stage = "SCAN_WIGGLE"
                    reason = f"Object slipped during test lift ({self.retries}/{self.max_retries}); returning to SCAN_WIGGLE."
                    recommended = "retry_rescan"
            elif prev_stage == "TRANSIT_PLACE":
                if verified_visual or ev == "over_box":
                    next_stage = "RELEASE_VERIFY"
                    reason = "Object confirmed squarely over target box interior; propose gripper open (90%) to release."
                    recommended = "propose_release"
                else:
                    next_stage = "TRANSIT_PLACE"
                    reason = "Awaiting dual-camera confirmation over box interior before releasing."
                    recommended = "verify_cameras"
            elif prev_stage == "RELEASE_VERIFY":
                if (not tactile["grasped"]) and (verified_visual or ev == "released"):
                    next_stage = "RATCHET_MEMORY"
                    ratcheted_id: str | None = None
                    if active_memory_path(self.root).is_file():
                        try:
                            size_vec = list(size_mm) if size_mm is not None else [32.0, 16.0, 10.0]
                            rem = remember_entry(
                                self.root,
                                label=self.target_label,
                                role="object",
                                policy="allow",
                                size_mm=size_vec,
                                xyz_m=list(grasp_xyz_m) if grasp_xyz_m is not None else None,
                                grasp_prior={
                                    "dx_m": 0.0,
                                    "dy_m": 0.0,
                                    "dz_m": 0.0,
                                    "yaw_deg": 0.0,
                                    "gripper_pct": 5.0,
                                    "expected_load_pct": tactile.get("gripper_load_pct") or 20.0,
                                    "success_count": 1,
                                    "failure_count": self.retries,
                                },
                                source_tier="T1",
                                confidence=0.98,
                                private_key_path=self._private_key_path(),
                            )
                            ratcheted_id = str((rem.get("entry") or {}).get("id") or "") or None
                        except Exception:
                            ratcheted_id = None
                    self.ratcheted_entry_id = ratcheted_id
                    reason = (
                        f"Release verified inside '{self.container_label}' and ratcheted into signed "
                        f"T1 Cell Swap Memory ({ratcheted_id or 'skipped'})."
                    )
                    if note:
                        reason = f"{reason} ({str(note)[:120]})"
                    recommended = "complete"
                else:
                    next_stage = "RELEASE_VERIFY"
                    reason = "Awaiting visual confirmation that object released cleanly into target box."
                    recommended = "verify_cameras"

            # 6) Live dispatch ONLY if dry_run=False AND all live preconditions passed AND stage expects motion
            executed_on_hardware = False
            dispatch_body: dict[str, Any] | None = None
            if (not effective_dry_run) and next_stage not in (
                "IDLE",
                "WATCHING_IDLE",
                "CONTAINER_OPEN_CHECK",
                "BOX_CLOSED_STOP",
                "RATCHET_MEMORY",
                "HOLD_WATCHDOG",
            ):
                allowed_live, did_exec, dispatch_body, disp_reason = self._dispatch_live_stage_motion(
                    stage=next_stage,
                    pose=pose,
                    grasp_joints_deg=grasp_joints_deg,
                    place_joints_deg=place_joints_deg,
                    grasp_xyz_m=grasp_xyz_m,
                    place_xyz_m=place_xyz_m,
                    gripper_pct=gripper_pct,
                    speed_pct=speed_pct,
                    force_n=force_n,
                    confirm_hardware_estop=confirm_hardware_estop,
                    skill_hash=skill_hash,
                    port=port,
                )
                if not allowed_live:
                    return self._fail_closed_hold(
                        action="step",
                        code="LIVE_DISPATCH_DENIED",
                        reason=disp_reason or "Live hardware gate denied stage motion",
                        now_s=ts_now,
                        lease_before=lease,
                        dispatch=dispatch_body,
                    )
                executed_on_hardware = did_exec
                self.last_dispatch = dispatch_body

            self.running = next_stage not in ("IDLE", "BOX_CLOSED_STOP", "HOLD_WATCHDOG")
            self.recommended_action = recommended
            self.last_heartbeat_check_at_utc = now_iso
            self._record_transition(prev_stage, next_stage, ev, reason, now_iso)
            self._sync_watch_space_disk(now_iso=now_iso)

            is_box_stop = next_stage == "BOX_CLOSED_STOP"
            rec = append_audit_record(
                self._audit_path(),
                event="autonomy.runner.step",
                decision="HOLD" if is_box_stop else "ALLOW",
                details={
                    "event": ev,
                    "from_stage": prev_stage,
                    "to_stage": next_stage,
                    "retries": self.retries,
                    "dry_run": effective_dry_run,
                    "executed_on_hardware": executed_on_hardware,
                    "container_state": self.container_state,
                    "operator_alert": self.operator_alert,
                    "lease_id": lease["lease_id"],
                    "heartbeat_remaining_s": lease["heartbeat_remaining_s"],
                    "ratcheted_entry_id": self.ratcheted_entry_id,
                },
            )
            return 200, self._build_response(
                ok=not is_box_stop,
                decision="HOLD" if is_box_stop else "ALLOW",
                action="step",
                code="BOX_CLOSED_STOP" if is_box_stop else f"STAGE_{next_stage}",
                reason=reason,
                lease=lease,
                executed_on_hardware=executed_on_hardware,
                audit_hash=rec["hash"],
                extra={"dispatch": dispatch_body},
            )

    def stop(
        self,
        *,
        revoke_lease: bool = False,
        reason: str = "operator_stopped",
        now_s: float | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Stop the local autonomy runner cleanly to IDLE (0 torque)."""
        with self._lock:
            ts_now = self._now(now_s)
            now_iso = _utc_iso(ts_now)
            prev_stage = self.stage
            self.running = False
            self.retries = 0
            self.watchdog_code = None
            self.watchdog_reason = None
            self.recommended_action = None

            rev_res: dict[str, Any] | None = None
            if revoke_lease:
                rev_res = revoke_autonomy_lease(
                    self.root,
                    reason=str(reason or "operator_stopped"),
                    now_s=ts_now,
                    private_key_path=self._private_key_path(),
                )

            stop_reason = f"Local Watch Space autonomy runner stopped ({reason}); stage reset to IDLE (0 torque)."
            self._record_transition(prev_stage, "IDLE", "stop", stop_reason, now_iso)
            self._sync_watch_space_disk(now_iso=now_iso)

            lease = self._verify_lease(now_s=ts_now, check_watchdogs=False)
            rec = append_audit_record(
                self._audit_path(),
                event="autonomy.runner.stop",
                decision="ALLOW",
                details={
                    "from_stage": prev_stage,
                    "to_stage": "IDLE",
                    "reason": str(reason or "operator_stopped")[:200],
                    "revoke_lease": bool(revoke_lease),
                    "executed_on_hardware": False,
                },
            )
            return 200, self._build_response(
                ok=True,
                decision="ALLOW",
                action="stop",
                code="RUNNER_STOPPED",
                reason=stop_reason,
                lease=lease,
                executed_on_hardware=False,
                audit_hash=rec["hash"],
                extra={"lease_revoked": bool(rev_res.get("revoked")) if rev_res else False},
            )

    def heartbeat(
        self,
        *,
        refresh_lease: bool = True,
        servo_telemetry: Mapping[str, Any] | None = None,
        iphone_participant: Mapping[str, Any] | None = None,
        hand_intrusion: bool | None = None,
        now_s: float | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Refresh runner dead-man heartbeat check; auto-demote to L0_OBSERVE on expired/stale lease or fault."""
        with self._lock:
            ts_now = self._now(now_s)
            now_iso = _utc_iso(ts_now)

            wd_code, wd_reason, _tactile, _load_guard = self._evaluate_watchdogs(
                servo_telemetry=servo_telemetry,
                iphone_participant=iphone_participant,
                hand_intrusion=hand_intrusion,
            )
            if wd_code is not None:
                return self._fail_closed_hold(
                    action="heartbeat",
                    code=wd_code,
                    reason=wd_reason or wd_code,
                    now_s=ts_now,
                )

            lease = self._verify_lease(now_s=ts_now, check_watchdogs=True)
            if not lease["valid"]:
                return self._fail_closed_hold(
                    action="heartbeat",
                    code=str(lease["code"]),
                    reason=str(lease["reason"]),
                    now_s=ts_now,
                    lease_before=lease,
                )

            lease_refreshed = False
            current_doc = _safe_read_json(self.root / AUTONOMY_LEASE_REL) or {}
            if refresh_lease and current_doc.get("authFactor") == FULL_AUTO_AUTH_FACTOR:
                # Full auto: the phone is the dead-man. Only its signed heartbeat
                # (POST /v1/autonomy/full-auto/heartbeat) refreshes this lease.
                refresh_lease = False
            if refresh_lease:
                lease_path = self.root / AUTONOMY_LEASE_REL
                existing = _safe_read_json(lease_path)
                key_pair = resolve_cell_signing_key(self.root, private_key_path=self._private_key_path())
                if existing is not None and key_pair is not None:
                    unsigned = {k: v for k, v in existing.items() if k != "signature"}
                    unsigned["lastHeartbeatAtUtc"] = now_iso
                    prev_kid = (existing.get("signature") or {}).get("kid") if isinstance(existing.get("signature"), dict) else None
                    signed = sign_autonomy_lease_doc(unsigned, key_pair[1], kid=prev_kid, now_s=ts_now)
                    _atomic_write_json(lease_path, signed, mode=0o644)
                    lease_refreshed = True
                    lease = self._verify_lease(now_s=ts_now, check_watchdogs=True)

            self.last_heartbeat_check_at_utc = now_iso
            hb_reason = (
                f"Dead-man heartbeat verified for lease {lease['lease_id']} "
                f"({lease['heartbeat_remaining_s']}s remaining / {lease['heartbeat_timeout_s']}s window)."
            )
            rec = append_audit_record(
                self._audit_path(),
                event="autonomy.runner.heartbeat",
                decision="ALLOW",
                details={
                    "lease_id": lease["lease_id"],
                    "lease_refreshed": lease_refreshed,
                    "heartbeat_remaining_s": lease["heartbeat_remaining_s"],
                    "heartbeat_timeout_s": lease["heartbeat_timeout_s"],
                    "stage": self.stage,
                    "running": self.running,
                },
            )
            return 200, self._build_response(
                ok=True,
                decision="ALLOW",
                action="heartbeat",
                code="L3_HEARTBEAT_OK",
                reason=hb_reason,
                lease=lease,
                executed_on_hardware=False,
                audit_hash=rec["hash"],
                extra={"lease_refreshed": lease_refreshed},
            )

    def on_software_hold(self, reason: str = "operator_estop", *, now_s: float | None = None) -> dict[str, Any] | None:
        """Hook called by RobotGateRuntime.latch_estop when SW HOLD engages.

        Only mutates trust/lease to L0_OBSERVE when the autonomy runner is active or an
        unrevoked autonomy lease exists on disk, preserving non-autonomy server semantics.
        """
        with self._lock:
            existing = _safe_read_json(self.root / AUTONOMY_LEASE_REL)
            has_unrevoked_lease = isinstance(existing, dict) and existing.get("revoked") is not True
            if not self.running and not has_unrevoked_lease:
                return None
            ts_now = self._now(now_s)
            _, body = self._fail_closed_hold(
                action="hold",
                code="SOFTWARE_ESTOP_LATCHED",
                reason=f"Software HOLD latched: {reason}",
                now_s=ts_now,
            )
            return body

    def handle_action(self, payload: Mapping[str, Any] | None) -> tuple[int, dict[str, Any]]:
        """Dispatch POST /v1/autonomy/runner JSON payload (never trusts client-supplied clocks)."""
        data: Mapping[str, Any] = payload if isinstance(payload, Mapping) else {}
        raw_action = data.get("action")
        action = str(raw_action).strip().lower() if isinstance(raw_action, str) else ""

        if action not in VALID_RUNNER_ACTIONS:
            ts_now = self._now()
            lease = self._verify_lease(now_s=ts_now, check_watchdogs=False)
            msg = (
                f"INVALID_ACTION: unsupported action '{action or ''}'. "
                "Expected one of: status, start, step, stop, heartbeat."
            )
            rec = append_audit_record(
                self._audit_path(),
                event="autonomy.runner.invalid_action",
                decision="DENY",
                details={"action": action, "reason": msg},
            )
            return 422, self._build_response(
                ok=False,
                decision="DENY",
                action=action or "invalid",
                code="INVALID_ACTION",
                reason=msg,
                lease=lease,
                executed_on_hardware=False,
                audit_hash=rec["hash"],
            )

        if action == "status":
            return 200, self.status(log_audit=True)

        if action == "start":
            raw_dry = data.get("dry_run", True)
            dry_run = False if raw_dry is False else True
            return self.start(
                dry_run=dry_run,
                target_label=data.get("target_label") or data.get("targetLabel"),
                container_label=data.get("container_label") or data.get("containerLabel"),
                servo_telemetry=data.get("servo_telemetry") or data.get("servoTelemetry"),
                iphone_participant=data.get("iphone_participant") or data.get("iphoneParticipant"),
                hand_intrusion=data.get("hand_intrusion") if "hand_intrusion" in data else data.get("handIntrusion"),
            )

        if action == "stop":
            return self.stop(
                revoke_lease=bool(data.get("revoke_lease", False)),
                reason=str(data.get("reason") or "operator_stopped"),
            )

        if action == "heartbeat":
            refresh = False if data.get("refresh_lease") is False else True
            return self.heartbeat(
                refresh_lease=refresh,
                servo_telemetry=data.get("servo_telemetry") or data.get("servoTelemetry"),
                iphone_participant=data.get("iphone_participant") or data.get("iphoneParticipant"),
                hand_intrusion=data.get("hand_intrusion") if "hand_intrusion" in data else data.get("handIntrusion"),
            )

        # action == "step"
        raw_dry_step = data.get("dry_run") if "dry_run" in data else None
        step_dry: bool | None = None if raw_dry_step is None else (False if raw_dry_step is False else True)
        verified_visual = bool(
            data.get("verified_visual")
            if "verified_visual" in data
            else data.get("verifiedVisual", False)
        )
        for num_field in ("force_n", "gripper_pct", "speed_pct"):
            if num_field in data and data[num_field] is not None and _finite_float(data[num_field]) is None:
                ts_now = self._now()
                lease = self._verify_lease(now_s=ts_now, check_watchdogs=False)
                msg = f"NON_FINITE_PARAMETER: '{num_field}' must be a finite number."
                rec = append_audit_record(
                    self._audit_path(),
                    event="autonomy.runner.step",
                    decision="DENY",
                    details={"code": "NON_FINITE_PARAMETER", "field": num_field, "reason": msg},
                )
                return 422, self._build_response(
                    ok=False,
                    decision="DENY",
                    action="step",
                    code="NON_FINITE_PARAMETER",
                    reason=msg,
                    lease=lease,
                    executed_on_hardware=False,
                    audit_hash=rec["hash"],
                )
        raw_force = _finite_float(data.get("force_n", 6.0))
        force_n = raw_force if raw_force is not None else 6.0
        raw_grip = _finite_float(data.get("gripper_pct")) if data.get("gripper_pct") is not None else None
        raw_speed = _finite_float(data.get("speed_pct")) if data.get("speed_pct") is not None else None
        return self.step(
            event=str(data.get("event") or "step"),
            verified_visual=verified_visual,
            servo_telemetry=data.get("servo_telemetry") or data.get("servoTelemetry"),
            iphone_participant=data.get("iphone_participant") or data.get("iphoneParticipant"),
            hand_intrusion=data.get("hand_intrusion") if "hand_intrusion" in data else data.get("handIntrusion"),
            target_label=data.get("target_label") or data.get("targetLabel"),
            container_label=data.get("container_label") or data.get("containerLabel"),
            container_state=data.get("container_state") if "container_state" in data else data.get("containerState"),
            target_present=data.get("target_present") if "target_present" in data else data.get("targetPresent"),
            continuous_loop=data.get("continuous_loop") if "continuous_loop" in data else data.get("continuousLoop"),
            size_mm=data.get("size_mm") or data.get("sizeMm"),
            grasp_xyz_m=data.get("grasp_xyz_m") or data.get("graspXyzM"),
            place_xyz_m=data.get("place_xyz_m") or data.get("placeXyzM"),
            grasp_joints_deg=data.get("grasp_joints_deg") or data.get("graspJointsDeg"),
            place_joints_deg=data.get("place_joints_deg") or data.get("placeJointsDeg"),
            pose=data.get("pose"),
            gripper_pct=raw_grip,
            speed_pct=raw_speed,
            force_n=force_n,
            dry_run=step_dry,
            confirm_hardware_estop=bool(data.get("confirm_hardware_estop", False)),
            skill_hash=data.get("skill_hash"),
            port=data.get("port"),
            note=str(data.get("note") or ""),
        )


__all__ = [
    "AUTONOMY_LEASE_REL",
    "AUTONOMY_LEASE_SCHEMA",
    "AUTONOMY_RUNNER_SAFETY_NOTICE",
    "AUTONOMY_STAGES",
    "DEFAULT_ARM_FOLLOWING_ERROR_DEG",
    "DEFAULT_ARM_LOAD_GUARD_PCT",
    "DEFAULT_GRIPPER_EMPTY_STOP_PCT",
    "DEFAULT_HEARTBEAT_TIMEOUT_S",
    "DEFAULT_L3_LEASE_MIN",
    "DEFAULT_STAND_DRIFT_LIMIT_MM",
    "FULL_AUTO_AUTH_FACTOR",
    "LocalAutonomyRunner",
    "MAX_GRASP_RETRIES",
    "MAX_L3_LEASE_MIN",
    "MAX_L3_LEASE_SECONDS",
    "SAFETY_CREDIT",
    "VALID_RUNNER_ACTIONS",
    "check_compliant_load_guard",
    "check_stand_drift",
    "mint_autonomy_lease",
    "refresh_autonomy_lease_heartbeat",
    "resolve_cell_public_keys",
    "resolve_cell_signing_key",
    "revoke_autonomy_lease",
    "sign_autonomy_lease_doc",
    "verify_autonomy_lease",
    "verify_tactile_grasp",
]
